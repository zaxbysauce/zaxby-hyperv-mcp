"""Filesystem object identity and operation-scoped root leases."""

from __future__ import annotations

import contextvars
import ctypes
import hashlib
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


class IdentityError(RuntimeError):
    """A root identity could not be established or was not preserved."""


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", ctypes.c_uint32),
        ("ftCreationTimeLow", ctypes.c_uint32),
        ("ftCreationTimeHigh", ctypes.c_uint32),
        ("ftLastAccessTimeLow", ctypes.c_uint32),
        ("ftLastAccessTimeHigh", ctypes.c_uint32),
        ("ftLastWriteTimeLow", ctypes.c_uint32),
        ("ftLastWriteTimeHigh", ctypes.c_uint32),
        ("dwVolumeSerialNumber", ctypes.c_uint32),
        ("nFileSizeHigh", ctypes.c_uint32),
        ("nFileSizeLow", ctypes.c_uint32),
        ("nNumberOfLinks", ctypes.c_uint32),
        ("nFileIndexHigh", ctypes.c_uint32),
        ("nFileIndexLow", ctypes.c_uint32),
    ]


def _windows_handle_identity(handle: int) -> tuple[str, str]:
    """Read identity from a retained Windows directory handle."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = kernel32.GetFileInformationByHandle
    get_info.argtypes = [ctypes.c_void_p,
                         ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)]
    get_info.restype = ctypes.c_int
    info = _BY_HANDLE_FILE_INFORMATION()
    if not get_info(handle, ctypes.byref(info)):
        raise OSError(ctypes.get_last_error(), "cannot read evidence root identity")
    volume = f"{info.dwVolumeSerialNumber:08x}"
    file_id = f"{(info.nFileIndexHigh << 32) | info.nFileIndexLow:016x}"
    return volume, file_id


def _windows_directory_handle(path: str) -> tuple[int, tuple[str, str]]:
    """Open a directory without delete sharing and return its handle identity."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    create_file.restype = ctypes.c_void_p
    close_handle = kernel32.CloseHandle
    close_handle.argtypes = [ctypes.c_void_p]
    close_handle.restype = ctypes.c_int

    handle = create_file(
        os.path.abspath(path), 0x80000000, 0x00000001 | 0x00000002,
        None, 3, 0x02000000, None,
    )
    if handle is None or handle == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_last_error(), "cannot open evidence root")
    try:
        identity = _windows_handle_identity(int(handle))
    except BaseException:
        close_handle(handle)
        raise
    return int(handle), identity


def _handle_identity(handle: Any) -> tuple[str, str]:
    """Re-read identity from the handle retained by an operation lease."""
    if os.name == "nt":
        return _windows_handle_identity(handle)
    info = os.fstat(handle)
    if not info.st_ino or not info.st_dev:
        raise IdentityError("filesystem returned an incomplete root identity")
    return str(info.st_dev), str(info.st_ino)


def root_identity(path: str | os.PathLike[str]) -> tuple[str, str]:
    """Return stable volume and directory-file identifiers for an existing root."""
    target = os.fspath(path)
    if os.name == "nt":
        handle, identity = _windows_directory_handle(target)
        try:
            return identity
        finally:
            _close_root(handle)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(target, flags)
    try:
        info = os.fstat(fd)
        if not info.st_ino or not info.st_dev:
            raise IdentityError("filesystem returned an incomplete root identity")
        return str(info.st_dev), str(info.st_ino)
    finally:
        os.close(fd)


def _open_root(path: str | os.PathLike[str]) -> tuple[Any, tuple[str, str]]:
    target = os.fspath(path)
    if os.name == "nt":
        handle, identity = _windows_directory_handle(target)
        return handle, identity
    fd = os.open(target, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        info = os.fstat(fd)
        if not info.st_ino or not info.st_dev:
            raise IdentityError("filesystem returned an incomplete root identity")
        return fd, (str(info.st_dev), str(info.st_ino))
    except BaseException:
        os.close(fd)
        raise


def _close_root(handle: Any) -> None:
    if os.name == "nt":
        ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(
            ctypes.c_void_p(handle))
    else:
        os.close(handle)


def _open_identity(path: str | os.PathLike[str]) -> tuple[Any, tuple[str, str]]:
    """Open a root and derive identity without closing the retained handle."""
    handle, actual = _open_root(path)
    try:
        from . import evidenceverify

        if (evidenceverify.root_identity is
                evidenceverify._DEFAULT_ROOT_IDENTITY):
            observed = actual
        else:
            observed = evidenceverify.root_identity(path)
        if (not isinstance(observed, tuple) or len(observed) != 2
                or not all(str(part) for part in observed)):
            raise IdentityError("filesystem root identity is incomplete")
        return handle, (str(observed[0]), str(observed[1]))
    except BaseException:
        _close_root(handle)
        raise


@contextmanager
def retained_identity(path: str | os.PathLike[str]):
    """Retain a root handle through identity claim commit and rollback."""
    handle, identity = _open_identity(path)
    try:
        def current():
            from . import evidenceverify

            if (evidenceverify.root_identity is
                    evidenceverify._DEFAULT_ROOT_IDENTITY):
                handle_identity = _handle_identity(handle)
                pathname = evidenceverify.root_identity(path)
                if (not isinstance(pathname, tuple) or len(pathname) != 2
                        or (str(pathname[0]), str(pathname[1])) != handle_identity):
                    raise IdentityError("filesystem root pathname identity changed")
                return handle_identity
            return evidenceverify.root_identity(path)

        yield handle, identity, current
    finally:
        _close_root(handle)


def _lock_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:
        import fcntl

        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass


def _identity_fields(document: dict[str, Any]) -> tuple[str, str] | None:
    volume = str(document.get("volume_serial_number") or "")
    file_id = str(document.get("directory_file_id") or "")
    return (volume, file_id) if volume and file_id else None


def _identity_key(identity: tuple[str, str]) -> str:
    return hashlib.sha256((identity[0] + "\0" + identity[1]).encode("utf-8")).hexdigest()


class IdentityLease:
    """Retain the root handle and exclusive identity lock for one operation."""

    def __init__(self, cfg: Any, root: str | os.PathLike[str],
                 expected: tuple[str, str] | None) -> None:
        self.cfg = cfg
        self.root = Path(root)
        self.expected = expected
        self.handle: Any = None
        self.lock_fd: int | None = None
        self.identity: tuple[str, str] | None = None
        self._path_key = os.path.normcase(os.path.realpath(os.fspath(root)))

    def __enter__(self) -> "IdentityLease":
        try:
            self.handle, identity = _open_identity(self.root)
            if self.expected is not None and identity != self.expected:
                raise IdentityError("evidence root identity changed")
            self.identity = identity
            store = evidenceverify.verifier_root(self.cfg)
            store.mkdir(parents=True, exist_ok=True)
            lock_path = store / "root-leases" / (_identity_key(identity) + ".lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            self.lock_fd = os.open(
                lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0),
                0o600)
            if os.fstat(self.lock_fd).st_size == 0:
                os.write(self.lock_fd, b"0")
            _lock_fd(self.lock_fd)
            self.validate()
            return self
        except BaseException:
            self.close()
            raise

    def validate(self) -> None:
        from . import evidenceverify, policy

        if self.identity is None:
            raise IdentityError("evidence root identity lease is not active")
        try:
            if (evidenceverify.root_identity is
                    evidenceverify._DEFAULT_ROOT_IDENTITY):
                current = _handle_identity(self.handle)
                pathname = evidenceverify.root_identity(self.root)
                if (not isinstance(pathname, tuple) or len(pathname) != 2
                        or (str(pathname[0]), str(pathname[1])) != self.identity):
                    raise IdentityError("evidence root pathname identity changed")
            else:
                current = evidenceverify.root_identity(self.root)
        except IdentityError:
            raise
        except Exception as exc:
            raise IdentityError(f"evidence root identity unavailable: {exc}") from exc
        if (not isinstance(current, tuple) or len(current) != 2
                or (str(current[0]), str(current[1])) != self.identity):
            raise IdentityError("evidence root identity changed")
        try:
            canonical = policy.check_host_write(self.cfg, str(self.root))
        except Exception as exc:
            raise IdentityError(f"evidence root containment changed: {exc}") from exc
        expected_path = os.path.normcase(os.path.realpath(os.fspath(self.root)))
        resolved_path = os.path.normcase(os.path.realpath(
            str(canonical.exists_prefix_resolved or self.root)))
        if expected_path != resolved_path:
            raise IdentityError("evidence root containment changed")
        if evidenceverify.store_inside_run(self.cfg, self.root):
            raise IdentityError("verifier store is inside the evidence root")

    def close(self) -> None:
        if self.lock_fd is not None:
            _unlock_fd(self.lock_fd)
            try:
                os.close(self.lock_fd)
            except OSError:
                pass
            self.lock_fd = None
        if self.handle is not None:
            try:
                _close_root(self.handle)
            except OSError:
                pass
            self.handle = None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        try:
            if exc_type is None:
                self.validate()
        finally:
            self.close()
        return False


_ACTIVE_LEASE: contextvars.ContextVar[IdentityLease | None] = contextvars.ContextVar(
    "hyperv_evidence_identity_lease", default=None)


@contextmanager
def acquire_identity(cfg: Any, root: str | os.PathLike[str],
                     expected: tuple[str, str] | None = None) -> Iterator[IdentityLease]:
    """Hold a root handle and exclusive per-object lease through an operation."""
    path_key = os.path.normcase(os.path.realpath(os.fspath(root)))
    active = _ACTIVE_LEASE.get()
    if active is not None and active._path_key == path_key:
        if expected is not None and active.identity != expected:
            raise IdentityError("evidence root identity changed")
        active.validate()
        yield active
        active.validate()
        return
    lease = IdentityLease(cfg, root, expected)
    lease.__enter__()
    token = _ACTIVE_LEASE.set(lease)
    try:
        yield lease
        lease.validate()
    finally:
        _ACTIVE_LEASE.reset(token)
        lease.close()


class CreationContext:
    """Retained handles and identity-checked cleanup for one creation lock."""

    def __init__(self) -> None:
        self._cleanups: list[tuple[Path, Any, tuple[str, str]]] = []

    def retain(self, path: str | os.PathLike[str]) -> tuple[str, str]:
        handle, identity = _open_identity(path)
        self._cleanups.append((Path(path), handle, identity))
        return identity

    @staticmethod
    def _matches(path: Path, handle: Any, identity: tuple[str, str]) -> bool:
        from . import evidenceverify

        if (evidenceverify.root_identity is
                evidenceverify._DEFAULT_ROOT_IDENTITY):
            if _handle_identity(handle) != identity:
                return False
        pathname = evidenceverify.root_identity(path)
        return (isinstance(pathname, tuple) and len(pathname) == 2
                and (str(pathname[0]), str(pathname[1])) == identity)

    def cleanup(self) -> None:
        for path, handle, identity in self._cleanups:
            try:
                if not self._matches(path, handle, identity):
                    continue
                if any(path.iterdir()):
                    continue
                # Revalidate both object and pathname immediately before rmdir.
                if not self._matches(path, handle, identity):
                    continue
                path.rmdir()
            except Exception:
                # A replacement, an unsupported handle operation, or a cleanup
                # error leaves the directory in place. It never authorizes a
                # later run to treat that residue as a fresh root.
                pass
            finally:
                try:
                    _close_root(handle)
                except OSError:
                    pass
        self._cleanups.clear()


@contextmanager
def creation_lock(cfg: Any, root: str | os.PathLike[str]) -> Iterator[CreationContext]:
    """Serialize atomic creation and clean only retained, matching roots."""
    from . import evidenceverify

    canonical = os.path.normcase(os.path.realpath(os.fspath(root)))
    key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    path = evidenceverify.verifier_root(cfg) / "root-creations" / (key + ".lock")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
    context = CreationContext()
    try:
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0")
        _lock_fd(fd)
        try:
            yield context
        finally:
            context.cleanup()
    except OSError as exc:
        raise IdentityError(f"evidence root creation identity conflict: {exc}") from exc
    finally:
        _unlock_fd(fd)
        os.close(fd)
