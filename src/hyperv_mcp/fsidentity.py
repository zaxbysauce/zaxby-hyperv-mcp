"""Filesystem object identity and operation-scoped root leases."""

from __future__ import annotations

import contextvars
import ctypes
import hashlib
import json
import os
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal


class IdentityError(RuntimeError):
    """A root identity could not be established or was not preserved."""


class LockContention(OSError):
    """Another operation holds the per-object identity lock."""


def _is_lock_busy(exc: OSError) -> bool:
    return (exc.errno in {11, 13, 36}
            or getattr(exc, "winerror", None) in {32, 33})


def _fsync_path(path: str | os.PathLike[str]) -> None:
    try:
        fd = os.open(os.fspath(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fsync_dir(path: str | os.PathLike[str]) -> None:
    _fsync_path(path)


def _no_replace_move(src: str | os.PathLike[str], dst: str | os.PathLike[str], *,
                     expected_identity: tuple[str, str] | None = None) -> None:
    """Move ``src`` to ``dst`` without overwriting, with write-through ordering."""
    src_s, dst_s = os.fspath(src), os.fspath(dst)
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        move = kernel32.MoveFileExW
        move.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        move.restype = ctypes.c_int
        # MOVEFILE_WRITE_THROUGH without MOVEFILE_REPLACE_EXISTING.
        if not move(src_s, dst_s, 0x00000002):
            raise OSError(ctypes.get_last_error(), "no-replace move failed")
        if expected_identity is not None:
            moved_handle, moved_identity = _open_root(dst_s)
            try:
                if moved_identity != expected_identity:
                    raise IdentityError("quarantined root identity mismatch")
            finally:
                _close_root(moved_handle)
    else:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        renameat2 = libc.renameat2
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p,
                              ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        dfd = os.open(os.path.dirname(src_s), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        tfd = os.open(os.path.dirname(dst_s), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            name = os.fsencode(os.path.basename(src_s))
            before = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            if (expected_identity is not None
                    and (str(before.st_dev), str(before.st_ino))
                    != expected_identity):
                raise IdentityError("evidence root pathname was replaced before quarantine")
            if renameat2(dfd, name, tfd, os.fsencode(os.path.basename(dst_s)), 1) != 0:
                raise OSError(ctypes.get_errno(), "renameat2 no-replace failed")
            after = os.stat(os.fsencode(os.path.basename(dst_s)), dir_fd=tfd,
                            follow_symlinks=False)
            if (expected_identity is not None
                    and (str(after.st_dev), str(after.st_ino))
                    != expected_identity):
                raise IdentityError("quarantined root identity mismatch")
        finally:
            os.close(dfd)
            os.close(tfd)


def _quarantine_name(kind: str) -> str:
    return f"{kind}-{uuid.uuid4().hex}.quarantine"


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


def _windows_directory_handle(
        path: str, *, allow_delete: bool = False,
        operation_lease: bool = False
) -> tuple[int, tuple[str, str]]:
    """Open a directory and return its handle identity.

    Creation cleanup requests DELETE access and retains the handle for the
    handle-bound rename. Operation leases deny delete sharing so a replacement
    root cannot be moved in while the lease is held; cleanup handles allow
    delete sharing so they can delete the root they own. Identity probes are
    read-only and coexist with other handles regardless.
    """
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

    desired_access = 0x80000000 | (0x00010000 if allow_delete else 0)
    # Operation leases deny delete sharing so a replacement root cannot be
    # moved in while the lease is held. All other handles (identity probes,
    # creation, cleanup) allow delete sharing so they coexist and a retained
    # cleanup handle can still rename the root it owns.
    share_mode = (0x00000001 | 0x00000002
                  | (0 if operation_lease else 0x00000004))
    handle = create_file(
        os.path.abspath(path), desired_access, share_mode,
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
    try:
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
    except IdentityError:
        raise
    except OSError as exc:
        raise IdentityError(f"evidence root identity unavailable: {exc}") from exc


def _open_root(
        path: str | os.PathLike[str], *, allow_delete: bool = False,
        operation_lease: bool = False
) -> tuple[Any, tuple[str, str]]:
    target = os.fspath(path)
    if os.name == "nt":
        handle, identity = _windows_directory_handle(
            target, allow_delete=allow_delete, operation_lease=operation_lease)
        return handle, identity
    fd = os.open(target, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        info = os.fstat(fd)
        if not info.st_ino or not info.st_dev:
            raise IdentityError("filesystem returned an incomplete root identity")
        # POSIX identity leases rely on writes being routed through this fd.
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


def _set_directory_delete_disposition(handle: Any, expected: tuple[str, str],
                                      label: str) -> None:
    """Mark a retained, DELETE-capable directory handle for removal."""
    if os.name != "nt":
        raise IdentityError("POSIX has no object-bound directory removal")
    if _handle_identity(handle) != expected:
        raise IdentityError(f"{label} identity changed before removal")

    class _FILE_DISPOSITION_INFO(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    disposition = _FILE_DISPOSITION_INFO(1)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_info = kernel32.SetFileInformationByHandle
    set_info.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                         ctypes.c_uint32]
    set_info.restype = ctypes.c_int
    if not set_info(handle, 4, ctypes.byref(disposition), ctypes.sizeof(disposition)):
        raise OSError(ctypes.get_last_error(), f"cannot remove owned empty {label}")
    if _handle_identity(handle) != expected:
        raise IdentityError(f"{label} identity changed after removal request")


def _remove_bound_empty_directory(handle: Any, path: Path,
                                  expected: tuple[str, str]) -> None:
    """Request deletion of the exact retained, owned root object."""
    _set_directory_delete_disposition(handle, expected, "evidence root")


def _child_identity(handle: Any, root: Path, child_name: str) -> tuple[str, str]:
    """Read child identity relative to the retained root where supported."""
    if os.name == "nt":
        child_handle, identity = _open_identity(root / child_name, allow_delete=True)
        _close_root(child_handle)
        return identity
    child_fd = os.open(child_name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                       dir_fd=handle)
    try:
        info = os.fstat(child_fd)
        return str(info.st_dev), str(info.st_ino)
    finally:
        os.close(child_fd)


def _remove_bound_empty_child(handle: Any, root: Path, child_name: str,
                              expected_root: tuple[str, str],
                              expected_child: tuple[str, str]) -> None:
    """Remove only the previously-created empty child under its retained root."""
    if _handle_identity(handle) != expected_root:
        raise IdentityError("evidence root identity changed before child cleanup")
    if os.name == "nt":
        child_handle, child_identity = _open_identity(
            root / child_name, allow_delete=True)
        try:
            if child_identity != expected_child:
                raise IdentityError("owned child identity changed before cleanup")
            _set_directory_delete_disposition(
                child_handle, expected_child, "frames directory")
        finally:
            _close_root(child_handle)
    else:
        child_fd = os.open(child_name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                           dir_fd=handle)
        try:
            info = os.fstat(child_fd)
            if (str(info.st_dev), str(info.st_ino)) != expected_child:
                raise IdentityError("owned child identity changed before cleanup")
            named = os.stat(child_name, dir_fd=handle, follow_symlinks=False)
            if (str(named.st_dev), str(named.st_ino)) != expected_child:
                raise IdentityError("child pathname identity changed before cleanup")
            raise IdentityError(
                "POSIX cannot remove a child by retained identity safely")
        finally:
            os.close(child_fd)
    if _handle_identity(handle) != expected_root:
        raise IdentityError("evidence root identity changed after child cleanup")
    try:
        remaining = _child_identity(handle, root, child_name)
    except (FileNotFoundError, NotADirectoryError):
        return
    if remaining == expected_child:
        raise IdentityError("owned child remains after cleanup")
    raise IdentityError("child name was replaced during cleanup")


def _move_bound_directory(handle: Any, source: Path, destination: Path,
                          expected: tuple[str, str]) -> None:
    """Rename the directory object retained by ``handle``, never a replacement pathname."""
    if _handle_identity(handle) != expected:
        raise IdentityError("evidence root identity changed before quarantine")
    if os.name != "nt":
        # renameat2 still names its source by pathname. A retained directory fd
        # cannot make that rename object-bound, so fail closed rather than risk
        # moving a replacement installed between lookup and rename.
        raise IdentityError(
            "POSIX cannot quarantine a directory by retained handle safely")

    class _FILE_RENAME_INFO(ctypes.Structure):
        _fields_ = [
            ("ReplaceIfExists", ctypes.c_ubyte),
            ("RootDirectory", ctypes.c_void_p),
            ("FileNameLength", ctypes.c_uint32),
            ("FileName", ctypes.c_wchar * 1),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    set_info = kernel32.SetFileInformationByHandle
    set_info.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                         ctypes.c_uint32]
    set_info.restype = ctypes.c_int
    info = _FILE_RENAME_INFO()
    name = os.fspath(destination.resolve())
    encoded = name.encode("utf-16-le")
    info.ReplaceIfExists = 0
    info.RootDirectory = None
    info.FileNameLength = len(encoded)
    buffer_size = ctypes.sizeof(info) + len(encoded)
    buffer = ctypes.create_string_buffer(buffer_size)
    ctypes.memmove(buffer, ctypes.byref(info), ctypes.sizeof(info))
    ctypes.memmove(ctypes.addressof(buffer) + _FILE_RENAME_INFO.FileName.offset,
                   encoded, len(encoded))
    if not set_info(handle, 3, buffer, buffer_size):
        raise OSError(ctypes.get_last_error(), "bound no-replace move failed")


def _open_identity(
        path: str | os.PathLike[str], *, allow_delete: bool = False,
        operation_lease: bool = False
) -> tuple[Any, tuple[str, str]]:
    """Open a root and derive identity without closing the retained handle."""
    try:
        handle, actual = _open_root(path, allow_delete=allow_delete,
                                    operation_lease=operation_lease)
    except IdentityError:
        raise
    except OSError as exc:
        raise IdentityError(f"evidence root identity unavailable: {exc}") from exc
    try:
        from . import evidenceverify

        if (evidenceverify.root_identity is
                evidenceverify._DEFAULT_ROOT_IDENTITY):
            observed = actual
        else:
            observed = evidenceverify.root_identity(os.fspath(path))
        if (not isinstance(observed, tuple) or len(observed) != 2
                or any(not isinstance(part, str) or not part
                       for part in observed)):
            raise IdentityError("filesystem root identity is incomplete")
        return handle, (observed[0], observed[1])
    except OSError as exc:
        _close_root(handle)
        raise IdentityError(f"evidence root identity unavailable: {exc}") from exc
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
                observed = _handle_identity(handle)
                pathname = evidenceverify.root_identity(os.fspath(path))
                if (not isinstance(pathname, tuple) or len(pathname) != 2
                        or any(not isinstance(part, str) or not part
                               for part in pathname)
                        or pathname != observed):
                    raise IdentityError("filesystem root pathname identity changed")
            else:
                observed = evidenceverify.root_identity(os.fspath(path))
            if (not isinstance(observed, tuple) or len(observed) != 2
                    or any(not isinstance(part, str) or not part
                           for part in observed)):
                raise IdentityError("filesystem root identity is incomplete")
            return observed

        yield handle, identity, current
    finally:
        _close_root(handle)


def _lock_fd(fd: int, *, timeout: float = 5.0) -> None:
    """Wait briefly for an active root operation before refusing contention."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]
            return
        except OSError as exc:
            if not _is_lock_busy(exc):
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))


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
            fcntl.flock(fd, fcntl.LOCK_UN)  # type: ignore[attr-defined]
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
                 expected: tuple[str, str] | None, *,
                 enforce_containment: bool = True) -> None:
        self.cfg = cfg
        self.root = Path(root)
        self.expected = expected
        self.enforce_containment = enforce_containment
        self.handle: Any = None
        self.lock_fd: int | None = None
        self.identity: tuple[str, str] | None = None
        self._path_key = os.path.normcase(os.path.realpath(os.fspath(root)))

    def __enter__(self) -> IdentityLease:
        from . import evidenceverify

        try:
            self.handle, identity = _open_identity(self.root, operation_lease=True)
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
            try:
                _lock_fd(self.lock_fd)
            except OSError as exc:
                if _is_lock_busy(exc):
                    raise LockContention("evidence root identity lease is busy") from exc
                raise IdentityError(f"evidence root lease setup failed: {exc}") from exc
            self.validate()
            return self
        except LockContention:
            self.close()
            raise
        except OSError as exc:
            self.close()
            if _is_lock_busy(exc):
                raise LockContention("evidence root identity lease is busy") from exc
            raise IdentityError(f"evidence root lease setup failed: {exc}") from exc
        except BaseException:
            self.close()
            raise

    def operation_path(self, path: str | os.PathLike[str]) -> Path:
        """Return a path anchored to this lease's retained root handle."""
        candidate = Path(path)
        try:
            relative = candidate.relative_to(self.root)
        except ValueError as exc:
            raise IdentityError("artifact path is outside the leased evidence root") from exc
        if os.name == "nt":
            # Windows leases deny delete sharing for the held root handle.
            return candidate
        return Path(f"/proc/self/fd/{self.handle}") / relative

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
                        or any(not isinstance(part, str) or not part
                               for part in pathname)
                        or pathname != self.identity):
                    raise IdentityError("evidence root pathname identity changed")
            else:
                current = evidenceverify.root_identity(self.root)
        except IdentityError:
            raise
        except Exception as exc:
            raise IdentityError(f"evidence root identity unavailable: {exc}") from exc
        if (not isinstance(current, tuple) or len(current) != 2
                or any(not isinstance(part, str) or not part for part in current)
                or current != self.identity):
            raise IdentityError("evidence root identity changed")
        if self.enforce_containment:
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

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Literal[False]:
        try:
            if exc_type is None:
                self.validate()
        finally:
            self.close()
        return False


_ACTIVE_LEASE: contextvars.ContextVar[IdentityLease | None] = contextvars.ContextVar(
    "hyperv_evidence_identity_lease", default=None)


@contextmanager
def acquire_identity_unlocked(cfg: Any, root: str | os.PathLike[str],
                              expected: tuple[str, str] | None = None, *,
                              enforce_containment: bool = True) -> Iterator[IdentityLease]:
    """Hold and validate the root object without taking its contention lock."""
    lease = IdentityLease(
        cfg, root, expected, enforce_containment=enforce_containment)
    try:
        try:
            lease.handle, identity = _open_identity(
                lease.root, operation_lease=True)
        except OSError as exc:
            raise IdentityError(
                f"evidence root identity unavailable: {exc}") from exc
        if expected is not None and identity != expected:
            raise IdentityError("evidence root identity changed")
        lease.identity = identity
        lease.validate()
        token = _ACTIVE_LEASE.set(lease)
        try:
            yield lease
            lease.validate()
        finally:
            _ACTIVE_LEASE.reset(token)
    finally:
        lease.close()


@contextmanager
def acquire_identity(cfg: Any, root: str | os.PathLike[str],
                     expected: tuple[str, str] | None = None, *,
                     enforce_containment: bool = True) -> Iterator[IdentityLease]:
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
    lease = IdentityLease(
        cfg, root, expected, enforce_containment=enforce_containment)
    lease.__enter__()
    token = _ACTIVE_LEASE.set(lease)
    try:
        yield lease
        lease.validate()
    finally:
        _ACTIVE_LEASE.reset(token)
        lease.close()


class Transition:
    """Durable per-attempt record for root and claim quarantine transitions."""

    def __init__(self, cfg: Any, root: Path, run_id: str | None) -> None:
        from . import evidenceverify

        self._cfg = cfg
        self._root = Path(root)
        self._run_id = run_id
        self._tid = uuid.uuid4().hex
        self._dir = evidenceverify.verifier_root(cfg) / "transitions"
        self._dir.mkdir(parents=True, exist_ok=True)
        (self._dir.parent / "roots").mkdir(parents=True, exist_ok=True)
        self._path = self._dir / (self._tid + ".json")
        self._doc: dict[str, Any] = {
            "transition_id": self._tid,
            "run_id": run_id,
            "root": str(self._root),
            "root_key": os.path.normcase(os.path.realpath(os.fspath(root))),
            "phase": "pre-create",
            "identity": None,
            "claims": [],
            "quarantines": {},
        }
        self._write()

    def _write(self) -> None:
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._doc, sort_keys=True), encoding="utf-8")
        _fsync_path(tmp)
        os.replace(tmp, self._path)
        _fsync_dir(self._dir)

    def bind(self, identity: tuple[str, str], claims: list[Path]) -> None:
        self._doc["phase"] = "bound"
        self._doc["identity"] = list(identity)
        self._doc["claims"] = [str(c) for c in claims]
        self._write()

    def set_run_id(self, run_id: str) -> None:
        self._run_id = run_id
        self._doc["run_id"] = run_id
        self._write()

    def add_claim(self, path: Path, quarantine: str) -> None:
        self._doc["claims"].append(str(path))
        self._doc["quarantines"][str(path)] = quarantine
        self._write()

    def commit(self) -> None:
        self._doc["phase"] = "committed"
        self._write()

    def abort(self) -> None:
        self._doc["phase"] = "aborted"
        self._write()

    def barrier(self) -> None:
        self._doc["phase"] = "barrier"
        self._write()
        if self._run_id:
            aborted = Transition(self._cfg, self._root, self._run_id)
            aborted.abort()

    @property
    def path(self) -> Path:
        return self._path

    @property
    def doc(self) -> dict[str, Any]:
        return self._doc


_TRANSITIONS: dict[str, Transition] = {}


def active_transition() -> Transition | None:
    return _ACTIVE_TRANSITION.get()


_ACTIVE_TRANSITION: contextvars.ContextVar[Transition | None] = contextvars.ContextVar(
    "hyperv_evidence_transition", default=None)


def has_root_barrier(cfg: Any, root: str | os.PathLike[str]) -> bool:
    """Return whether an unresolved transition blocks this canonical root."""
    from . import evidenceverify

    wanted = os.path.normcase(os.path.realpath(os.fspath(root)))
    active = active_transition()
    active_id = active.doc.get("transition_id") if active is not None else None
    base = evidenceverify.verifier_root(cfg) / "transitions"
    try:
        records = list(base.iterdir())
    except FileNotFoundError:
        return base.is_symlink()
    except OSError:
        return True
    for record in records:
        if os.path.normcase(record.suffix) != ".json":
            continue
        try:
            document = json.loads(record.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return True
        if (not isinstance(document, dict)
                or document.get("transition_id") != record.stem
                or not isinstance(document.get("root_key"), str)
                or not document["root_key"]
                or document.get("phase") not in ("pre-create", "bound", "barrier",
                                                  "committed", "aborted")):
            return True
        phase = document.get("phase")
        if (document.get("transition_id") != active_id
                and phase not in {"committed", "aborted"}
                and document.get("root_key") == wanted):
            return True
    return False


def find_aborted_run_dirs(cfg: Any) -> set[str]:
    from . import evidenceverify

    out: set[str] = set()
    base = evidenceverify.verifier_root(cfg) / "transitions"
    if not base.is_dir():
        return out
    for rec in base.glob("*.json"):
        try:
            doc = json.loads(rec.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        run_id = doc.get("run_id")
        if (doc.get("phase") == "aborted" and doc.get("root_key")
                and isinstance(run_id, str) and run_id):
            out.add(run_id)
    return out


def _sync_recovery_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)  # type: ignore[attr-defined]
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish_recovery(record: Path, payload: bytes) -> None:
    temporary = record.with_suffix(f".{uuid.uuid4().hex}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            if stream.write(payload) != len(payload):
                raise OSError("short recovery record write")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, record)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    try:
        _sync_recovery_directory(record.parent)
    except OSError as exc:
        raise IdentityError(
            "recovery commit uncertain; keep writers stopped and reconcile offline"
        ) from exc


def recover_parked_root(cfg: Any, root: Path, parked: Path, transition_id: str) -> None:
    """Resolve one POSIX barrier after an offline operator parks its root.

    Stop service writers and obtain exclusive control of the root parent and
    verifier store before parking the directory. Do not expose this helper as
    a tool or call it during admission. This operation never moves evidence.
    If publication is uncertain, keep writers stopped and repeat the same
    call. A successful repeat revalidates custody and syncs the existing record.
    """
    from . import evidenceverify, policy

    if os.name != "posix" or active_transition() is not None:
        raise IdentityError("parked-root recovery requires offline POSIX maintenance")
    if len(transition_id) != 32 or any(c not in "0123456789abcdef" for c in transition_id):
        raise IdentityError("invalid transition ID")
    root, parked = Path(root), Path(parked)
    if (not root.is_absolute() or parked.parent != root.parent or parked == root
            or root.parent.resolve(strict=True) != root.parent
            or root.name in {"", ".."} or parked.name == ".."):
        raise IdentityError("recovery requires distinct canonical sibling paths")
    for path in (root, parked):
        policy.check_host_write(cfg, str(path))
        if evidenceverify.store_inside_run(cfg, path):
            raise IdentityError("recovery path overlaps the verifier store")

    def require_absent(path: Path) -> None:
        try:
            path.lstat()
        except FileNotFoundError:
            return
        raise IdentityError("root or unresolved claim still exists")

    require_absent(root)
    with _creation_mutex(cfg, root) as nested:
        if nested:
            raise IdentityError("recovery cannot run inside a creation operation")
        record = evidenceverify.verifier_root(cfg) / "transitions" / f"{transition_id}.json"
        doc = json.loads(record.read_text(encoding="utf-8"))
        recovery = {"parked_root": str(parked), "previous_phase": "barrier"}
        published = doc.get("phase") == "aborted" and doc.get("recovery") == recovery
        if (doc.get("transition_id") != transition_id
                or (doc.get("phase") != "barrier" and not published)
                or doc.get("root") != str(root) or doc.get("root_key") != str(root)):
            raise IdentityError("transition is not the requested root barrier")
        run_id = doc.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            raise IdentityError("barrier lacks a recorded aborted run")
        aborted_record_missing = run_id not in find_aborted_run_dirs(cfg)
        run = evidenceverify.find_run(cfg, run_id)
        with retained_identity(parked) as (_, identity, revalidate):
            # A barrier created before the durable run record exists has no run
            # record; require only the bound identity match so it stays
            # resolvable (review R21). When a run record does exist, keep the
            # full custody checks.
            if parked.is_symlink() or doc.get("identity") != list(identity):
                raise IdentityError("parked identity does not match the aborted root")
            if run is not None and (run.get("run_dir") != str(root)
                    or evidenceverify._recorded_identity(run) != identity):
                raise IdentityError("parked identity does not match the aborted root")
            root_claim = evidenceverify._root_claim_path(cfg, root)
            require_absent(root_claim)
            require_absent(evidenceverify._identity_claim_path(cfg, identity))
            _sync_recovery_directory(root_claim.parent)
            _sync_recovery_directory(root.parent)
            require_absent(root)
            if revalidate() != identity:
                raise IdentityError("parked identity changed")
            if aborted_record_missing:
                # Publish the companion abort only after parked-root custody
                # and all outstanding claims have passed validation.
                Transition(cfg, root, run_id).abort()
            if run_id not in find_aborted_run_dirs(cfg):
                raise IdentityError("barrier lacks a recorded aborted run")
            # Republish the same complete record on reconciliation too. This
            # repeats both file and directory durability checks under custody.
            doc.update(phase="aborted", recovery=recovery)
            _publish_recovery(record, evidenceverify._json_bytes(doc))
            # A crash can also leave the companion transition in a nonterminal
            # phase. Finalize every stale record for this root so it cannot
            # keep the recovered root blocked on the next admission attempt.
            for stale_record in record.parent.glob("*.json"):
                if stale_record == record:
                    continue
                stale_doc = json.loads(stale_record.read_text(encoding="utf-8"))
                if (not isinstance(stale_doc, dict)
                        or stale_doc.get("transition_id") != stale_record.stem):
                    raise IdentityError("malformed transition blocks root recovery")
                if (stale_doc.get("root_key") == str(root)
                        and stale_doc.get("phase") in {
                            "pre-create", "bound", "barrier"}):
                    stale_doc["phase"] = "aborted"
                    _publish_recovery(
                        stale_record, evidenceverify._json_bytes(stale_doc))


class CreationContext:
    """Retain creation handles and run a durable abort transaction."""

    def __init__(self, cfg: Any, root: Path) -> None:
        self._cfg = cfg
        self._root = Path(root)
        self._transition: Transition | None = None
        self._committed = False
        self._bound: tuple[str, str] | None = None
        self._bound_handle: Any = None
        self._bound_handle_path: str | None = None
        self._owned_root = False
        self._barriered = False
        self._transition_run_id: str | None = None

    def begin(self) -> None:
        self._transition = Transition(
            self._cfg, self._root, self._transition_run_id)

    def bind_attempt(self, path: str | os.PathLike[str]) -> tuple[str, str]:
        """Record a transition identity without taking ownership of the root."""
        handle, identity = _open_identity(path)
        try:
            self._bound = identity
            if self._transition is not None:
                self._transition.bind(identity, [])
            return identity
        finally:
            _close_root(handle)

    def retain(self, path: str | os.PathLike[str]) -> tuple[str, str]:
        # Retain the identity handle until cleanup or commit.
        handle, identity = _open_identity(path)
        self._bound = identity
        self._bound_handle = handle
        self._bound_handle_path = os.fspath(path)
        self._owned_root = True
        if self._transition is not None:
            self._transition.bind(identity, [])
        return identity

    def commit(self) -> None:
        self._committed = True
        if self._transition is not None:
            self._transition.commit()
        if self._bound_handle is not None:
            _close_root(self._bound_handle)
            self._bound_handle = None
            self._bound_handle_path = None

    def set_run_id(self, run_id: str) -> None:
        self._transition_run_id = run_id
        if self._transition is not None:
            self._transition.set_run_id(run_id)

    def note_aborted_attempt(self) -> None:
        if self._barriered:
            # Keep the barrier transition unresolved and record discoverability
            # in a separate terminal transition for the failed durable run.
            self._persist_aborted_attempt()
        elif self._transition is not None:
            self._transition.abort()
        else:
            self._persist_aborted_attempt()

    def note_cleanup_barrier(self) -> None:
        if self._transition is not None:
            self._transition.barrier()
        else:
            marker = Transition(self._cfg, self._root,
                                self._transition_run_id)
            marker.barrier()
        self._barriered = True

    def _persist_aborted_attempt(self) -> None:
        if not self._transition_run_id:
            return
        marker = Transition(self._cfg, self._root, self._transition_run_id)
        marker.abort()

    def cleanup(self) -> None:
        # Outermost exit only. A committed attempt keeps its root; an aborted
        # attempt removes a provably empty owned root or records a barrier.
        if self._committed:
            if self._bound_handle is not None:
                _close_root(self._bound_handle)
                self._bound_handle = None
                self._bound_handle_path = None
            return
        if self._barriered:
            if self._bound_handle is not None:
                _close_root(self._bound_handle)
                self._bound_handle = None
                self._bound_handle_path = None
            return
        if self._owned_root and self._bound is not None:
            self._quarantine_root()
        elif self._transition is not None:
            self._transition.abort()
        elif self._bound is not None:
            self._persist_aborted_attempt()

    def _quarantine_root(self) -> None:
        assert self._bound is not None
        quarantine = self._root.parent / _quarantine_name("root")
        handle = self._bound_handle
        temporary_handle = None
        try:
            if handle is None or _handle_identity(handle) != self._bound:
                raise IdentityError("evidence root identity changed before quarantine")
            from . import evidenceverify

            path_identity = evidenceverify.root_identity(self._root)
            if path_identity != self._bound:
                raise IdentityError("evidence root pathname identity changed before quarantine")
            if os.name == "nt":
                _close_root(handle)
                temporary_handle, _ = _open_identity(
                    self._root, allow_delete=True)
                self._bound_handle = temporary_handle
                handle = temporary_handle
                if _handle_identity(handle) != self._bound:
                    raise IdentityError("evidence root identity changed before quarantine")
                # Keep the retained handle open while the kernel applies rename.
                _move_bound_directory(handle, self._root, quarantine, self._bound)
                _fsync_dir(self._root.parent)
                moved_handle, ident = _open_identity(quarantine)
                try:
                    if ident != self._bound:
                        raise IdentityError("quarantined root identity mismatch")
                finally:
                    _close_root(moved_handle)
            else:
                if self._transition is not None:
                    self._transition.barrier()
                    self._barriered = True
                return
            if self._transition is not None:
                self._transition.abort()
        except (OSError, IdentityError):
            if self._transition is not None:
                self._transition.barrier()
                self._barriered = True
            else:
                marker = Transition(self._cfg, self._root,
                                    self._transition_run_id)
                marker.barrier()
                self._barriered = True
        finally:
            if (temporary_handle is not None
                    and temporary_handle is not self._bound_handle):
                _close_root(temporary_handle)
            if self._bound_handle is not None:
                _close_root(self._bound_handle)
                self._bound_handle = None
                self._bound_handle_path = None


_CREATION_LOCKS_GUARD = threading.Lock()
_CREATION_LOCKS: dict[str, threading.RLock] = {}
_CREATION_DEPTH = threading.local()


def _creation_thread_lock(key: str) -> threading.RLock:
    with _CREATION_LOCKS_GUARD:
        lock = _CREATION_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _CREATION_LOCKS[key] = lock
        return lock


@contextmanager
def _creation_mutex(cfg: Any, root: str | os.PathLike[str]) -> Iterator[bool]:
    from . import evidenceverify

    canonical = os.path.normcase(os.path.realpath(os.fspath(root)))
    key = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    thread_lock = _creation_thread_lock(key)
    thread_lock.acquire()
    depths = getattr(_CREATION_DEPTH, "values", None)
    if depths is None:
        depths = _CREATION_DEPTH.values = {}
    nested = depths.get(key, 0) > 0
    depths[key] = depths.get(key, 0) + 1
    fd = None
    locked = False
    try:
        if not nested:
            path = (evidenceverify.verifier_root(cfg) / "root-creations"
                    / (key + ".lock"))
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_RDWR | os.O_CREAT
                         | getattr(os, "O_BINARY", 0), 0o600)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
            _lock_fd(fd)
            locked = True
        yield nested
    except OSError as exc:
        raise IdentityError(f"evidence root creation identity conflict: {exc}") from exc
    finally:
        depths[key] -= 1
        if not depths[key]:
            del depths[key]
        try:
            if fd is not None:
                try:
                    if locked:
                        _unlock_fd(fd)
                finally:
                    os.close(fd)
        finally:
            thread_lock.release()


@contextmanager
def creation_lock(cfg: Any, root: str | os.PathLike[str]) -> Iterator[CreationContext]:
    """Serialize root creation across threads and processes, including nesting."""
    context = CreationContext(cfg, Path(root))
    with _creation_mutex(cfg, root) as nested:
        if nested:
            context._transition = active_transition()
        else:
            context.begin()
        token = _ACTIVE_TRANSITION.set(context._transition)
        try:
            yield context
        finally:
            _ACTIVE_TRANSITION.reset(token)
            if not nested:
                context.cleanup()
