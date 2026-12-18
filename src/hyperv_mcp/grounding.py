"""The optional visual grounding backend (issue #46).

UI Automation can only reach screens that expose elements. The grounding
backend covers the rest - firmware, WinPE/MDT wizards, OOBE, the logon
screen, UAC's secure desktop - by asking an EXTERNAL model where a named
target sits in a captured console frame.

The backend is OFF by default: without a ``grounder`` block in the config
``cfg.grounder`` is ``None`` and the grounding tools are not registered at
all. When it IS configured the model is still never hosted in-process -
``base_url`` names an OpenAI-compatible endpoint the operator runs.

Five properties this module holds, each one a contract rather than a
convention:

* **A visual result is a bounded suggestion tied to one frame.** EVERY
  answer - a located point, a negative result, a disabled backend, a
  failed capture - carries the immutable identity of the frame it was
  taken against (canonical VM GUID and name, frame hash, dimensions, boot
  epoch when known). An empty frame is never presented as an observation.
* **A failure is never a point.** The statuses are distinct: ``not_found``
  (the model answered and reported the target absent) is a NEGATIVE visual
  result, and ``unavailable`` / ``timeout`` / ``low_confidence`` /
  ``disabled`` are failures. Only ``located`` carries a point.
* **A locate never acts.** Only :func:`click_target` dispatches input, and
  only after an explicit confirmation and an agreed point.
* **Invalid input is not a grounding status.** A malformed ``region`` and
  a missing confirmation are the repository's shared invalid-input and
  policy faults; they never become a backend status.
* **Every terminal path is audited exactly once**, with the target
  bounded and the shared error class of the same fault the public envelope
  carries.
"""

from __future__ import annotations

import base64
import io
import json
import math
import os
import select
import socket
import ssl
import threading
import time
from typing import Any

from . import auditlog, policy
from . import console as console_module
from .config import Config, GrounderConfig

#: The status vocabulary. Six closed values; anything else is a bug.
STATUS_LOCATED = "located"
STATUS_NOT_FOUND = "not_found"
STATUS_DISABLED = "disabled"
STATUS_UNAVAILABLE = "unavailable"
STATUS_TIMEOUT = "timeout"
STATUS_LOW_CONFIDENCE = "low_confidence"

STATUSES = (
    STATUS_LOCATED,
    STATUS_NOT_FOUND,
    STATUS_DISABLED,
    STATUS_UNAVAILABLE,
    STATUS_TIMEOUT,
    STATUS_LOW_CONFIDENCE,
)

#: The row-level marker for a CLICK the policy refused. It is NOT one of the
#: six grounding statuses: it names a fault, not a visual answer, and it
#: never reaches a caller (the refusal is raised as a ``PolicyDenied``).
STATUS_REFUSED = "refused"

#: The row-level marker for an INVALID caller argument. Like
#: :data:`STATUS_REFUSED` it names a fault, not a visual answer — the six
#: grounding statuses describe what the backend and the capture did.
STATUS_INVALID = "invalid"


def _fault_status(error_class: str) -> str:
    """The row marker for a fault that is not a visual answer.

    A shared caller fault (an invalid region, a refused click) is never
    reported as a grounding status: `unavailable` says the backend or the
    capture failed, which is not what happened.
    """
    if error_class == "policy":
        return STATUS_REFUSED
    if error_class == "invalid":
        return STATUS_INVALID
    return STATUS_UNAVAILABLE

#: The coordinate adapters. "qwen25vl" reports absolute pixels in the
#: model's own resized image; "qwen3vl" reports coordinates normalized to
#: 0..1000.
COORD_FORMATS = ("qwen25vl", "qwen3vl")

#: The normalized coordinate space the qwen3vl family uses.
NORMALIZED_SPAN = 1000

#: Frame-space clustering tolerance, in pixels. A fixed constant (not an
#: operator knob) so two implementations of the consensus agree on which
#: answers describe the same point.
TOLERANCE_PX = 12

#: Hard cap on the backend's response body. The cap is enforced WHILE the
#: body is read, so an oversized answer never reaches memory in full.
MAX_RESPONSE_BYTES = 64 * 1024

#: The largest image dimension the adapter will believe. A real capture is
#: far below it, and a divisor beyond it is malformed backend data - one
#: that also overflows the scaling arithmetic.
MAX_IMAGE_DIMENSION = 100_000

#: How much of the grounding target is recorded in the audit row.
TARGET_DETAIL_LIMIT = 256

# The target is a BOUNDED string: it is interpolated into the request the
# backend receives, so an unbounded target would let a caller put an
# arbitrary amount of text into the prompt and into the egress. The bound
# is ABOVE the length the frozen acceptance check exercises (a 5011-character
# target must still be accepted and answered), so it caps the absurd
# without narrowing the contract.
MAX_TARGET_CHARS = 8192

#: The settle window after a click, in milliseconds, and its deadline.
SETTLE_STABLE_MS = 1500
SETTLE_TIMEOUT_S = 30

#: The half-size of the marker drawn on the annotated crop.
ANNOTATION_RADIUS_PX = 12


class GrounderError(RuntimeError):
    """A grounding failure that carries its own status."""

    def __init__(self, status: str, message: str,
                 frame: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.frame = frame or {}


def _error_class(exc: BaseException) -> str:
    """The shared error class of an exception.

    The repository's :func:`hyperv_mcp.errors.classify` is the ONE mapping
    from an exception to its class, so an audit row and the public envelope
    can never disagree about the same fault. The one addition is the
    backend's timeout exception: ``httpx2``'s ``TimeoutException`` does NOT
    subclass the builtin ``TimeoutError``, so ``classify`` would report it
    as a generic transport fault instead of the timeout it is.
    """
    import httpx2

    from . import errors

    if isinstance(exc, httpx2.TimeoutException):
        return "timeout"
    return errors.classify(exc)


def _post_json(url: str, payload: dict, headers: dict, timeout_s: float) -> dict:
    """The ONE outbound seam. Every backend call goes through it.

    ``timeout_s`` is the REMAINING aggregate budget, and it bounds the WHOLE
    exchange — the response headers AND every byte of the body. A transport
    timeout alone cannot do that: an HTTP client's read timeout bounds the
    inactivity BETWEEN reads, so a backend that dribbles bytes, or whose read
    blocks just before the deadline, can hold the call open for far longer
    than the budget the caller was promised. The request therefore runs on a
    worker thread that is JOINED against the budget: if it has not finished
    when the budget is spent, the answer is a timeout.

    An abandoned worker that keeps its socket open is a LEAK, so the
    exchange is not merely abandoned: the caller RELEASES it. Releasing has
    to reach the SOCKET, and closing the client is not enough on its own:
    while a TCP connect is still in flight the client holds no connection
    yet, so the close is a no-op and the connect finishes onto a socket
    nobody can close. The release therefore happens at the NETWORK BACKEND
    (see :class:`_ReleasingBackend`): every stream the backend opens is
    recorded, the caller closes the recorded ones, and a backend that
    finishes a connect after the release closes the stream it just opened
    and refuses to run the request on it.

    The TLS handshake is one step further along the same road: it DETACHES
    the socket it is given and returns a NEW stream wrapping the TLS
    socket, so closing the recorded raw stream reaches nothing. The
    recorded stream therefore also records what the handshake upgrades it
    into (see :class:`_RecordingStream`), and the upgraded socket is
    closed and refused the same way.

    Without that, a backend that dribbles one HEADER byte at a time held
    the worker (and its socket) for as long as it kept dribbling — measured
    at 12+ seconds against a 1-second budget, because the deadline check
    only runs inside the body loop and httpx2's timeout bounds a single
    read, not the header phase.

    The body is also read through a STREAM with an explicit cap, so an
    oversized answer is refused while it is being received instead of after
    it has been buffered in full.
    """
    outcome: dict[str, Any] = {}

    def _worker() -> None:
        try:
            outcome["value"] = _read_answer(url, payload, headers, timeout_s,
                                            outcome)
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            outcome["error"] = exc

    thread = threading.Thread(target=_worker, daemon=True,
                              name="grounding-backend")
    thread.start()
    thread.join(timeout_s)
    if thread.is_alive():
        # Release the abandoned worker: closing the recorded streams
        # closes the socket, which unblocks the pending read, so the
        # exchange does not outlive the budget. The worker is a daemon
        # thread, so it cannot keep the process alive either way, but an
        # unreleased socket is a leak the operator would pay for.
        _release(outcome)
        raise GrounderError(
            STATUS_TIMEOUT,
            "the grounding backend did not answer within the aggregate "
            "budget")
    if "error" in outcome:
        exc = outcome["error"]
        if isinstance(exc, GrounderError):
            raise exc
        import httpx2
        if isinstance(exc, (httpx2.TransportError, OSError)):
            # A TRANSPORT fault that finished INSIDE the budget is still a
            # BACKEND fault: the seam classifies it like every other fault it
            # raises instead of leaking the raw httpx2 exception to the
            # caller. The public surface already mapped these through
            # _transport_status, so normalizing here leaves its mapping
            # unchanged while making the seam's contract uniform. The
            # deliberate non-2xx refusal (HTTPStatusError) is a protocol
            # answer, not a transport fault, and stays as raised.
            raise GrounderError(_transport_status(exc), str(exc)) from exc
        raise exc
    return outcome["value"]


def _release(outcome: dict[str, Any]) -> None:
    """Close the exchange the abandoned worker is still reading.

    The worker publishes every socket it opens through ``outcome``. Closing
    those streams from the CALLER's thread closes the socket and unblocks
    the pending read, so the worker ends promptly instead of holding its
    socket for as long as the backend keeps talking.

    The release is a two-sided handshake, because the caller can give up
    BEFORE the worker has opened anything: the client is constructed
    after the transport import, and a cold import measured 301 ms against
    a budget that may be smaller than that. The ``released`` flag is set
    FIRST, so a worker that opens a socket after the caller gave up sees
    the flag, closes that socket, and never runs the request on it.
    """
    outcome["released"] = True
    # Signal any TLS handshake that is still in flight. The handshake is
    # driven nonblocking by the worker that OWNS the TLS socket, waiting on
    # the socket OR this cancellation channel; the sticky flag plus the
    # readable byte make the worker leave the wait and close its own socket.
    # The release never closes a descriptor the worker owns, so there is no
    # borrowed-fd close and no descriptor-reuse race.
    outcome["cancelled"] = True
    cancel_write = outcome.get("cancel_write")
    if cancel_write is not None:
        try:
            cancel_write.send(b"\x01")
        except Exception:  # noqa: BLE001 - a failed release must not raise
            pass
    for stream in list(outcome.get("streams") or ()):
        try:
            stream.close()
        except Exception:  # noqa: BLE001 - a failed release must not raise
            pass
    client = outcome.get("client")
    if client is None:
        return
    try:
        client.close()
    except Exception:  # noqa: BLE001 - a failed release must not raise
        pass


def _wait_ready(read_socks: list, write_socks: list,
                timeout: float) -> tuple[list, list]:
    """Wait for readability/writability without the POSIX select(2) fd-range
    limit. On POSIX (where select.poll exists) use poll(), which accepts any
    valid descriptor; elsewhere fall back to select.select(). Returns
    (ready_read, ready_write) lists of the same socket objects."""
    if hasattr(select, "poll"):
        # Windows typeshed does not declare select.poll's POLL* constants, so
        # read them (and poll) through getattr; the hasattr guard above already
        # guarantees they exist wherever this branch runs. Behaviour is
        # unchanged — getattr returns the same module attributes, and a test
        # that monkeypatches select.poll / select.POLL* is still observed here.
        poll = getattr(select, "poll")  # noqa: B009
        pollin = getattr(select, "POLLIN")  # noqa: B009
        pollout = getattr(select, "POLLOUT")  # noqa: B009
        pollerr = getattr(select, "POLLERR")  # noqa: B009
        pollhup = getattr(select, "POLLHUP")  # noqa: B009
        poller = poll()
        for sock in read_socks:
            poller.register(sock, pollin)
        for sock in write_socks:
            poller.register(sock, pollout)
        events = dict(poller.poll(int(max(timeout, 0.0) * 1000)))
        ready_r = [s for s in read_socks
                   if events.get(s.fileno(), 0) &
                   (pollin | pollerr | pollhup)]
        # Terminal events (error/hangup) are actionable for a write interest
        # too: poll can report them without POLLOUT, and ignoring them would
        # spin until the deadline instead of letting do_handshake() surface the
        # failure. Treat them as writable so the next SSL step raises promptly.
        ready_w = [s for s in write_socks
                   if events.get(s.fileno(), 0) &
                   (pollout | pollerr | pollhup)]
        return ready_r, ready_w
    ready_r, ready_w, _ = select.select(read_socks, write_socks, [], timeout)
    return ready_r, ready_w


class _RecordingStream:
    """A network stream that records the stream it is upgraded into.

    The TLS handshake DETACHES the socket it is given and returns a NEW
    stream wrapping the TLS socket (`httpcore2._backends.sync.SyncStream.
    start_tls` calls `ssl_context.wrap_socket`, which detaches). A release
    that only knows the raw TCP stream therefore cannot reach the socket
    the request actually runs on: closing the recorded raw stream is a
    no-op on a detached socket, and the client holds no connection yet, so
    closing the client is a no-op too. The exchange then runs on a socket
    nobody can close.

    This wrapper forwards to the inner stream and records the UPGRADED
    one, so the release reaches it as well.
    """

    def __init__(self, inner: Any, outcome: dict[str, Any]) -> None:
        self._inner = inner
        self._outcome = outcome

    def _record(self, stream: Any) -> Any:
        streams = self._outcome.setdefault("streams", [])
        streams.append(stream)
        if self._outcome.get("released"):
            # The caller gave up while the handshake was in flight. The
            # upgraded socket exists now, so it can be closed: nobody may
            # run the request on a socket the caller has already
            # abandoned.
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - a failed close is not fatal
                pass
            raise GrounderError(
                STATUS_TIMEOUT,
                "the grounding backend did not answer within the aggregate "
                "budget")
        return stream

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, timeout)

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, timeout)

    def close(self) -> None:
        self._inner.close()

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)

    def start_tls(self, ssl_context: Any, server_hostname: str | None = None,
                  timeout: float | None = None) -> Any:
        outcome = self._outcome
        raw = self._inner.get_extra_info("socket")
        wrap = getattr(ssl_context, "wrap_socket", None)
        if raw is None or wrap is None:
            # No raw socket to drive nonblocking — a fake seam in a test, or
            # a transport that hides the socket. Defer to the inner stream's
            # own handshake and record the upgraded stream, exactly as before.
            upgraded = self._inner.start_tls(ssl_context, server_hostname,
                                             timeout)
            return self._record(upgraded)

        # Deferred handshake. Build the SSLSocket WITHOUT handshaking, then
        # drive do_handshake() nonblocking, waking on TLS readiness OR on a
        # cancellation channel the release signals. The worker that OWNS the
        # TLS socket is the only one that closes it, so the release never
        # touches a descriptor the worker owns (no borrowed-fd close, no
        # descriptor-reuse race). Cancellation wins if both are ready.
        cancel_read = cancel_write = None
        tls = None
        deadline = (time.monotonic() + timeout) if timeout else math.inf
        try:
            cancel_read, cancel_write = socket.socketpair()
            outcome["cancel_read"] = cancel_read
            outcome["cancel_write"] = cancel_write
            tls = wrap(raw, server_hostname=server_hostname,
                       do_handshake_on_connect=False)
            tls.setblocking(False)

            def _step():
                # One do_handshake step: None when complete, True when the
                # next byte must be READ, False when it must be WRITTEN.
                try:
                    tls.do_handshake()
                except ssl.SSLWantReadError:
                    return True
                except ssl.SSLWantWriteError:
                    return False
                return None

            want_read = _step()
            while want_read is not None:
                if outcome.get("cancelled") or outcome.get("released"):
                    raise GrounderError(
                        STATUS_TIMEOUT,
                        "the grounding backend did not answer within the "
                        "aggregate budget")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise GrounderError(
                        STATUS_TIMEOUT,
                        "the grounding backend did not answer within the "
                        "aggregate budget")
                # cancel_read is only ever a READ interest, and tls is watched
                # in exactly the direction the last SSL step asked for, so a
                # slow or silent handshake sleeps instead of spinning.
                read_set = [tls, cancel_read] if want_read else [cancel_read]
                write_set = [] if want_read else [tls]
                ready_r, ready_w = _wait_ready(
                    read_set, write_set, min(remaining, 0.1))
                if cancel_read in ready_r:
                    raise GrounderError(
                        STATUS_TIMEOUT,
                        "the grounding backend did not answer within the "
                        "aggregate budget")
                if (want_read and tls in ready_r) or \
                        ((not want_read) and tls in ready_w):
                    want_read = _step()
            tls.setblocking(True)
            if timeout is not None:
                tls.settimeout(timeout)
        except BaseException:
            # The worker owns the TLS socket: on any exit path it closes the
            # socket it built, so the peer observes the close and the
            # handshake cannot outlive the release. If setup failed before the
            # TLS socket existed (e.g. socketpair() raised), close the already
            # connected raw stream instead, mirroring httpcore2's own TLS-setup
            # error path (SyncStream.start_tls closes self on error).
            if tls is not None:
                try:
                    tls.close()
                except Exception:  # noqa: BLE001 - a failed close is not fatal
                    pass
            else:
                try:
                    self._inner.close()
                except Exception:  # noqa: BLE001 - a failed close is not fatal
                    pass
            raise
        finally:
            for chan in (cancel_read, cancel_write):
                if chan is not None:
                    try:
                        chan.close()
                    except Exception:  # noqa: BLE001 - a failed close is not fatal
                        pass
            outcome.pop("cancel_read", None)
            outcome.pop("cancel_write", None)
        # Return the same NetworkStream shape httpcore2's start_tls returns, so
        # the HTTP/1.1 driver's timeout-bearing read/write and get_extra_info
        # all work after a successful upgrade.
        return self._record(self._inner.__class__(tls))


class _ReleasingBackend:
    """The network backend that closes a socket the caller gave up on.

    Closing the CLIENT is not enough: while a TCP connect is still in
    flight the client holds no connection yet, so the close reaches
    nothing and the connect finishes onto a socket nobody can close. This
    backend records every stream it opens, so the caller can close it, and
    refuses to run the request on a stream that was opened after the
    release.

    The stream it hands back also records what the TLS handshake upgrades
    it into, because the handshake detaches the socket and returns a NEW
    one — see :class:`_RecordingStream`.

    The real backend is wrapped rather than replaced, so the transport's
    own connect, TLS and socket-option behaviour is unchanged.
    """

    def __init__(self, inner: Any, outcome: dict[str, Any]) -> None:
        self._inner = inner
        self._outcome = outcome

    def _record(self, stream: Any) -> Any:
        """Register a freshly opened stream, honouring an earlier release."""
        streams = self._outcome.setdefault("streams", [])
        streams.append(stream)
        if self._outcome.get("released"):
            # The caller gave up while this connect was in flight. The
            # stream exists now, so it can be closed: nobody may run the
            # request on a socket the caller has already abandoned.
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - a failed close is not fatal
                pass
            raise GrounderError(
                STATUS_TIMEOUT,
                "the grounding backend did not answer within the aggregate "
                "budget")
        return _RecordingStream(stream, self._outcome)

    def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                    local_address: str | None = None,
                    socket_options: Any = None) -> Any:
        stream = self._inner.connect_tcp(
            host, port, timeout=timeout, local_address=local_address,
            socket_options=socket_options)
        return self._record(stream)

    def connect_unix_socket(self, path: str, timeout: float | None = None,
                             socket_options: Any = None) -> Any:
        stream = self._inner.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options)
        return self._record(stream)


def _client(timeout_s: float, outcome: dict[str, Any]) -> Any:
    """The HTTP client for one backend exchange.

    The client is built over a transport whose NETWORK BACKEND records the
    sockets it opens, so a caller that gave up on the budget can release
    the exchange at the socket level — including a connect that is still
    in flight when the caller gives up.

    The seam is REQUIRED, not best-effort: if the transport does not expose
    a network backend this module can wrap, the release handshake cannot be
    armed, and continuing would silently restore the unbounded exchange
    this module exists to bound. The backend is refused instead.
    """
    import httpx2

    transport = httpx2.HTTPTransport()
    pool = getattr(transport, "_pool", None)
    inner = getattr(pool, "_network_backend", None) if pool is not None else None
    if pool is None or inner is None:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the grounding transport does not expose the release seam; the "
            "aggregate budget cannot be bounded, so the backend is refused")
    try:
        pool._network_backend = _ReleasingBackend(inner, outcome)
    except Exception as exc:  # noqa: BLE001 - the seam must be armed
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the grounding transport does not expose the release seam; the "
            "aggregate budget cannot be bounded, so the backend is refused"
        ) from exc
    return httpx2.Client(timeout=timeout_s, transport=transport)


def _read_answer(url: str, payload: dict, headers: dict,
                 timeout_s: float,
                 outcome: dict[str, Any] | None = None) -> dict:
    """Read one backend answer, bounded by the remaining budget.

    The open client and every opened socket are published through
    ``outcome``, so a caller that gives up on the budget can release the
    exchange instead of leaking it.
    """
    started = time.monotonic()
    import httpx2

    if outcome is None:
        # The release seam is always armed, even for a caller that has no
        # release of its own: the module's contract is that the aggregate
        # budget bounds the WHOLE exchange.
        outcome = {}

    def _expired() -> bool:
        return time.monotonic() - started > timeout_s

    with _client(timeout_s, outcome) as client:
        # Publish the open client so the caller can release it, and
        # honour a release that already happened: the caller may have
        # given up while this client was still being constructed.
        outcome["client"] = client
        if outcome.get("released"):
            # The caller gave up before the client existed. Close it
            # here so no exchange is ever opened after the release.
            try:
                client.close()
            except Exception:  # noqa: BLE001 - a failed close is not fatal
                pass
            raise GrounderError(
                STATUS_TIMEOUT,
                "the grounding backend did not answer within the "
                "aggregate budget")
        with client.stream("POST", url, json=payload,
                           headers=headers) as response:
            # Every non-2xx status is refused, not only the 4xx and 5xx
            # ones: a 3xx carries no answer, and decoding its body could
            # turn a redirect's error object into a "the target is
            # absent" answer.
            if not 200 <= response.status_code < 300:
                raise httpx2.HTTPStatusError(
                    "the grounding backend refused the request "
                    f"({response.status_code})",
                    request=response.request, response=response)
            body = bytearray()
            for chunk in response.iter_bytes():
                if _expired():
                    raise GrounderError(
                        STATUS_TIMEOUT,
                        "the grounding backend's answer exceeded the "
                        "aggregate budget while it was streaming")
                if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                    raise GrounderError(
                        STATUS_UNAVAILABLE,
                        "the grounding backend's answer exceeds the "
                        "response cap")
                body += chunk
            if _expired():
                raise GrounderError(
                    STATUS_TIMEOUT,
                    "the grounding backend's answer exceeded the aggregate "
                    "budget while it was streaming")
    return json.loads(bytes(body))


# ---------------------------------------------------------------------------
# coordinate adapters
# ---------------------------------------------------------------------------

def _as_number(value: Any) -> float | None:
    """A JSON number, or None when the value is not one.

    A boolean IS an int in Python (``float(True)`` is 1.0) and a numeric
    STRING is not a number at all (``float("240")`` is 240.0). The answer
    grammar says the point is a JSON number, so anything else is MALFORMED
    backend data: coercing it would let a badly-typed answer become a
    click-eligible point.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        # A huge integer (a 400-digit coordinate) overflows the conversion
        # to float; it is malformed backend data, not an exception that may
        # escape the answer path.
        return None
    if not math.isfinite(number):
        return None
    return number


def _as_integer(value: Any) -> int | None:
    """A JSON integer, or None when the value is not one.

    The image size is the qwen25vl DIVISOR: the scale factor between the
    image the model saw and the frame. A numeric STRING, a BOOLEAN, a
    non-integral float and a non-finite value are all malformed backend
    data, and accepting or truncating them would silently misplace the
    point - a 960.9 divisor truncates to 960, and a boolean divisor of
    1 scales the point into a corner. The divisor is also BOUNDED: a
    dimension beyond MAX_IMAGE_DIMENSION is not a real image, and one that
    large overflows the scaling arithmetic instead of moving the point.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if value != int(value):
            return None
    number = int(value)
    if number <= 0 or number > MAX_IMAGE_DIMENSION:
        return None
    return number


def _finite_pair(raw: Any) -> tuple[float, float] | None:
    """The (x, y) a raw answer carries, or None when it carries none."""
    if isinstance(raw, dict):
        if "x" in raw and "y" in raw:
            raw = (raw["x"], raw["y"])
        elif "point" in raw:
            raw = raw["point"]
        elif "point_2d" in raw:
            raw = raw["point_2d"]
        elif "bbox" in raw:
            box = raw["bbox"]
            if isinstance(box, (list, tuple)) and len(box) == 4:
                left = _as_number(box[0])
                top = _as_number(box[1])
                right = _as_number(box[2])
                bottom = _as_number(box[3])
                if (left is None or top is None or right is None
                        or bottom is None):
                    return None
                raw = ((left + right) / 2.0, (top + bottom) / 2.0)
    if not isinstance(raw, (list, tuple)) or len(raw) != 2:
        return None
    x = _as_number(raw[0])
    y = _as_number(raw[1])
    if x is None or y is None:
        return None
    return x, y


def map_point(raw: Any, *, coord_format: str, model_size: tuple[int, int],
              frame_size: tuple[int, int]) -> tuple[int, int] | None:
    """Map a backend's raw point into the captured frame's coordinate space.

    ``qwen25vl``: the point is absolute pixels in the image the MODEL saw, so
    the divisor is that image's size - never a guess about the host.
    ``qwen3vl``: the point is normalized to 0..1000 and the image size is
    irrelevant.

    A point outside the model's own space is REFUSED, in BOTH formats: it
    cannot describe anything in the frame, and clamping it would turn an
    unusable answer into a plausible-looking edge point that a confirmed
    click could then act on.
    """
    pair = _finite_pair(raw)
    if pair is None:
        return None
    if coord_format not in COORD_FORMATS:
        return None
    model_w, model_h = int(model_size[0]), int(model_size[1])
    frame_w, frame_h = int(frame_size[0]), int(frame_size[1])
    if frame_w <= 0 or frame_h <= 0:
        return None
    if coord_format == "qwen25vl":
        if model_w <= 0 or model_h <= 0:
            return None
        if not (0 <= pair[0] <= model_w and 0 <= pair[1] <= model_h):
            return None
        x = pair[0] * frame_w / model_w
        y = pair[1] * frame_h / model_h
    else:
        # A normalized coordinate outside 0..1000 is not a point in the image
        # at all - it is refused, never clamped to an edge.
        if not (0 <= pair[0] <= NORMALIZED_SPAN and 0 <= pair[1] <= NORMALIZED_SPAN):
            return None
        x = pair[0] * frame_w / NORMALIZED_SPAN
        y = pair[1] * frame_h / NORMALIZED_SPAN
    return (max(0, min(int(round(x)), frame_w - 1)),
            max(0, min(int(round(y)), frame_h - 1)))


# ---------------------------------------------------------------------------
# the consensus
# ---------------------------------------------------------------------------

def _lower_median(values: list[int]) -> int:
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def consensus(points: list[tuple[int, int]], samples: int,
              tolerance: int = TOLERANCE_PX) -> tuple[tuple[int, int] | None, float]:
    """The agreed point and the agreement score (cluster size / samples).

    The points are clustered greedily in a deterministic order: each point
    joins the first cluster whose representative is within ``tolerance``
    pixels of it, otherwise it starts a new one. The representative is the
    cluster's lower-median element. Two clusters of the same size are a
    REFUSAL, not an arbitrary tie-break.
    """
    usable = sorted((int(x), int(y)) for x, y in points)
    if not usable:
        return None, 0.0
    clusters: list[list[tuple[int, int]]] = []
    for point in usable:
        placed = False
        for cluster in clusters:
            rep = cluster[(len(cluster) - 1) // 2]
            if math.dist(point, rep) <= tolerance:
                cluster.append(point)
                placed = True
                break
        if not placed:
            clusters.append([point])
    best = max(len(cluster) for cluster in clusters)
    winners = [cluster for cluster in clusters if len(cluster) == best]
    if len(winners) > 1:
        return None, 0.0
    cluster = winners[0]
    rep = cluster[(len(cluster) - 1) // 2]
    total = int(samples) if samples else len(usable)
    return rep, (len(cluster) / total if total else 0.0)


# ---------------------------------------------------------------------------
# the backend exchange
# ---------------------------------------------------------------------------

def _model_answer(raw: Any) -> dict:
    """The model's own object, wherever the backend put it."""
    if not isinstance(raw, dict):
        return {}
    choices = raw.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        message = choices[0].get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, str) and content.strip():
            try:
                decoded = json.loads(content)
            except (TypeError, ValueError):
                decoded = None
            if isinstance(decoded, dict):
                return decoded
    for key in ("data", "result"):
        nested = raw.get(key)
        if isinstance(nested, dict):
            return nested
    return raw


def _raw_point(answer: dict) -> Any:
    for key in ("point", "point_2d"):
        if key in answer:
            return answer[key]
    if "x" in answer and "y" in answer:
        return (answer["x"], answer["y"])
    if "bbox" in answer:
        # The bbox handler lives in the coordinate adapter, so the box is
        # handed over in the shape it expects.
        return {"bbox": answer["bbox"]}
    return None


def _model_size(answer: dict) -> tuple[int, int] | None:
    """The image size the backend reported, or None when it is unusable.

    A JSON number may decode to a non-finite float (``1e999`` is infinity),
    and ``int(float("inf"))`` raises ``OverflowError`` - which is neither a
    ``TypeError`` nor a ``ValueError``. Such a dimension is malformed
    backend data, so it is refused here rather than allowed to escape the
    answer path.
    """
    for key in ("model_size", "image_size"):
        value = answer.get(key)
        if isinstance(value, (list, tuple)) and len(value) == 2:
            width = _as_integer(value[0])
            height = _as_integer(value[1])
            if width is None or height is None:
                return None
            return (width, height)
    return None


def _request_instruction(coord_format: str) -> str:
    """The instruction that matches the CONFIGURED adapter.

    The instruction and the adapter must agree: a model asked for pixels
    whose answer is read as normalized coordinates (or the other way round)
    would be silently mislocated, and a confirmed click would then act on
    the wrong point. The grammar is therefore selected by the SAME
    ``coord_format`` the adapter reads.
    """
    if coord_format == "qwen25vl":
        return (
            "Point at the target in this image. Answer with JSON: "
            '{"found": true, "point": [x, y], "model_size": [w, h]} where x and '
            "y are PIXELS in the image you were given and model_size is the "
            'size of that image, or {"found": false} if it is not there.'
        )
    return (
        "Point at the target in this image. Answer with JSON: "
        '{"found": true, "point": [x, y]} where x and y are NORMALIZED to '
        "0..1000 (0 is the left edge, 1000 the right edge), or "
        '{"found": false} if it is not there.'
    )


def _endpoint(grounder: GrounderConfig, target: str, image_b64: str
              ) -> tuple[str, dict, dict]:
    """The request URL, payload and headers for one sample."""
    url = grounder.base_url.rstrip("/") + "/chat/completions"
    instruction = _request_instruction(grounder.coord_format)
    payload = {
        "model": grounder.model,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text",
                 "text": f"{instruction} The target is: {target}."},
                {"type": "image_url",
                 "image_url": {"url": f"data:image/png;base64,{image_b64}"}},
            ],
        }],
    }
    headers = {"Content-Type": "application/json"}
    if grounder.api_key_env:
        api_key = os.environ.get(grounder.api_key_env, "")
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    return url, payload, headers


def _png_bytes(image: Any) -> bytes:
    """Encode an image as PNG for the request.

    The frame is already an in-memory image (the console layer's Frame is a
    PIL Image subclass), so it is saved directly - it is never re-opened
    from a path or a buffer.
    """
    buffer = io.BytesIO()
    image.convert("RGB").save(buffer, format="PNG")
    return buffer.getvalue()


def _annotated_crop(image: Any, point: tuple[int, int]) -> bytes:
    """The crop with the located point marked, as PNG bytes.

    The mark is drawn on a COPY: the pixels the backend saw are the pixels
    it must keep seeing, and the annotation is for the CALLER.
    """
    from PIL import ImageDraw

    marked = image.copy()
    draw = ImageDraw.Draw(marked)
    x, y = int(point[0]), int(point[1])
    radius = ANNOTATION_RADIUS_PX
    draw.rectangle((x - radius, y - radius, x + radius, y + radius),
                   outline=(255, 0, 0), width=3)
    return _png_bytes(marked)


# ---------------------------------------------------------------------------
# the observation seam
# ---------------------------------------------------------------------------

def _empty_frame() -> dict[str, Any]:
    return {"vm_id": "", "vm_name": "", "frame_hash": "", "width": 0,
            "height": 0, "boot_epoch": None, "content_rect": None,
            "captured_at": None, "used_fallback": False,
            "head_resolution": None}


def _head_of(value: Any) -> tuple[int, int] | None:
    """The head resolution a metadata block carries, in either shape."""
    if value is None:
        return None
    if isinstance(value, dict):
        try:
            return int(value["horizontal"]), int(value["vertical"])
        except (KeyError, TypeError, ValueError):
            return None
    if isinstance(value, (list, tuple)) and len(value) == 2:
        try:
            return int(value[0]), int(value[1])
        except (TypeError, ValueError):
            return None
    return None


def _observe(cfg: Config, vm_name: str, vm_id: str):
    """Capture the frame and return it with its OWN identity.

    The identity comes from the CAPTURE's metadata, never from a separate
    resolve: a second read could name a different VM than the one that was
    actually photographed.

    The head the mapping uses is the CAPTURE's own head, and BOTH the
    display read and the capture must report one: a frame whose head is
    unknown cannot be mapped into head space, and an identity conversion
    would silently produce a point in the wrong coordinate system. A
    capture that did not come back at the head's NATIVE resolution is
    refused for the same reason: a downsample is not a head-native
    observation, and grounding a small target in a downsampled frame
    misses it.
    """
    try:
        info = console_module.get_display_info(cfg, vm_name, vm_id)
    except console_module.ConsoleError as exc:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            f"the console display could not be read: {exc}") from None
    display_head = _head_of({
        "horizontal": info.get("head_horizontal"),
        "vertical": info.get("head_vertical"),
    })
    if display_head is None:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the console display head is unknown; a frame-to-head mapping "
            "cannot be proven")
    try:
        frame, meta = console_module.screenshot(
            cfg, vm_name, width=display_head[0], height=display_head[1],
            vm_id=vm_id)
    except console_module.ConsoleError as exc:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            f"the console capture failed: {exc}") from None
    if frame is None:
        raise GrounderError(STATUS_UNAVAILABLE,
                            "the console capture returned no frame")
    capture_head = _head_of(meta.get("head_resolution"))
    if capture_head is None:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the capture did not report the head it was taken against; a "
            "frame-to-head mapping cannot be proven")
    if capture_head != display_head:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the display head changed between the display read and the "
            "capture; the frame cannot be mapped to head space")
    captured = (int(meta.get("width") or 0), int(meta.get("height") or 0))
    if captured != capture_head:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the console capture did not come back at the head's native "
            "resolution; a downsample is not a head-native observation")
    identity = {
        "vm_id": str(meta.get("vm_id") or ""),
        "vm_name": str(meta.get("vm_name") or ""),
        "frame_hash": str(meta.get("frame_hash") or ""),
        "width": captured[0],
        "height": captured[1],
        "boot_epoch": info.get("boot_epoch"),
        "content_rect": meta.get("content_rect"),
        "captured_at": meta.get("captured_at"),
        "used_fallback": bool(meta.get("used_fallback")),
        "head_resolution": {"horizontal": capture_head[0],
                            "vertical": capture_head[1]},
    }
    # The content rectangle decides where the visible pixels are, so a
    # MALFORMED one is refused here - before the frame can leave the host -
    # instead of being parsed optimistically at each use.
    _content_rect(meta)
    return frame, meta, identity, capture_head


def _region_shape(region: list[int] | None) -> tuple[int, int, int, int] | None:
    """The caller's region, validated as a rectangle.

    ``None`` means "no region". Anything else must be FOUR integers: an
    EMPTY list is not "no region" — it is a region that describes nothing,
    and treating it as "no region" would send the WHOLE frame to the
    backend, which is exactly the bound the caller narrowed.
    """
    if region is None:
        return None
    if not isinstance(region, (list, tuple)) or len(region) != 4:
        raise ValueError(
            "the requested region must be [left, top, right, bottom]")
    for value in region:
        # A BOOLEAN is not an integer here (`bool` is an `int` subclass),
        # and a FRACTIONAL float is not one either: coercing either would
        # search a rectangle the caller did not ask for.
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                "the requested region must be [left, top, right, bottom] "
                "of four INTEGERS"
            )
    left, top, right, bottom = (int(v) for v in region)
    return left, top, right, bottom


def _validate_target(target: str) -> None:
    """The target's LENGTH, before anything is captured or sent.

    The target is interpolated into the request the backend receives, so
    an unbounded target would let a caller put an arbitrary amount of text
    into the prompt and into the egress. The limit is the caller's own
    mistake, so it is the repository's shared invalid-input fault.
    """
    if not isinstance(target, str):
        raise ValueError("the grounding target must be a string")
    if len(target) > MAX_TARGET_CHARS:
        raise ValueError(
            f"the grounding target must be at most {MAX_TARGET_CHARS} "
            "characters"
        )


def _validate_region_bounds(box: tuple[int, int, int, int], meta: dict) -> None:
    """The region's BOUNDS against the observed frame.

    A region that does not describe a rectangle inside the captured frame
    is the CALLER's mistake, not a backend fault: it raises the
    repository's shared invalid-input fault, so the public envelope says
    ``invalid`` instead of reporting a backend that was never asked. The
    check is local — it costs no backend round trip and no egress.
    """
    left, top, right, bottom = box
    width = int(meta.get("width") or 0)
    height = int(meta.get("height") or 0)
    if not (0 <= left < right <= width and 0 <= top < bottom <= height):
        raise ValueError(
            "the requested region is outside the captured frame")


def _crop(frame: Any, meta: dict, region: list[int] | None):
    """The part of the frame that may leave the host, and its offset.

    A region that does not describe a rectangle inside the captured frame
    is the CALLER's mistake, not a backend fault: it raises the
    repository's shared invalid-input fault, so the public envelope says
    ``invalid`` instead of reporting a backend that was never asked.
    """
    box = _region_shape(region)
    if box is None:
        return frame, (0, 0)
    _validate_region_bounds(box, meta)
    left, top, right, bottom = box
    return frame.crop((left, top, right, bottom)), (left, top)


def _content_rect(meta: dict) -> tuple[int, int, int, int] | None:
    """The capture's content rectangle, validated.

    A MALFORMED rectangle means the capture's metadata cannot be trusted
    for the frame-to-head mapping, so it is refused at the observation
    seam rather than parsed optimistically at each use.
    """
    rect = meta.get("content_rect")
    if rect is None:
        return None
    if not isinstance(rect, (list, tuple)) or len(rect) != 4:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the capture reported a malformed content rectangle")
    try:
        left, top, right, bottom = (int(v) for v in rect)
    except (TypeError, ValueError):
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the capture reported a malformed content rectangle") from None
    return left, top, right, bottom


def _in_content(point: tuple[int, int], meta: dict) -> bool:
    """Whether a frame-space point is on the CAPTURED CONTENT.

    A capture whose content rectangle is smaller than the frame (a letterbox
    band) has pixels that show nothing. A point in that band has no
    head-space meaning — the console layer refuses it — so the backend's
    answer is unusable rather than a point.
    """
    rect = _content_rect(meta)
    if rect is None:
        return True
    left, top, right, bottom = rect
    x, y = int(point[0]), int(point[1])
    return left <= x < right and top <= y < bottom


def _to_head(point: tuple[int, int], meta: dict,
             head: tuple[int, int] | None) -> tuple[int, int]:
    """Map a frame-space point into head space with the EXISTING mapping.

    There is no identity fallback: without a known head there is no head
    space to map into, and returning the frame coordinates would report a
    point in the wrong coordinate system as if it were a head-space one.
    """
    if head is None:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the frame-to-head mapping has no head to map into")
    try:
        return console_module._scale_to_head(
            point[0], point[1], int(meta.get("width") or 0),
            int(meta.get("height") or 0), head,
            content_rect=_content_rect(meta))
    except (console_module.ConsoleError, ValueError) as exc:
        # The console layer refuses a point that lands in a letterbox band
        # (it has no head-space meaning) and a malformed rectangle. Both
        # are unusable answers, not exceptions that escape the grounding
        # call with no audit row.
        raise GrounderError(STATUS_UNAVAILABLE, str(exc)) from None


# ---------------------------------------------------------------------------
# the audit row
# ---------------------------------------------------------------------------

def _elapsed_ms(started: float) -> int:
    """The milliseconds a call has taken so far.

    The grounding exchange is bounded by the aggregate deadline, so the
    elapsed time is the one number an operator needs to judge a call: a
    row that always said zero could not tell a nearly-spent budget from a
    call that never touched the backend.
    """
    return int((time.monotonic() - started) * 1000)


def _audit(cfg: Config, tool: str, vm_name: str, target: str,
           answer: dict, ok: bool | None = None, category: str = "read",
           error_class: str | None = None,
           duration_ms: int | None = None) -> None:
    """Record the grounding target and the structured result.

    The target is BOUNDED, the API key and the backend body never reach
    the row, and the row is written for EVERY terminal outcome. ``ok``
    overrides the answer's own flag - the click path passes the ACTION's
    outcome, so a click whose dispatch or settle failed is never audited
    as a success. The category names what the row did: a locate only
    READS, while a click dispatches console input.

    ``duration_ms`` is the elapsed time of the call this row records. It
    is measured, not assumed: the grounding exchange is bounded by the
    aggregate deadline, and a row that always said zero could not tell an
    operator whether the budget was nearly spent or never touched.
    """
    # The detail must survive a target that is not a string: the
    # invalid-target path audits the row BEFORE it re-raises, and
    # slicing a None would raise a TypeError there and replace the
    # shared invalid fault with an unrelated one.
    detail = (target[:TARGET_DETAIL_LIMIT]
              if isinstance(target, str) else str(target))
    result = {
        "status": answer.get("status", ""),
        "frame": answer.get("frame") or {},
    }
    point = answer.get("frame_point")
    if point is not None:
        result["point"] = [int(point[0]), int(point[1])]
    agreement = answer.get("agreement")
    if agreement is not None:
        result["agreement"] = float(agreement)
    region = answer.get("region")
    if region is not None:
        # The region the caller bounded is part of the structured result: it
        # names WHAT was searched, and it is the evidence that the bound was
        # honoured on every terminal path, not only on a located one.
        result["region"] = [int(v) for v in region]
    if "click_ok" in answer:
        result["click_ok"] = bool(answer["click_ok"])
        result["clicked"] = bool(answer.get("clicked"))
    if answer.get("click_error_class"):
        result["click_error_class"] = str(answer["click_error_class"])
    if answer.get("final_frame_error"):
        result["final_frame_error"] = str(answer["final_frame_error"])
    for key in ("before_hash", "after_hash", "stop_reason"):
        if answer.get(key):
            result[key] = str(answer[key])
    if error_class is None:
        error_class = str(answer.get("error_class") or "")
    auditlog.log_operation(
        tool=tool, vm_name=vm_name, category=category,
        ok=bool(answer.get("ok")) if ok is None else bool(ok),
        duration_ms=0 if duration_ms is None else int(duration_ms),
        error_class=str(error_class or ""),
        detail=detail, result=result)


# ---------------------------------------------------------------------------
# the public surface
# ---------------------------------------------------------------------------

def _failure(status: str, message: str, frame: dict[str, Any],
             error_class: str = "", region: list[int] | None = None) -> dict:
    answer = {"status": status, "ok": False,
              "error_class": error_class or status,
              "error": message, "frame": frame}
    if region is not None:
        # The region the caller bounded is reported on EVERY applicable
        # terminal answer, not only on the located one: it is the evidence
        # of what was searched, and it is what left the host.
        answer["region"] = [int(v) for v in region]
    return answer


def _transport_status(exc: BaseException) -> str:
    """The grounding status a transport failure maps to.

    ``httpx2``'s timeout exception does NOT subclass the builtin
    ``TimeoutError``, so the mapping is explicit.
    """
    import httpx2

    if isinstance(exc, httpx2.TimeoutException):
        return STATUS_TIMEOUT
    return STATUS_UNAVAILABLE


def _worse(current: str | None, candidate: str) -> str:
    """The status to report when two samples failed differently.

    A TIMEOUT outranks an unreachable backend: the backend was asked and
    did not answer in time, which is a different fault from "it is not
    there", and the caller must be able to tell them apart.
    """
    if current is None:
        return candidate
    if current == STATUS_TIMEOUT:
        return current
    if candidate == STATUS_TIMEOUT:
        return candidate
    return current


def _note_failure(failure: str | None, failure_class: str, candidate: str,
                  candidate_class: str) -> tuple[str, str]:
    """Record a failure and its class together.

    The class FOLLOWS the status: when a timeout wins — in either arrival
    order — the answer and the audit row say `timeout`, not the class of
    the failure that happened to arrive first. A status and a class that
    disagree are two readings of one fault, and the row would contradict
    the answer it records.
    """
    status = _worse(failure, candidate)
    if status == STATUS_TIMEOUT:
        return status, "timeout"
    if failure is None:
        return status, candidate_class
    return status, failure_class


def locate(cfg: Config, vm_name: str = "", target: str = "",
           *, region: list[int] | None = None, vm_id: str = "") -> dict:
    """Locate ``target`` on the VM's console and answer a point.

    Every terminal outcome - a refusal, a failed capture, a backend
    failure, a negative visual result and a located point alike - is
    AUDITED exactly once and carries the frame reference it is bound to.
    """
    grounder = cfg.grounder
    box: tuple[int, int, int, int] | None = None
    identity: dict[str, Any] | None = None
    started = time.monotonic()
    try:
        # The region's SHAPE is the caller's mistake and is checked BEFORE
        # the capture: an empty or malformed region must never be read as
        # "no region", which would send the whole frame to the backend.
        box = _region_shape(region)
        _validate_target(target)
        frame, meta, identity, head = _observe(cfg, vm_name, vm_id)
        if box is not None:
            # The region's BOUNDS are validated against the OBSERVED frame
            # before anything else happens - including the disabled arm,
            # which would otherwise answer `disabled` and carry an
            # out-of-frame region into the answer and the audit row. The
            # check is local: no backend round trip, no egress.
            _validate_region_bounds(box, meta)
    except GrounderError as exc:
        answer = _failure(exc.status, exc.message, exc.frame or _empty_frame(),
                          region=list(box) if box else None)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               duration_ms=_elapsed_ms(started))
        return answer
    except ValueError:
        # An invalid caller argument is the repository's shared invalid-input
        # fault: it is audited here and re-raised so the public envelope
        # says ``invalid`` rather than inventing a backend status.
        answer = _failure(STATUS_INVALID,
                           "the grounding request was invalid",
                           identity or _empty_frame(), error_class="invalid")
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               error_class="invalid", duration_ms=_elapsed_ms(started))
        raise
    except Exception as exc:
        # The console layer refused the observation - a policy denial (the VM
        # name is not allowed) or any other fault that is neither a
        # grounding status nor a caller argument. It is the shared fault the
        # public envelope carries, so it is AUDITED with that class and
        # re-raised: a refusal that leaves no row is a refusal the audit
        # trail never saw.
        error_class = _error_class(exc)
        answer = _failure(_fault_status(error_class), str(exc),
                           identity or _empty_frame(), error_class=error_class)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               ok=False, error_class=error_class,
               duration_ms=_elapsed_ms(started))
        raise
    if grounder is None:
        answer = _failure(
            STATUS_DISABLED,
            "no grounder block is configured", identity,
            region=list(box) if box else None)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               duration_ms=_elapsed_ms(started))
        return answer
    try:
        crop, offset = _crop(frame, meta, region)
    except ValueError as exc:
        answer = _failure(STATUS_INVALID, str(exc), identity,
                           error_class="invalid", region=list(box) if box else None)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               error_class="invalid", duration_ms=_elapsed_ms(started))
        raise
    # The model's point describes the CROP it was shown, so the adapter
    # maps into the crop's own space and the crop offset carries the
    # point back into the full frame.
    if box is not None:
        crop_size = (box[2] - box[0], box[3] - box[1])
    else:
        crop_size = (int(meta.get("width") or 0), int(meta.get("height") or 0))
    image_b64 = base64.b64encode(_png_bytes(crop)).decode("ascii")
    url, payload, headers = _endpoint(grounder, target, image_b64)
    deadline = time.monotonic() + float(grounder.timeout_s)
    samples = max(1, int(grounder.samples))
    points: list[tuple[int, int]] = []
    not_found = False
    failure: str | None = None
    failure_class = ""
    for _ in range(samples):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            failure, failure_class = _note_failure(
                failure, failure_class, STATUS_TIMEOUT, "timeout")
            break
        raw: Any = None
        failed: str | None = None
        failed_class = ""
        try:
            raw = _post_json(url, payload, headers, remaining)
        except GrounderError as exc:
            failed = exc.status
            # A GrounderError carries a grounding STATUS, not a shared
            # class. The class names the fault's ORIGIN, and every fault
            # raised by the seam is the BACKEND's: a timeout is a timeout,
            # and anything else (an oversized answer, an undecodable body)
            # is a transport fault. Copying the status into the class
            # would put a grounding status where the shared taxonomy
            # expects a class.
            failed_class = ("timeout" if exc.status == STATUS_TIMEOUT
                            else "transport")
        except Exception as exc:
            failed = _transport_status(exc)
            # The seam's faults are the BACKEND's, never the caller's: a
            # body that is not JSON is a backend protocol fault, not an
            # invalid argument. errors.classify maps every ValueError to
            # "invalid" (the caller's class), so the decode fault is
            # classed here instead.
            failed_class = ("timeout" if failed == STATUS_TIMEOUT
                            else "transport")
        # The deadline bounds the WHOLE exchange, and it is checked whether
        # the sample RETURNED or FAILED: a response (or a failure) that
        # arrives after the budget expired is not evidence, and a timeout
        # outranks the fault it arrived with.
        if time.monotonic() > deadline:
            failure, failure_class = _note_failure(
                failure, failure_class, STATUS_TIMEOUT, "timeout")
            break
        if failed is not None:
            failure, failure_class = _note_failure(
                failure, failure_class, failed, failed_class)
            continue
        try:
            decoded = _model_answer(raw)
        except Exception:
            # A malformed answer is a STATUS, never an escape: the terminal
            # path must end with an audited result.
            failure, failure_class = _note_failure(
                failure, failure_class, STATUS_UNAVAILABLE, "transport")
            continue
        found = decoded.get("found")
        if found is False:
            not_found = True
            continue
        if found is not True:
            # The answer grammar is `{"found": true, "point": [...]}`. An
            # answer with NO `found` field, or with one that is not the
            # boolean, is MALFORMED: it is not a negative result and it
            # must never become a click-eligible point.
            failure, failure_class = _note_failure(
                failure, failure_class, STATUS_UNAVAILABLE, "transport")
            continue
        try:
            model_size = _model_size(decoded)
        except Exception:
            model_size = None
        if model_size is None:
            # The image size is only the qwen25vl adapter's divisor; the
            # normalized adapter does not use it, so its absence is not a
            # reason to reject an otherwise usable answer.
            if grounder.coord_format == "qwen25vl":
                failure, failure_class = _note_failure(
                    failure, failure_class, STATUS_UNAVAILABLE, "transport")
                continue
            model_size = (0, 0)
        mapped = map_point(_raw_point(decoded),
                            coord_format=grounder.coord_format,
                            model_size=model_size,
                            frame_size=crop_size)
        if mapped is None:
            failure, failure_class = _note_failure(
                failure, failure_class, STATUS_UNAVAILABLE, "transport")
            continue
        frame_point = (mapped[0] + offset[0], mapped[1] + offset[1])
        if not _in_content(frame_point, meta):
            # The point lands in a letterbox band: those pixels show
            # nothing, so the answer has no head-space meaning. It is an
            # UNUSABLE answer, refused here rather than at the head
            # mapping, so the failure is a status and not an exception.
            failure, failure_class = _note_failure(
                failure, failure_class, STATUS_UNAVAILABLE, "transport")
            continue
        points.append(frame_point)
    if failure is not None:
        answer = _failure(failure,
                          "the grounding backend did not answer usably",
                          identity, error_class=failure_class,
                          region=list(box) if box else None)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               duration_ms=_elapsed_ms(started))
        return answer
    if not points:
        status = STATUS_NOT_FOUND if not_found else STATUS_LOW_CONFIDENCE
        message = ("the grounding backend reported no point for this target"
                   if not_found else
                   "the grounding backend's samples did not agree on a point")
        answer = _failure(status, message, identity,
                          region=list(box) if box else None)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               duration_ms=_elapsed_ms(started))
        return answer
    point, score = consensus(points, samples)
    # A strict MAJORITY of the CONFIGURED samples must agree (the score is
    # cluster_size / samples, so the majority is score > 0.5), and one
    # sample is never a consensus.
    if point is None or samples < 2 or score <= 0.5:
        answer = _failure(
            STATUS_LOW_CONFIDENCE,
            "the grounding backend's samples did not agree on a point",
            identity, region=list(box) if box else None)
        answer["agreement"] = score
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               duration_ms=_elapsed_ms(started))
        return answer
    try:
        head_point = _to_head(point, meta, head)
    except GrounderError as exc:
        answer = _failure(exc.status, exc.message, identity,
                          region=list(box) if box else None)
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
               duration_ms=_elapsed_ms(started))
        return answer
    answer = {
        "status": STATUS_LOCATED,
        "ok": True,
        "error_class": "",
        "frame_point": [int(point[0]), int(point[1])],
        "point": [int(v) for v in head_point],
        "agreement": score,
        "frame": identity,
        "backend": {"model": grounder.model,
                    "coord_format": grounder.coord_format},
    }
    if box is not None:
        answer["region"] = [int(v) for v in box]
    # The annotated crop is what the CALLER gets: the region the model
    # searched, with the agreed point marked on it.
    answer["annotated_crop"] = _annotated_crop(
        crop, (point[0] - offset[0], point[1] - offset[1]))
    _audit(cfg, "hyperv_console_locate", vm_name, target, answer,
           duration_ms=_elapsed_ms(started))
    return answer


def click_target(cfg: Config, vm_name: str = "", target: str = "",
                 *, region: list[int] | None = None, vm_id: str = "",
                 confirm: bool = False) -> dict:
    """Locate the target and click it, through the EXISTING console path.

    The click carries the FRAME-space point and the observed frame hash, so
    the console layer performs the only conversion inside its input lock
    and can refuse a frame that has moved on. A locate that did not agree
    on a point NEVER clicks, and an unconfirmed click is the shared POLICY
    fault, never a grounding status.

    EVERY exit is audited as a CLICK attempt - the refusal, the locate
    failure and the completed click alike - so the action's identity and
    outcome are never lost behind the locate's own row.
    """
    started = time.monotonic()
    if confirm is not True:
        exc = policy.PolicyDenied(
            "console_input",
            "the grounding click requires an explicit confirm: its "
            "coordinates are model-proposed")
        # The six grounding statuses describe a VISUAL ANSWER. A refused
        # click never produced one, so the row says `refused` — `disabled`
        # means one thing only: no grounder block is configured.
        answer = _failure(STATUS_REFUSED,
                          "the grounding click requires an explicit confirm",
                          _empty_frame(), error_class="policy")
        answer["clicked"] = False
        answer["click_ok"] = False
        answer["click_error_class"] = "policy"
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False, category="console_input", error_class="policy",
               duration_ms=_elapsed_ms(started))
        raise exc
    try:
        # The console_input category is checked HERE, before the capture and
        # before the frame can leave the host for the external backend: a
        # click the operator has not enabled must not cost a screen
        # capture, a backend round trip or an audit row that reads like an
        # attempt. The console layer enforces the same category on the
        # dispatch itself; this is the fail-fast in front of it.
        policy.require_category(
            cfg, "console_input",
            f"click the grounding target on '{vm_name}' console")
    except policy.PolicyDenied as exc:
        answer = _failure(STATUS_REFUSED, str(exc), _empty_frame(),
                          error_class="policy")
        answer["clicked"] = False
        answer["click_ok"] = False
        answer["click_error_class"] = "policy"
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False, category="console_input", error_class="policy",
               duration_ms=_elapsed_ms(started))
        raise
    try:
        located = locate(cfg, vm_name, target, region=region, vm_id=vm_id)
    except Exception as exc:
        # The locate audited its own terminal path; the CLICK attempt is a
        # separate action and gets its own row. Its marker follows the
        # shared class: an invalid region is `invalid`, not a grounding
        # status.
        error_class = _error_class(exc)
        answer = _failure(_fault_status(error_class),
                          f"the click path failed: {exc}",
                          _empty_frame(), error_class=error_class)
        answer["clicked"] = False
        answer["click_ok"] = False
        answer["click_error_class"] = error_class
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False, category="console_input", error_class=error_class,
               duration_ms=_elapsed_ms(started))
        raise
    if not located.get("ok"):
        # The locate refused. The CLICK attempt is still audited, so the row
        # says what was asked for and why nothing was dispatched.
        answer = dict(located, clicked=False, click_ok=False)
        answer.pop("annotated_crop", None)
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False, category="console_input",
               duration_ms=_elapsed_ms(started))
        return answer
    identity = located["frame"]
    frame_point = located["frame_point"]
    width = int(identity.get("width") or 0)
    height = int(identity.get("height") or 0)
    before_hash = str(identity.get("frame_hash") or "")
    dispatched = False
    try:
        click = console_module.click(
            cfg, vm_name, x=int(frame_point[0]), y=int(frame_point[1]),
            frame_width=width, frame_height=height, vm_id=vm_id,
            frame_hash=before_hash, commit_guard=True,
            verified_frame_hash=before_hash)
        dispatched = True
        wait = console_module.wait_frame_stable(
            cfg, vm_name, stable_ms=SETTLE_STABLE_MS,
            timeout_s=SETTLE_TIMEOUT_S, width=width, height=height,
            baseline_hash=before_hash, vm_id=vm_id)
    except Exception as exc:
        # The click may already have been dispatched; the row says so.
        error_class = _error_class(exc)
        answer = dict(located, ok=False, clicked=dispatched, click_ok=False,
                      click_error_class=error_class, error_class=error_class,
                      error=f"the click path failed: {exc}")
        answer.pop("annotated_crop", None)
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False, category="console_input", error_class=error_class,
               duration_ms=_elapsed_ms(started))
        raise
    answer = dict(located)
    answer.pop("annotated_crop", None)
    answer["clicked"] = True
    answer["click_ok"] = True
    answer["click"] = click
    answer["before_hash"] = before_hash
    answer["after_hash"] = str(wait.get("frame_hash") or "")
    answer["stop_reason"] = str(wait.get("stop_reason") or "")
    answer["stable"] = bool(wait.get("stable"))
    if click.get("head_x") is not None:
        answer["head_point"] = [int(click["head_x"]), int(click["head_y"])]
    # The settle's frame is the POST-CLICK frame the issue asks for. The
    # settle only carries an image on a STABLE outcome, so an unchanged or
    # deadline settle is completed with a fresh capture; if that capture
    # fails too, the answer says so rather than looking complete.
    final = wait.get("image")
    if final is not None:
        answer["final_frame"] = final
        answer["final_frame_hash"] = answer["after_hash"]
        answer["final_frame_source"] = "settle"
    else:
        try:
            # The fallback frame must belong to the VM that was CLICKED:
            # the capture is taken by the clicked frame's canonical vm_id,
            # and a frame that resolves to another VM is refused rather
            # than reported as this action's evidence.
            clicked_id = str((identity or {}).get("vm_id") or vm_id or "")
            final, final_meta, _fid, _fhead = _observe(
                cfg, vm_name, clicked_id)
            captured_id = str((_fid or {}).get("vm_id") or "")
            if captured_id and clicked_id and captured_id != clicked_id:
                raise GrounderError(
                    STATUS_UNAVAILABLE,
                    "the post-click frame belongs to a different VM")
        except GrounderError as exc:
            # The click DID happen; only the evidence is missing, so the
            # answer is an honest partial-action failure.
            answer["ok"] = False
            answer["click_ok"] = False
            answer["final_frame_error"] = exc.message
            answer["error"] = exc.message
            answer["error_class"] = _error_class(exc)
            _audit(cfg, "hyperv_console_click_target", vm_name, target,
                   answer, ok=False, category="console_input",
                   error_class=answer["error_class"],
                   duration_ms=_elapsed_ms(started))
            return answer
        except Exception as exc:
            # The click was ALREADY DISPATCHED and only the evidence is
            # missing, so this is the same honest partial-action failure -
            # but a fault that is neither a grounding status nor a caller
            # argument (a policy denial, a malformed capture request) must
            # not escape with the action unrecorded. The row says the click
            # happened, so a caller that retries sees why.
            error_class = _error_class(exc)
            answer["ok"] = False
            answer["click_ok"] = False
            answer["final_frame_error"] = str(exc)
            answer["error"] = str(exc)
            answer["error_class"] = error_class
            answer["click_error_class"] = error_class
            _audit(cfg, "hyperv_console_click_target", vm_name, target,
                   answer, ok=False, category="console_input",
                   error_class=error_class,
                   duration_ms=_elapsed_ms(started))
            return answer
        answer["final_frame"] = final
        answer["final_frame_hash"] = str(final_meta.get("frame_hash") or "")
        answer["final_frame_identity"] = {
            "vm_id": str(final_meta.get("vm_id") or ""),
            "vm_name": str(final_meta.get("vm_name") or ""),
            "width": int(final_meta.get("width") or 0),
            "height": int(final_meta.get("height") or 0),
        }
        answer["final_frame_source"] = "capture"
    _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
           category="console_input", duration_ms=_elapsed_ms(started))
    return answer
