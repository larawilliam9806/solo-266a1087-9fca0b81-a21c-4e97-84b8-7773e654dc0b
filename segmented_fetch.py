"""Segmented dual-stack fetch rehearsal.

The operator picks one artifact version.  That version's manifest (length,
strong ETag and SHA-256) is the source of truth.  IPv6 and IPv4 then fetch
one half each **in parallel**, through two independently TLS-verified
connections, while the bytes are spooled to disk:

1. Preflight.  Each route opens a verified TLS connection, sends a ``GET``
   with no ``Range`` and must answer ``200`` with the manifest's strong
   ``ETag`` (and the manifest length, when advertised).  A route serving a
   different version is rejected before any body bytes move.
2. Segmented fetch.  Both routes request their half with ``Range:
   bytes=...`` in parallel.  Each response must be ``206``, carry the
   manifest ETag, the exact ``Content-Range`` for its half, and a
   ``Content-Length`` equal to the half length; the client counts the body
   bytes it actually reads and will not accept less.
3. Verification.  The halves are concatenated on disk; the result's
   length and SHA-256 must match the manifest.  Only then is the combined
   file offered for download.

Every failure names the route and the reason, deletes this round's
temporary files, and leaves the page ready for another attempt.  No buffer
exceeds 64 KiB, so memory does not grow with the artifact size.
"""

from __future__ import annotations

import hashlib
import os
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field

BLOCK = 64 * 1024
CONNECT_TIMEOUT = 5.0
ROUTE_TIMEOUT = 20.0
MAX_HEADER_BYTES = 256 * 1024

READY = "ready"
FETCHING = "fetching"
OK = "ok"
FAILED = "failed"
ABANDONED = "abandoned"
NOT_RUN = "not_run"

FAIL_VERSION = "version_mismatch"
FAIL_STATUS = "unexpected_status"
FAIL_RANGE = "bad_content_range"
FAIL_SHORT = "short_body"
FAIL_TRANSFER = "transfer_interrupted"
FAIL_TLS = "tls_failed"
FAIL_TIMEOUT = "timeout"
FAIL_CANCELLED = "cancelled"

REASON_TEXT = {
    FAIL_VERSION: "该路返回的版本与清单不符",
    FAIL_STATUS: "该路返回的 HTTP 状态不是 206 / 200",
    FAIL_RANGE: "该路返回的 Content-Range 或 Content-Length 与请求区间不符",
    FAIL_SHORT: "该路正文实收字节数与区间不一致",
    FAIL_TRANSFER: "该路传输中断或不完整",
    FAIL_TLS: "该路 TLS 连接或证书校验失败",
    FAIL_TIMEOUT: "该路在时限内未完成",
    FAIL_CANCELLED: "另一路已失败，本轮终止该路",
}


class FetchError(Exception):
    """A route failed; carries the machine reason and a page-facing detail."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass
class RouteSpec:
    family: str
    label: str
    target: tuple[str, int]
    start: int
    end: int  # inclusive
    total: int
    part_path: str

    @property
    def length(self) -> int:
        return self.end - self.start + 1

    @property
    def content_range(self) -> str:
        return f"bytes {self.start}-{self.end}/{self.total}"

    @property
    def range_header(self) -> str:
        """RFC 7233 request syntax (``bytes=`` with an equals sign)."""
        return f"bytes={self.start}-{self.end}"


@dataclass
class RouteResult:
    family: str
    label: str
    status: str = NOT_RUN
    reason: str = ""
    detail: str = ""
    requested_range: str = ""
    content_range: str = ""
    content_length: int | None = None
    status_code: int | None = None
    received: int = 0  # body bytes committed to disk
    bytes_read: int = 0  # body bytes read off the wire
    etag: str = ""
    elapsed_ms: float | None = None
    first_byte_ms: float | None = None
    sha256: str = ""
    failed_at: float | None = field(default=None, repr=False, compare=False)

    def as_dict(self) -> dict:
        return {
            "family": self.family,
            "label": self.label,
            "status": self.status,
            "reason": self.reason,
            "reason_text": REASON_TEXT.get(self.reason, ""),
            "detail": self.detail,
            "requested_range": self.requested_range,
            "content_range": self.content_range,
            "content_length": self.content_length,
            "status_code": self.status_code,
            "received": self.received,
            "bytes_read": self.bytes_read,
            "etag": self.etag,
            "elapsed_ms": self.elapsed_ms,
            "first_byte_ms": self.first_byte_ms,
            "sha256": self.sha256,
        }


@dataclass
class FetchResult:
    ok: bool
    version: dict
    routes: list[dict]
    combined_path: str | None = None
    combined_length: int = 0
    combined_sha256: str = ""
    download_name: str = ""
    reason: str = ""
    reason_text: str = ""
    detail: str = ""
    failed_route: str = ""
    duration_ms: float = 0.0
    cleanup: str = ""
    timeline: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "version": self.version,
            "routes": self.routes,
            "combined_length": self.combined_length,
            "combined_sha256": self.combined_sha256,
            "download_name": self.download_name,
            "reason": self.reason,
            "reason_text": self.reason_text,
            "detail": self.detail,
            "failed_route": self.failed_route,
            "duration_ms": self.duration_ms,
            "cleanup": self.cleanup,
            "timeline": self.timeline,
        }


class SegmentedFetch:
    """One dual-route segmented fetch round, staged entirely on disk."""

    def __init__(
        self,
        artifact,
        routes: list[RouteSpec],
        ca_file: str,
        staging_dir: str,
        filename: str,
        on_progress=None,
        timeout: float = ROUTE_TIMEOUT,
        server_name: str | None = None,
    ) -> None:
        self.artifact = artifact
        self.routes = routes
        self._ca_file = ca_file
        self.staging_dir = staging_dir
        self.filename = filename
        self.on_progress = on_progress or (lambda result: None)
        self.timeout = timeout
        self.server_name = server_name
        self.results = {route.family: RouteResult(route.family, route.label) for route in routes}
        self._started = time.monotonic()
        self._timeline: list[dict] = []
        self._timeline_lock = threading.Lock()
        self._cancel = threading.Event()
        self._streams: set[_VerifiedStream] = set()
        self._streams_lock = threading.Lock()
        self._failure_lock = threading.Lock()
        self._first_failure: str | None = None
        self._segment_phase = False

    # -- logging -----------------------------------------------------------
    def log(self, message: str) -> None:
        with self._timeline_lock:
            self._timeline.append(
                {
                    "at_ms": round((time.monotonic() - self._started) * 1000, 1),
                    "message": message,
                }
            )

    def elapsed_ms(self) -> float:
        return round((time.monotonic() - self._started) * 1000, 1)

    # -- main --------------------------------------------------------------
    def run(self) -> FetchResult:
        manifest = self.artifact.manifest()
        self.log(
            f"选定 {self.artifact.version}：{self.artifact.length} 字节，"
            f"ETag {self.artifact.etag}"
        )
        failures: list[tuple[str, FetchError]] = []
        for route in self.routes:
            try:
                self._preflight(route)
            except FetchError as exc:
                self._fail(self.results[route.family], exc.reason, exc.detail)
                failures.append((route.family, exc))
            except Exception as exc:  # defensive: keep the round reportable
                error = FetchError(FAIL_TRANSFER, f"{type(exc).__name__}: {exc}")
                self._fail(self.results[route.family], error.reason, error.detail)
                failures.append((route.family, error))

        if not failures:
            self._segment_phase = True
            threads = [
                threading.Thread(
                    target=self._segment_guarded,
                    args=(route,),
                    name=f"fetch-{route.family}",
                    daemon=True,
                )
                for route in self.routes
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(self.timeout + 1.0)
            if any(thread.is_alive() for thread in threads):
                self._cancel.set()
                self._abort_streams()
                for thread in threads:
                    thread.join(1.0)
            for route in self.routes:
                result = self.results[route.family]
                if result.status in (READY, FETCHING, NOT_RUN):
                    self._fail(
                        result,
                        FAIL_TIMEOUT,
                        f"该路没有在 {self.timeout:.0f} 秒内完成",
                    )
            failed = [
                (self.results[route.family].failed_at or 0.0, route.family)
                for route in self.routes
                if self.results[route.family].status == FAILED
            ]
            for _, family in sorted(failed):
                result = self.results[family]
                failures.append((family, FetchError(result.reason, result.detail)))

        if failures:
            family, error = failures[0]
            return self._finish_failure(family, error, manifest)

        combined_path = os.path.join(self.staging_dir, self.filename)
        try:
            digest, length = _combine(combined_path, [route.part_path for route in self.routes])
        except OSError as exc:
            return self._finish_failure(
                "combined",
                FetchError(FAIL_TRANSFER, f"合包失败：{type(exc).__name__}: {exc}"),
                manifest,
            )
        self.log(f"磁盘合包完成：{length} 字节，SHA-256 {digest}")
        if length != self.artifact.length:
            return self._finish_failure(
                "combined",
                FetchError(
                    FAIL_SHORT,
                    f"合包长度 {length} 与清单 {self.artifact.length} 不符",
                ),
                manifest,
            )
        if digest != self.artifact.sha256:
            return self._finish_failure(
                "combined",
                FetchError(
                    FAIL_VERSION,
                    f"合包 SHA-256 {digest} 与清单 {self.artifact.sha256} 不符",
                ),
                manifest,
            )
        self.log("整包摘要吻合，开放下载")
        self._remove_parts()
        return FetchResult(
            ok=True,
            version=manifest,
            routes=[self.results[route.family].as_dict() for route in self.routes],
            combined_path=combined_path,
            combined_length=length,
            combined_sha256=digest,
            download_name=self.filename,
            duration_ms=self.elapsed_ms(),
            cleanup=f"分片已合并并删除；整包暂存于 {os.path.dirname(combined_path)}",
            timeline=list(self._timeline),
        )

    # -- preflight ---------------------------------------------------------
    def _preflight(self, route: RouteSpec) -> None:
        result = self.results[route.family]
        result.status = READY
        result.requested_range = "（不带 Range，版本探测）"
        started = time.monotonic()
        self.log(f"{route.label} 预检：经 TLS 校验后发送 HEAD 探测版本")
        with self._stream(route) as stream:
            stream.send(request_bytes(route, self.server_name, None, method="HEAD"))
            response = stream.read_headers()
        result.elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        result.status_code = response.status
        result.content_range = response.headers.get("content-range", "")
        result.content_length = _content_length(response.headers)
        result.etag = response.headers.get("etag", "")
        if response.status != 200:
            raise FetchError(FAIL_STATUS, f"版本探测返回 {response.status}，应为 200")
        if not _strong_etag(result.etag):
            raise FetchError(FAIL_VERSION, "版本探测响应没有强 ETag")
        if result.etag != self.artifact.etag:
            raise FetchError(
                FAIL_VERSION,
                f"该路提供 {result.etag}，清单要求 {self.artifact.etag}",
            )
        if result.content_length is not None and result.content_length != self.artifact.length:
            raise FetchError(
                FAIL_VERSION,
                f"该路版本长度 {result.content_length}，清单为 {self.artifact.length}",
            )
        self.log(f"{route.label} 预检通过：与清单为同一版本 {self.artifact.version}")

    # -- segmented fetch ---------------------------------------------------
    def _segment_guarded(self, route: RouteSpec) -> None:
        try:
            self._segment(route)
        except FetchError as exc:
            self._fail(self.results[route.family], exc.reason, exc.detail)
        except Exception as exc:  # defensive
            self._fail(
                self.results[route.family],
                FAIL_TRANSFER,
                f"{type(exc).__name__}: {exc}",
            )

    def _segment(self, route: RouteSpec) -> None:
        result = self.results[route.family]
        result.status = FETCHING
        result.requested_range = route.content_range
        result.received = 0
        result.bytes_read = 0
        self._notify(result)
        started = time.monotonic()
        self.log(f"{route.label} 并行拉取 {route.content_range}")
        try:
            part = open(route.part_path, "wb")
        except OSError as exc:
            raise FetchError(FAIL_TRANSFER, f"无法创建暂存文件：{exc}") from exc
        with part:
            with self._stream(route) as stream:
                stream.send(request_bytes(route, self.server_name, route.range_header))
                response = stream.read_headers()
                result.status_code = response.status
                result.content_range = response.headers.get("content-range", "")
                result.content_length = _content_length(response.headers)
                result.etag = response.headers.get("etag", "")
                self._check_segment(route, result, response)
                stream.pump(
                    part, result, self._cancel, started, pending=response.pending
                )
        result.elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        expected = route.length
        if result.received != expected:
            raise FetchError(
                FAIL_SHORT,
                f"正文实收 {result.received} 字节，区间应为 {expected} 字节",
            )
        digest = _sha256_range(route.part_path, 0, expected - 1)
        if digest != _sha256_range(self.artifact.path, route.start, route.end):
            raise FetchError(
                FAIL_VERSION,
                f"该路字节的 SHA-256 {digest} 与清单中该区间的摘要不符",
            )
        result.sha256 = digest
        result.status = OK
        self.log(f"{route.label} 该半包校验通过：磁盘 {result.received} 字节")
        self._notify(result)

    def _check_segment(self, route: RouteSpec, result: RouteResult, response: _Response) -> None:
        if response.status != 206:
            raise FetchError(FAIL_STATUS, f"该路返回 {response.status}，应为 206")
        if not _strong_etag(result.etag) or result.etag != self.artifact.etag:
            raise FetchError(
                FAIL_VERSION,
                f"该路 ETag {result.etag or '(缺失)'} 与清单 {self.artifact.etag} 不符",
            )
        actual_range = response.headers.get("content-range", "")
        if actual_range != route.content_range:
            raise FetchError(
                FAIL_RANGE,
                f"该路返回 {actual_range or '(缺失)'}，应为 {route.content_range}",
            )
        if result.content_length != route.length:
            raise FetchError(
                FAIL_RANGE,
                f"该路 Content-Length {result.content_length}，区间应为 {route.length} 字节",
            )

    # -- failure / cleanup -------------------------------------------------
    def _fail(self, result: RouteResult, reason: str, detail: str) -> None:
        if result.status in (OK, FAILED, ABANDONED):
            return
        with self._failure_lock:
            first = self._first_failure
            if self._segment_phase and first is not None and first != result.family:
                # Another half already failed; this route was cut short by the
                # cancellation rather than by a fault of its own.
                result.status = ABANDONED
                result.reason = FAIL_CANCELLED
                result.detail = f"另一路（{first}）先失败，本轮终止该路"
                self._cancel.set()
                self._abort_streams()
                self.log(f"{result.label} 终止：{result.detail}")
                return
            if first is None:
                self._first_failure = result.family
        result.status = ABANDONED if reason == FAIL_CANCELLED else FAILED
        result.reason = reason
        result.detail = detail
        result.failed_at = time.monotonic()
        self._cancel.set()
        self._abort_streams()
        self.log(f"{result.label} 失败：{REASON_TEXT.get(reason, reason)}：{detail}")

    def _notify(self, result: RouteResult) -> None:
        try:
            self.on_progress(result.as_dict())
        except Exception:
            pass

    def _stream(self, route: RouteSpec) -> _VerifiedStream:
        stream = _open_verified_stream(
            route, self._ca_file, self.server_name, self.timeout
        )
        with self._streams_lock:
            self._streams.add(stream)
        return _TrackedStream(self, stream)

    def _release(self, stream: "_VerifiedStream") -> None:
        with self._streams_lock:
            self._streams.discard(stream)

    def _abort_streams(self) -> None:
        with self._streams_lock:
            streams = list(self._streams)
        for stream in streams:
            stream.abort()

    def _finish_failure(
        self, failed_route: str, error: FetchError, manifest: dict
    ) -> FetchResult:
        for result in self.results.values():
            if result.status in (READY, FETCHING):
                result.status = ABANDONED
                result.detail = result.detail or "本轮已终止，该路未完成"
        self.log("本轮失败，删除本轮临时文件")
        cleanup = self._wipe_staging()
        return FetchResult(
            ok=False,
            version=manifest,
            routes=[self.results[route.family].as_dict() for route in self.routes],
            reason=error.reason,
            reason_text=REASON_TEXT.get(error.reason, error.reason),
            detail=error.detail,
            failed_route=failed_route,
            duration_ms=self.elapsed_ms(),
            cleanup=cleanup,
            timeline=list(self._timeline),
        )

    def _remove_parts(self) -> None:
        for route in self.routes:
            _remove_quietly(route.part_path)

    def _wipe_staging(self) -> str:
        self._remove_parts()
        _remove_quietly(os.path.join(self.staging_dir, self.filename))
        # A failed round has nothing worth keeping, so the round directory
        # itself goes too rather than leaving empty debris behind.
        try:
            os.rmdir(self.staging_dir)
        except OSError:
            pass
        return f"已删除本轮临时文件（{os.path.basename(self.staging_dir)}/）"


class _TrackedStream:
    """Registers a verified stream with the round so it can be aborted."""

    def __init__(self, fetch: SegmentedFetch, stream: _VerifiedStream) -> None:
        self._fetch = fetch
        self._stream = stream

    def __enter__(self) -> _VerifiedStream:
        return self._stream

    def __exit__(self, *exc) -> None:
        self._fetch._release(self._stream)
        self._stream.close()


class _VerifiedStream:
    """A blocking TLS socket with a hard per-read timeout."""

    def __init__(self, tls: ssl.SSLSocket) -> None:
        self.tls = tls
        self.closed = False

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.tls.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.tls.close()
        except OSError:
            pass

    def abort(self) -> None:
        self.close()

    def send(self, payload: bytes) -> None:
        try:
            self.tls.sendall(payload)
        except (ssl.SSLError, OSError) as exc:
            raise FetchError(FAIL_TRANSFER, f"发送请求失败：{_error_text(exc)}") from exc

    def _recv(self, limit: int) -> bytes:
        try:
            data = self.tls.recv(min(BLOCK, limit))
        except socket.timeout as exc:
            raise FetchError(FAIL_TIMEOUT, "读取超时") from exc
        except (ssl.SSLError, OSError) as exc:
            raise FetchError(
                FAIL_TRANSFER, f"读取失败：{_error_text(exc)}"
            ) from exc
        return data

    def read_headers(self) -> "_Response":
        raw = b""
        while b"\r\n\r\n" not in raw and b"\n\n" not in raw:
            if len(raw) > MAX_HEADER_BYTES:
                raise FetchError(FAIL_TRANSFER, "响应头过大")
            data = self._recv(MAX_HEADER_BYTES - len(raw))
            if not data:
                raise FetchError(FAIL_TRANSFER, "连接在响应头到达前关闭")
            raw += data
        head, sep, rest = raw.partition(b"\r\n\r\n")
        if not sep:
            head, sep, rest = raw.partition(b"\n\n")
        lines = head.replace(b"\r\n", b"\n").split(b"\n")
        status_line = lines[0].decode("latin-1") if lines else ""
        try:
            status = int(status_line.split(" ")[1])
        except (IndexError, ValueError):
            raise FetchError(FAIL_TRANSFER, f"响应状态行无法解析：{status_line!r}")
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            if not colon:
                continue
            headers[name.strip().lower().decode("latin-1")] = value.strip().decode("latin-1")
        return _Response(status, headers, rest)

    def pump(
        self,
        handle,
        result: RouteResult,
        cancel: threading.Event,
        started: float,
        pending: bytes = b"",
    ) -> None:
        """Copy body bytes from the socket to disk in bounded chunks."""
        remaining = result.content_length
        if remaining is None:
            raise FetchError(FAIL_RANGE, "响应没有可用的 Content-Length")
        account = pending[:remaining]
        if account:
            handle.write(account)
            handle.flush()
            result.bytes_read += len(account)
            result.received += len(account)
            remaining -= len(account)
            if result.first_byte_ms is None:
                result.first_byte_ms = round((time.monotonic() - started) * 1000, 1)
        while remaining > 0:
            if cancel.is_set():
                raise FetchError(FAIL_CANCELLED, "另一路已失败，本轮终止该路")
            chunk = self._recv(remaining)
            if not chunk:
                raise FetchError(
                    FAIL_TRANSFER,
                    f"正文传输中断：连接提前关闭，尚缺 {remaining} 字节",
                )
            if result.first_byte_ms is None:
                result.first_byte_ms = round((time.monotonic() - started) * 1000, 1)
            handle.write(chunk)
            handle.flush()
            result.bytes_read += len(chunk)
            result.received += len(chunk)
            remaining -= len(chunk)


class _Response:
    def __init__(self, status: int, headers: dict[str, str], pending: bytes) -> None:
        self.status = status
        self.headers = headers
        self.pending = pending


def _open_verified_stream(
    route: RouteSpec, ca_file: str, server_name: str | None, timeout: float
) -> _VerifiedStream:
    """Connect, then complete a verified TLS handshake before any request."""
    try:
        sock = socket.socket(
            socket.AF_INET6 if route.family == "ipv6" else socket.AF_INET,
            socket.SOCK_STREAM,
        )
    except OSError as exc:
        raise FetchError(FAIL_TLS, f"无法创建 socket：{exc}") from exc
    sock.setblocking(True)
    sock.settimeout(CONNECT_TIMEOUT)
    try:
        sock.connect(route.target)
    except (OSError, socket.timeout) as exc:
        _close_quietly(sock)
        raise FetchError(FAIL_TLS, f"连接失败：{_error_text(exc)}") from exc
    context = ssl.create_default_context(cafile=ca_file)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    hostname = server_name or ("::1" if route.family == "ipv6" else "127.0.0.1")
    try:
        tls = context.wrap_socket(sock, server_hostname=hostname)
    except ssl.SSLCertVerificationError as exc:
        _close_quietly(sock)
        raise FetchError(FAIL_TLS, f"证书校验失败：{exc.verify_message}") from exc
    except (ssl.SSLError, OSError) as exc:
        _close_quietly(sock)
        raise FetchError(FAIL_TLS, f"TLS 握手失败：{_error_text(exc)}") from exc
    tls.settimeout(timeout)
    return _VerifiedStream(tls)


def request_bytes(
    route: RouteSpec,
    server_name: str | None,
    range_header: str | None,
    method: str = "GET",
) -> bytes:
    lines = [
        f"{method} /artifact HTTP/1.1",
        f"Host: {server_name or 'rehearsal.local'}",
        "Connection: close",
    ]
    if range_header:
        lines.append(f"Range: {range_header}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


# -- disk / header helpers -------------------------------------------------
def _strong_etag(value: str | None) -> bool:
    return bool(value) and not value.startswith("W/")


def _content_length(headers: dict[str, str]) -> int | None:
    value = headers.get("content-length")
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _error_text(exc: BaseException) -> str:
    if isinstance(exc, ssl.SSLEOFError):
        return "对端未完成传输即关闭"
    if isinstance(exc, ssl.SSLError):
        return f"TLS 错误 {exc.reason or type(exc).__name__}"
    if isinstance(exc, socket.timeout):
        return "超时"
    return f"{type(exc).__name__}: {exc}"


def _sha256_range(path: str, start: int, end: int) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        handle.seek(start)
        remaining = end - start + 1
        while remaining > 0:
            chunk = handle.read(min(BLOCK, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def _combine(target: str, parts: list[str]) -> tuple[str, int]:
    """Concatenate part files into ``target`` and hash the result."""
    tmp = f"{target}.tmp"
    digest = hashlib.sha256()
    length = 0
    try:
        with open(tmp, "wb") as out:
            for part in parts:
                with open(part, "rb") as handle:
                    while True:
                        chunk = handle.read(BLOCK)
                        if not chunk:
                            break
                        out.write(chunk)
                        digest.update(chunk)
                        length += len(chunk)
        os.replace(tmp, target)
    finally:
        _remove_quietly(tmp)
    return digest.hexdigest(), length


def _remove_quietly(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def _close_quietly(sock: socket.socket) -> None:
    try:
        sock.close()
    except OSError:
        pass
