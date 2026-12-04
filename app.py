"""Artifact-site IPv6 cutover rehearsal page.

The operator opens the page, sets per-endpoint behaviour for two local TLS
endpoints (one IPv6, one IPv4), runs a round and sees what each connection
did and how many download requests each endpoint actually received.
"""

from __future__ import annotations

import os
import shutil
import socket
import ssl
import threading
import uuid
from dataclasses import dataclass

from flask import Flask, jsonify, render_template, request, send_file

from artifacts import ArtifactStore
from certs import CertificateInfo, ensure_certificates, make_self_signed
from dialer import DialRound
from segmented_fetch import RouteSpec, SegmentedFetch
from tls_endpoint import EndpointProfile, TLSEndpoint

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_INSTANCE = os.path.join(BASE_DIR, "instance")


def default_settings() -> dict:
    """Settings that can be overridden through the environment."""
    return {
        "ipv6_host": os.environ.get("REHEARSAL_IPV6_HOST", "::1"),
        "ipv4_host": os.environ.get("REHEARSAL_IPV4_HOST", "127.0.0.1"),
        "ipv6_port": int(os.environ.get("REHEARSAL_IPV6_PORT", "0")),
        "ipv4_port": int(os.environ.get("REHEARSAL_IPV4_PORT", "0")),
        "backup_delay": float(os.environ.get("REHEARSAL_BACKUP_DELAY", "0.30")),
        "total_deadline": float(os.environ.get("REHEARSAL_TOTAL_DEADLINE", "3.0")),
        "instance_dir": os.environ.get("REHEARSAL_INSTANCE_DIR", DEFAULT_INSTANCE),
        "host": os.environ.get("REHEARSAL_HOST", "127.0.0.1"),
        "port": int(os.environ.get("REHEARSAL_PORT", "5000")),
        "artifact_size": int(os.environ.get("REHEARSAL_ARTIFACT_SIZE", str(1 << 20))),
        "fetch_timeout": float(os.environ.get("REHEARSAL_FETCH_TIMEOUT", "20")),
    }


def _endpoint_ssl_context(cert: CertificateInfo) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert.cert_path, cert.key_path)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _untrusted_ssl_context(cert: CertificateInfo) -> ssl.SSLContext:
    """A server context presenting a certificate the client cannot verify."""
    directory = os.path.join(cert.directory, "untrusted")
    self_signed_cert, self_signed_key = make_self_signed(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(self_signed_cert, self_signed_key)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@dataclass
class RehearsalState:
    cert: CertificateInfo
    ipv6: TLSEndpoint
    ipv4: TLSEndpoint
    lock: threading.Lock
    last_result: dict | None = None
    running: bool = False
    fetch_lock: threading.Lock = None  # type: ignore[assignment]
    fetch_running: bool = False
    fetch_round_id: str | None = None
    fetch_result: dict | None = None
    fetch_progress: dict | None = None
    staging_path: str | None = None

    def __post_init__(self) -> None:
        if self.fetch_lock is None:
            self.fetch_lock = threading.Lock()


def create_app(settings: dict | None = None) -> Flask:
    settings = {**default_settings(), **(settings or {})}
    app = Flask(__name__)
    app.config["SETTINGS"] = settings

    cert = ensure_certificates(os.path.join(settings["instance_dir"], "certs"))
    server_context = _endpoint_ssl_context(cert)
    untrusted_context = _untrusted_ssl_context(cert)
    cert_info = cert.as_dict()
    artifacts = ArtifactStore(
        os.path.join(settings["instance_dir"], "artifacts"),
        size=int(settings["artifact_size"]),
    )
    staging_root = os.path.join(settings["instance_dir"], "staging")
    os.makedirs(staging_root, exist_ok=True)
    _wipe_orphaned_staging(staging_root)

    ipv6 = TLSEndpoint(
        name="ipv6",
        family=socket.AF_INET6,
        host=settings["ipv6_host"],
        port=settings["ipv6_port"],
        ssl_context=server_context,
        untrusted_ssl_context=untrusted_context,
        artifacts=artifacts,
    )
    ipv4 = TLSEndpoint(
        name="ipv4",
        family=socket.AF_INET,
        host=settings["ipv4_host"],
        port=settings["ipv4_port"],
        ssl_context=server_context,
        untrusted_ssl_context=untrusted_context,
        artifacts=artifacts,
    )
    # The page lets the operator pick each route's version; start both on
    # the default (newest) version so a clean round succeeds.
    default_version = artifacts.version_names[-1]
    ipv6.apply_profile(EndpointProfile(served_version=default_version))
    ipv4.apply_profile(EndpointProfile(served_version=default_version))
    ipv6.start()
    ipv4.start()

    state = RehearsalState(cert=cert, ipv6=ipv6, ipv4=ipv4, lock=threading.Lock())
    app.extensions["rehearsal"] = state
    app.config["CERT_INFO"] = cert_info

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            settings=settings,
            cert=cert_info,
            ipv6=ipv6.snapshot(),
            ipv4=ipv4.snapshot(),
            artifacts=artifacts.manifests(),
            result=state.last_result,
            fetch_result=state.fetch_result,
        )

    @app.get("/state")
    def get_state():
        return jsonify(
            {
                "ipv6": ipv6.snapshot(),
                "ipv4": ipv4.snapshot(),
                "running": state.running,
                "result": state.last_result,
                "cert": cert_info,
                "artifacts": artifacts.manifests(),
                "fetch_running": state.fetch_running,
                "fetch_round_id": state.fetch_round_id,
                "fetch_result": state.fetch_result,
                "fetch_progress": state.fetch_progress,
            }
        )

    @app.post("/profiles")
    def set_profiles():
        payload = request.get_json(silent=True) or {}
        current = {"ipv6": ipv6.profile, "ipv4": ipv4.profile}
        try:
            profiles = {
                name: EndpointProfile.from_dict(payload[name], base=current[name])
                for name in ("ipv6", "ipv4")
                if name in payload
            }
        except (TypeError, ValueError) as exc:
            return jsonify({"ok": False, "error": f"invalid endpoint profile: {exc}"}), 400
        for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4)):
            if name in profiles:
                endpoint.apply_profile(profiles[name])
        return jsonify({"ok": True, "ipv6": ipv6.snapshot(), "ipv4": ipv4.snapshot()})

    @app.post("/reset")
    def reset():
        with state.lock:
            if state.running:
                return jsonify({"ok": False, "error": "a round is still running"}), 409
            ipv6.reset_counters()
            ipv4.reset_counters()
            state.last_result = None
        return jsonify({"ok": True, "ipv6": ipv6.snapshot(), "ipv4": ipv4.snapshot()})

    @app.post("/run")
    def run_round():
        payload = request.get_json(silent=True) or {}
        with state.lock:
            if state.running:
                return jsonify({"ok": False, "error": "a round is already running"}), 409
            state.running = True
        try:
            backup_delay = float(
                payload.get("backup_delay", settings["backup_delay"])
            )
            total_deadline = float(
                payload.get("total_deadline", settings["total_deadline"])
            )
            if backup_delay < 0 or total_deadline <= 0:
                raise ValueError("候补等待不能为负，总连接时限必须大于 0")
            profiles = {
                name: EndpointProfile.from_dict(payload[name], base=endpoint.profile)
                for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4))
                if name in payload
            }
        except (TypeError, ValueError) as exc:
            with state.lock:
                state.running = False
            return jsonify({"ok": False, "error": f"参数无效：{exc}"}), 400

        ipv6.reset_counters()
        ipv4.reset_counters()
        for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4)):
            if name in profiles:
                endpoint.apply_profile(profiles[name])

        try:
            round_ = DialRound(
                ipv6_target=ipv6.address,
                ipv4_target=ipv4.address,
                ca_file=cert.ca_path,
                backup_delay=backup_delay,
                total_deadline=total_deadline,
                on_dial=_dial_recorder(ipv6, ipv4),
            )
            result = round_.run().as_dict()
            state.last_result = result
            return jsonify(
                {
                    "ok": True,
                    "result": result,
                    "ipv6": ipv6.snapshot(),
                    "ipv4": ipv4.snapshot(),
                }
            )
        finally:
            with state.lock:
                state.running = False

    @app.post("/fetch")
    def run_fetch():
        """Segmented dual-route fetch of the selected artifact version."""
        payload = request.get_json(silent=True) or {}
        version = str(payload.get("version", "") or "").strip()
        artifact = artifacts.get(version)
        if artifact is None:
            names = ", ".join(artifacts.version_names)
            return jsonify({"ok": False, "error": f"未知版本 {version!r}；可选：{names}"}), 400
        with state.fetch_lock:
            if state.fetch_running:
                return jsonify({"ok": False, "error": "a segmented fetch is already running"}), 409
            state.fetch_running = True
            state.fetch_round_id = uuid.uuid4().hex
            previous, state.staging_path = state.staging_path, None
            state.fetch_result = None
            state.fetch_progress = {"ipv6": {"status": "not_run"}, "ipv4": {"status": "not_run"}}
            round_dir = os.path.join(staging_root, state.fetch_round_id)
            state.staging_path = round_dir
        # A new round invalidates the previous round's staged package.
        if previous:
            shutil.rmtree(previous, ignore_errors=True)

        try:
            os.makedirs(round_dir, exist_ok=False)
            try:
                profiles = {
                    name: EndpointProfile.from_dict(
                        payload.get(name, {}), base=endpoint.profile
                    )
                    for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4))
                }
            except (TypeError, ValueError) as exc:
                shutil.rmtree(round_dir, ignore_errors=True)
                return jsonify({"ok": False, "error": f"参数无效：{exc}"}), 400
            for name, endpoint in (("ipv6", ipv6), ("ipv4", ipv4)):
                endpoint.apply_profile(profiles[name])
            half = artifact.length // 2
            routes = [
                RouteSpec(
                    family="ipv6",
                    label="IPv6",
                    target=ipv6.address,
                    start=0,
                    end=half - 1,
                    total=artifact.length,
                    part_path=os.path.join(round_dir, "ipv6.part"),
                ),
                RouteSpec(
                    family="ipv4",
                    label="IPv4",
                    target=ipv4.address,
                    start=half,
                    end=artifact.length - 1,
                    total=artifact.length,
                    part_path=os.path.join(round_dir, "ipv4.part"),
                ),
            ]
            fetch = SegmentedFetch(
                artifact=artifact,
                routes=routes,
                ca_file=cert.ca_path,
                staging_dir=round_dir,
                filename=artifact.filename,
                on_progress=_progress_recorder(state),
                timeout=float(settings["fetch_timeout"]),
            )
            result = fetch.run().as_dict()
            result["round_id"] = state.fetch_round_id
            with state.fetch_lock:
                state.fetch_result = result
            return jsonify(
                {
                    "ok": True,
                    "result": result,
                    "version": artifact.version,
                    "ipv6": ipv6.snapshot(),
                    "ipv4": ipv4.snapshot(),
                }
            )
        finally:
            with state.fetch_lock:
                state.fetch_running = False

    @app.post("/fetch/reset")
    def reset_fetch():
        with state.fetch_lock:
            if state.fetch_running:
                return jsonify({"ok": False, "error": "a segmented fetch is still running"}), 409
            stale, state.staging_path = state.staging_path, None
            state.fetch_result = None
            state.fetch_progress = None
            state.fetch_round_id = None
        if stale:
            shutil.rmtree(stale, ignore_errors=True)
        return jsonify({"ok": True, "fetch_result": None})

    @app.get("/fetch/download")
    def download_fetch():
        requested_round = request.args.get("round", "")
        with state.fetch_lock:
            result = state.fetch_result
            if not result or not result.get("ok") or not state.staging_path:
                return jsonify({"ok": False, "error": "本轮尚未生成通过校验的整包"}), 409
            if requested_round and requested_round != state.fetch_round_id:
                return jsonify({"ok": False, "error": "该轮结果已被后续试拉替代"}), 409
            path = os.path.join(state.staging_path, result["download_name"])
            if not os.path.isfile(path):
                return jsonify({"ok": False, "error": "整包暂存文件已不存在"}), 404
            filename = result["download_name"]
            sha256 = result["combined_sha256"]
        response = send_file(
            path, as_attachment=True, download_name=filename, conditional=True
        )
        response.headers["X-Artifact-SHA256"] = sha256
        return response

    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True, "cert": cert_info})

    return app


def _dial_recorder(ipv6: TLSEndpoint, ipv4: TLSEndpoint):
    def record(family: str) -> None:
        (ipv6 if family == "ipv6" else ipv4).note_dial()

    return record


def _progress_recorder(state: RehearsalState):
    def record(route: dict) -> None:
        with state.fetch_lock:
            progress = dict(state.fetch_progress or {})
            progress[route["family"]] = route
            state.fetch_progress = progress

    return record


def _wipe_orphaned_staging(root: str) -> None:
    """Remove staging directories left behind by a previous process."""
    try:
        entries = os.listdir(root)
    except OSError:
        return
    for entry in entries:
        path = os.path.join(root, entry)
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)


def main() -> None:
    settings = default_settings()
    app = create_app(settings)
    print(
        f"IPv6 endpoint: [{settings['ipv6_host']}]:{app.extensions['rehearsal'].ipv6.port}"
    )
    print(
        f"IPv4 endpoint: [{settings['ipv4_host']}]:{app.extensions['rehearsal'].ipv4.port}"
    )
    print(f"Rehearsal page: http://{settings['host']}:{settings['port']}/")
    app.run(host=settings["host"], port=settings["port"], threaded=True)


if __name__ == "__main__":
    main()
