"""End-to-end tests for the segmented dual-stack fetch.

Real loopback sockets, real TLS handshakes, real artifact files on disk.
"""

from __future__ import annotations

import hashlib
import os
import socket
import ssl
import time

import pytest

from app import create_app, _untrusted_ssl_context
from artifacts import ArtifactStore
from certs import ensure_certificates
from segmented_fetch import (
    FAIL_RANGE,
    FAIL_SHORT,
    FAIL_TRANSFER,
    FAIL_VERSION,
    RouteSpec,
    SegmentedFetch,
)
from tls_endpoint import EndpointProfile, TLSEndpoint


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    return ensure_certificates(str(tmp_path_factory.mktemp("certs")))


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory):
    return ArtifactStore(str(tmp_path_factory.mktemp("artifacts")), size=128 * 1024)


@pytest.fixture
def endpoints(certs, artifacts):
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certs.cert_path, certs.key_path)
    untrusted = _untrusted_ssl_context(certs)
    ipv6 = TLSEndpoint(
        "ipv6", socket.AF_INET6, "::1", 0, server_context, untrusted,
        artifacts=artifacts,
    )
    ipv4 = TLSEndpoint(
        "ipv4", socket.AF_INET, "127.0.0.1", 0, server_context, untrusted,
        artifacts=artifacts,
    )
    ipv6.start()
    ipv4.start()
    try:
        yield ipv6, ipv4
    finally:
        ipv6.stop()
        ipv4.stop()


def fetch(ipv6, ipv4, certs, artifacts, tmp_path, *, version="v2",
          v6_profile=None, v4_profile=None, timeout=10.0):
    v6 = {"served_version": version, **(v6_profile or {})}
    v4 = {"served_version": version, **(v4_profile or {})}
    ipv6.apply_profile(EndpointProfile.from_dict(v6))
    ipv4.apply_profile(EndpointProfile.from_dict(v4))
    artifact = artifacts.require(version)
    half = artifact.length // 2
    staging = tmp_path / "stage"
    staging.mkdir(exist_ok=True)
    routes = [
        RouteSpec("ipv6", "IPv6", ipv6.address, 0, half - 1, artifact.length,
                  str(staging / "ipv6.part")),
        RouteSpec("ipv4", "IPv4", ipv4.address, half, artifact.length - 1,
                  artifact.length, str(staging / "ipv4.part")),
    ]
    fetch_ = SegmentedFetch(
        artifact=artifact,
        routes=routes,
        ca_file=certs.ca_path,
        staging_dir=str(staging),
        filename="rehearsal-package.bin",
        timeout=timeout,
    )
    result = fetch_.run()
    time.sleep(0.05)
    return result, staging, ipv6.snapshot(), ipv4.snapshot()


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def test_two_halves_merge_into_the_manifest(tmp_path, endpoints, certs, artifacts):
    ipv6, ipv4 = endpoints
    result, staging, v6, v4 = fetch(ipv6, ipv4, certs, artifacts, tmp_path)

    assert result.ok is True
    assert result.combined_length == artifacts.require("v2").length
    assert result.combined_sha256 == artifacts.require("v2").sha256
    assert sha256(os.path.join(staging, "rehearsal-package.bin")) == result.combined_sha256
    # Both endpoints actually served the halves: one HEAD probe + one ranged
    # GET each, and exactly half the artifact bytes each.
    assert v6["requests"] == 2 and v4["requests"] == 2
    assert v6["served_bytes"] == result.routes[0]["received"]
    assert v4["served_bytes"] == result.routes[1]["received"]
    # Part files are removed once verified; only the combined package remains.
    assert not os.path.exists(staging / "ipv6.part")
    assert not os.path.exists(staging / "ipv4.part")


def test_routes_report_their_ranges_and_received_bytes(tmp_path, endpoints, certs, artifacts):
    ipv6, ipv4 = endpoints
    result, _, _, _ = fetch(ipv6, ipv4, certs, artifacts, tmp_path)
    artifact = artifacts.require("v2")
    half = artifact.length // 2
    v6, v4 = result.routes

    assert v6["content_range"] == f"bytes 0-{half - 1}/{artifact.length}"
    assert v4["content_range"] == f"bytes {half}-{artifact.length - 1}/{artifact.length}"
    assert v6["content_length"] == half
    assert v4["content_length"] == artifact.length - half
    assert v6["received"] == half
    assert v4["received"] == artifact.length - half
    assert v6["status"] == "ok" and v4["status"] == "ok"
    assert v6["etag"] == artifact.etag and v4["etag"] == artifact.etag


def test_stale_route_is_rejected_before_any_body(tmp_path, endpoints, certs, artifacts):
    ipv6, ipv4 = endpoints
    result, staging, v6, v4 = fetch(
        ipv6, ipv4, certs, artifacts, tmp_path, version="v2", v4_profile={"served_version": "v1"}
    )
    # The page's per-route served version overrides the target.
    assert result.ok is False
    assert result.reason == FAIL_VERSION
    assert result.failed_route == "ipv4"
    assert "不" in result.detail or "清单" in result.detail
    # IPv4 was rejected at preflight, so it never served a body byte.
    assert v4["served_bytes"] == 0
    assert v6["served_bytes"] == 0  # the round aborted before the segment phase
    assert result.routes[1]["status"] == "failed"
    assert result.routes[0]["status"] == "abandoned"
    assert not os.path.exists(staging / "ipv6.part")
    assert not os.path.exists(staging / "ipv4.part")


def test_interrupted_transfer_fails_and_cleans_up(tmp_path, endpoints, certs, artifacts):
    ipv6, ipv4 = endpoints
    result, staging, v6, v4 = fetch(
        ipv6, ipv4, certs, artifacts, tmp_path, v4_profile={"interrupt_after": 1000}
    )
    assert result.ok is False
    assert result.reason in (FAIL_TRANSFER, FAIL_SHORT)
    assert result.failed_route == "ipv4"
    assert result.routes[1]["received"] < result.routes[1]["content_length"]
    # The staging directory is empty again after the failed round.
    assert list(staging.glob("*")) == []


def test_wrong_content_range_is_rejected(tmp_path, endpoints, certs, artifacts):
    ipv6, ipv4 = endpoints
    result, staging, v6, v4 = fetch(
        ipv6, ipv4, certs, artifacts, tmp_path,
        v6_profile={"range_override": "bytes 0-99/131072"},
    )
    assert result.ok is False
    assert result.reason == FAIL_RANGE
    assert result.failed_route == "ipv6"
    assert list(staging.glob("*")) == []


def test_tampered_half_content_is_caught_at_merge(tmp_path, endpoints, certs, artifacts):
    """Serve the advertised ETag and range, but the bytes of the other version."""
    ipv6, ipv4 = endpoints
    target = artifacts.require("v2")
    wrong = artifacts.require("v1")
    from artifacts import ArtifactVersion

    tampered = ArtifactVersion(
        version=target.version, label=target.label, filename=target.filename,
        length=target.length, etag=target.etag, sha256=target.sha256,
        path=wrong.path,
    )
    store = ArtifactStore.__new__(ArtifactStore)
    store.directory = artifacts.directory
    store.filename = target.filename
    store.size = target.length
    store.version_names = ("v1", "v2")
    store.versions = {"v1": wrong, "v2": tampered}
    ipv6.artifacts = store
    ipv4.artifacts = store
    result, staging, _, _ = fetch(ipv6, ipv4, certs, store, tmp_path)
    assert result.ok is False
    assert result.reason == FAIL_VERSION
    assert list(staging.glob("*")) == []


def test_missing_artifact_file_fails_at_preflight(tmp_path, endpoints, certs, artifacts):
    ipv6, ipv4 = endpoints
    artifact = artifacts.require("v2")
    staged = ArtifactStore.__new__(ArtifactStore)
    # Simulate a version whose file disappeared after the manifest was built.
    from artifacts import ArtifactVersion

    broken = ArtifactVersion(
        version=artifact.version, label=artifact.label, filename=artifact.filename,
        length=artifact.length, etag=artifact.etag, sha256=artifact.sha256,
        path=str(tmp_path / "missing.bin"),
    )
    staged.versions = {"v2": broken, "v1": artifact}
    staged.version_names = ("v1", "v2")
    staged.directory = str(tmp_path)
    staged.filename = artifact.filename
    staged.size = artifact.length
    ipv6.artifacts = staged
    ipv4.artifacts = staged
    result, staging, _, _ = fetch(ipv6, ipv4, certs, artifacts, tmp_path)
    assert result.ok is False
    assert result.reason == FAIL_TRANSFER
    assert result.failed_route in ("ipv6", "ipv4")


def test_compose_style_wildcard_bindings(tmp_path, certs):
    """The container binds ``::`` and ``0.0.0.0``; dialing still uses loopback."""
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certs.cert_path, certs.key_path)
    untrusted = _untrusted_ssl_context(certs)
    store = ArtifactStore(str(tmp_path / "artifacts"), size=64 * 1024)
    ipv6 = TLSEndpoint(
        "ipv6", socket.AF_INET6, "::", 0, server_context, untrusted, artifacts=store
    )
    ipv4 = TLSEndpoint(
        "ipv4", socket.AF_INET, "0.0.0.0", 0, server_context, untrusted, artifacts=store
    )
    ipv6.start()
    ipv4.start()
    try:
        assert ipv6.snapshot()["listening"] is True
        assert ipv4.snapshot()["listening"] is True
        assert ipv6.address == ("::1", ipv6.port)
        assert ipv4.address == ("127.0.0.1", ipv4.port)
        ipv6.apply_profile(EndpointProfile(served_version="v2"))
        ipv4.apply_profile(EndpointProfile(served_version="v2"))
        artifact = store.require("v2")
        half = artifact.length // 2
        staging = tmp_path / "stage"
        staging.mkdir()
        fetch_ = SegmentedFetch(
            artifact=artifact,
            routes=[
                RouteSpec("ipv6", "IPv6", ipv6.address, 0, half - 1, artifact.length,
                          str(staging / "ipv6.part")),
                RouteSpec("ipv4", "IPv4", ipv4.address, half, artifact.length - 1,
                          artifact.length, str(staging / "ipv4.part")),
            ],
            ca_file=certs.ca_path,
            staging_dir=str(staging),
            filename="rehearsal-package.bin",
        )
        result = fetch_.run()
        assert result.ok is True
        assert result.combined_sha256 == artifact.sha256
    finally:
        ipv6.stop()
        ipv4.stop()


@pytest.fixture
def client(tmp_path, endpoints):
    app = create_app(
        {
            "instance_dir": str(tmp_path),
            "ipv6_port": 0,
            "ipv4_port": 0,
            "artifact_size": 64 * 1024,
        }
    )
    return app.test_client(), app


def test_fetch_endpoint_unlocks_download(client):
    test_client, app = client
    response = test_client.post(
        "/fetch",
        json={"version": "v2", "ipv6": {"served_version": "v2"}, "ipv4": {"served_version": "v2"}},
    )
    assert response.status_code == 200
    data = response.get_json()
    assert data["result"]["ok"] is True
    assert data["result"]["routes"][0]["received"] > 0
    download = test_client.get("/fetch/download")
    assert download.status_code == 200
    body = download.get_data()
    sha = hashlib.sha256(body).hexdigest()
    assert sha == data["result"]["version"]["sha256"]
    assert len(body) == data["result"]["version"]["length"]


def test_fetch_endpoint_reports_stale_route_and_cleans_up(client):
    test_client, app = client
    response = test_client.post(
        "/fetch",
        json={"version": "v2", "ipv6": {"served_version": "v2"}, "ipv4": {"served_version": "v1"}},
    )
    data = response.get_json()
    assert data["result"]["ok"] is False
    assert data["result"]["reason"] == "version_mismatch"
    assert test_client.get("/fetch/download").status_code == 409
    staging = app.extensions["rehearsal"].staging_path
    assert not os.path.isdir(staging) or list(os.listdir(staging)) == []


def test_fetch_endpoint_rejects_unknown_version(client):
    test_client, _ = client
    response = test_client.post("/fetch", json={"version": "nope"})
    assert response.status_code == 400


def test_page_lists_both_versions_and_selects_one(client):
    test_client, app = client
    body = test_client.get("/").get_data(as_text=True)
    store = app.extensions["rehearsal"].ipv6.artifacts
    for version in store.manifests():
        assert version["sha256"] in body
        assert version["filename"] in body
    assert 'name="target_version"' in body
    assert 'name="ipv6_served_version"' in body
