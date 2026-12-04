"""Built-in artifact versions for the segmented dual-stack rehearsal.

Two versions are generated locally.  They deliberately share the same
filename and the same byte length while having different content, so an
operator can serve one version from the IPv6 endpoint and a *different*
version from the IPv4 endpoint and watch the segmented fetch reject the
mismatch.  Every file is generated once, on disk, and hashed by streaming;
the application never holds a whole artifact in memory.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

DEFAULT_FILENAME = "rehearsal-package.bin"
DEFAULT_SIZE = 1 << 20  # 1 MiB
BLOCK = 64 * 1024

# Ordered: the first entry is the default target version.
VERSION_LABELS = {
    "v1": "v1（旧版）",
    "v2": "v2（新版）",
}
DEFAULT_VERSIONS = tuple(VERSION_LABELS)


@dataclass(frozen=True)
class ArtifactVersion:
    version: str
    label: str
    filename: str
    length: int
    etag: str
    sha256: str
    path: str

    def manifest(self, first_half: int | None = None) -> dict:
        length = self.length
        half = self.length // 2 if first_half is None else first_half
        return {
            "version": self.version,
            "label": self.label,
            "filename": self.filename,
            "length": length,
            "etag": self.etag,
            "sha256": self.sha256,
            "ranges": {
                "ipv6": {"start": 0, "end": half - 1, "length": half},
                "ipv4": {
                    "start": half,
                    "end": length - 1,
                    "length": length - half,
                },
            },
        }


class ArtifactStore:
    """Owns the generated artifact files and their manifests."""

    def __init__(
        self,
        directory: str,
        filename: str = DEFAULT_FILENAME,
        size: int = DEFAULT_SIZE,
        versions: tuple[str, ...] = DEFAULT_VERSIONS,
    ) -> None:
        if size <= 0:
            raise ValueError("artifact size must be positive")
        self.directory = directory
        self.filename = filename
        self.size = int(size)
        self.version_names = tuple(versions)
        self.versions: dict[str, ArtifactVersion] = {}
        self._ensure()

    # -- generation --------------------------------------------------------
    def _ensure(self) -> None:
        os.makedirs(self.directory, exist_ok=True)
        for name in self.version_names:
            version_dir = os.path.join(self.directory, name)
            path = os.path.join(version_dir, self.filename)
            if not _usable(path, self.size):
                os.makedirs(version_dir, exist_ok=True)
                digest = _write_artifact(path, name, self.size)
            else:
                digest = _sha256_file(path)
            etag = f'"sha256-{digest}"'
            self.versions[name] = ArtifactVersion(
                version=name,
                label=VERSION_LABELS.get(name, name),
                filename=self.filename,
                length=self.size,
                etag=etag,
                sha256=digest,
                path=path,
            )

    # -- lookups -----------------------------------------------------------
    def get(self, version: str) -> ArtifactVersion | None:
        return self.versions.get(version)

    def require(self, version: str) -> ArtifactVersion:
        artifact = self.get(version)
        if artifact is None:
            raise KeyError(version)
        return artifact

    def version_for_etag(self, etag: str) -> str | None:
        for artifact in self.versions.values():
            if artifact.etag == etag:
                return artifact.version
        return None

    def manifests(self) -> list[dict]:
        return [self.versions[name].manifest() for name in self.version_names]


def _usable(path: str, size: int) -> bool:
    try:
        return os.path.isfile(path) and os.path.getsize(path) == size
    except OSError:
        return False


def _write_artifact(path: str, version: str, size: int) -> str:
    """Generate ``size`` deterministic bytes, write them atomically, hash them."""
    tmp = f"{path}.tmp"
    digest = hashlib.sha256()
    seed = f"artifact-rehearsal::{version}::".encode()
    written = 0
    counter = 0
    try:
        with open(tmp, "wb") as handle:
            while written < size:
                take = min(BLOCK, size - written)
                # SHAKE gives a cheap, deterministic stream that differs per
                # version because the seed differs.
                block = hashlib.shake_256(
                    seed + counter.to_bytes(8, "big")
                ).digest(take)
                handle.write(block)
                digest.update(block)
                written += take
                counter += 1
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return digest.hexdigest()


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(BLOCK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()
