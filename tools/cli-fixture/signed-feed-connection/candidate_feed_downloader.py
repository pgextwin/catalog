#!/usr/bin/env python3
"""Network download -> verify -> install/rollback path for PR #1578 unsigned candidate feeds.

Builds directly on candidate_feed_consumer.py (PR #1579) without duplicating schema/hash
verification or local transactional placement/rollback logic.

Security guarantees:
  - Remote URLs require HTTPS exclusively; HTTP downgrade and unexpected-host redirects are rejected.
  - Loopback HTTP (127.0.0.1 / localhost / ::1) is permitted ONLY when allow_loopback_http=True
    is explicitly passed for local fixture tests.
  - Strict size limit (Content-Length + streaming byte cap) and socket timeout enforcement.
  - Atomic write via temporary file + os.replace; automatic cleanup on any download failure.
  - Candidate feed & assets are verified (including strict nullness of all official Release fields
    and candidate CLI SHA-256 pin) BEFORE any placement into target_dir.
  - Never claims real signature verification; official tags/URLs/signatures/SHAs stay null.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import tempfile
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from candidate_feed_consumer import (
    EXPECTED_CANDIDATE_CLI_SHA256,
    CandidateConsumerError,
    install_local_candidate,
    sha256_file,
    verify_candidate_feed,
)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_MAX_FEED_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_ASSET_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_REDIRECTS = 3
CHUNK_SIZE = 16384


class CandidateDownloadError(CandidateConsumerError):
    """Raised when candidate download transport, security policy, size, or timeout checks fail."""


def validate_candidate_url(
    url: str,
    *,
    allowed_hosts: frozenset[str] | None = None,
    allow_loopback_http: bool = False,
) -> tuple[str, str]:
    """Validate URL scheme and host against HTTPS-only policy (with explicit loopback-only test exception)."""
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise CandidateDownloadError(f"URL is missing hostname: {url!r}")

    if scheme == "https":
        pass
    elif scheme == "http":
        if not (allow_loopback_http and host in LOOPBACK_HOSTS):
            raise CandidateDownloadError(
                f"Refusing insecure HTTP URL (HTTPS required for remote hosts): {url!r}"
            )
    else:
        raise CandidateDownloadError(f"Unsupported URL scheme {scheme!r}: {url!r}")

    if allowed_hosts is not None and host not in allowed_hosts:
        raise CandidateDownloadError(
            f"Refusing URL host {host!r} outside allowed hosts {sorted(allowed_hosts)}"
        )
    return scheme, host


class _StrictRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Rejects HTTPS->HTTP downgrade redirects, unexpected-host redirects, and redirect loops."""

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str],
        allow_loopback_http: bool,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
    ) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts
        self.allow_loopback_http = allow_loopback_http
        self.max_redirects = max_redirects
        self.redirect_count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_new = urljoin(req.full_url, newurl)
        old_scheme = (urlsplit(req.full_url).scheme or "").lower()
        new_parsed = urlsplit(resolved_new)
        new_scheme = (new_parsed.scheme or "").lower()
        new_host = (new_parsed.hostname or "").lower()

        if old_scheme == "https" and new_scheme == "http":
            raise CandidateDownloadError(
                f"Refusing HTTP downgrade redirect from {req.full_url!r} to {resolved_new!r}"
            )
        if new_host not in self.allowed_hosts:
            raise CandidateDownloadError(
                f"Refusing redirect to unexpected host {new_host!r} (allowed: {sorted(self.allowed_hosts)})"
            )
        validate_candidate_url(
            resolved_new,
            allowed_hosts=self.allowed_hosts,
            allow_loopback_http=self.allow_loopback_http,
        )

        self.redirect_count += 1
        if self.redirect_count > self.max_redirects:
            raise CandidateDownloadError(f"Too many redirects (limit {self.max_redirects})")

        return super().redirect_request(req, fp, code, msg, headers, resolved_new)


def fetch_candidate_file(
    url: str,
    dest_path: Path,
    *,
    allowed_hosts: frozenset[str] | None = None,
    max_bytes: int = DEFAULT_MAX_ASSET_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    allow_loopback_http: bool = False,
) -> dict[str, Any]:
    """Download a candidate file atomically with strict HTTPS/redirect/size/timeout enforcement."""
    if max_bytes <= 0:
        raise CandidateDownloadError("max_bytes must be positive")
    if timeout_seconds <= 0:
        raise CandidateDownloadError("timeout_seconds must be positive")

    _, initial_host = validate_candidate_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_loopback_http=allow_loopback_http,
    )
    effective_hosts = allowed_hosts if allowed_hosts is not None else frozenset({initial_host})

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.parent / f".{dest_path.name}.dl.{uuid.uuid4().hex[:10]}.tmp"

    handler = _StrictRedirectHandler(
        allowed_hosts=effective_hosts,
        allow_loopback_http=allow_loopback_http,
    )
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "pgextwin-candidate-downloader/1.0"},
        method="GET",
    )

    total_bytes = 0
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            final_url = resp.geturl()
            validate_candidate_url(
                final_url,
                allowed_hosts=effective_hosts,
                allow_loopback_http=allow_loopback_http,
            )
            content_length = resp.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared = int(content_length.strip())
                except ValueError as exc:
                    raise CandidateDownloadError(f"Invalid Content-Length header: {content_length!r}") from exc
                if declared > max_bytes:
                    raise CandidateDownloadError(
                        f"Declared Content-Length {declared} exceeds max_bytes {max_bytes}"
                    )

            with tmp_path.open("wb") as out:
                while True:
                    chunk = resp.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise CandidateDownloadError(
                            f"Downloaded size {total_bytes} exceeds max_bytes {max_bytes}"
                        )
                    out.write(chunk)
                out.flush()

        os.replace(tmp_path, dest_path)
        return {
            "url": url,
            "finalUrl": final_url,
            "destPath": str(dest_path),
            "bytes": total_bytes,
            "sha256": sha256_file(dest_path),
        }
    except CandidateDownloadError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        raise CandidateDownloadError(f"Download timed out after {timeout_seconds}s: {url!r}") from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (socket.timeout, TimeoutError)):
            raise CandidateDownloadError(f"Download timed out after {timeout_seconds}s: {url!r}") from exc
        raise CandidateDownloadError(f"Download failed for {url!r}: {exc}") from exc
    except OSError as exc:
        raise CandidateDownloadError(f"Download I/O error for {url!r}: {exc}") from exc
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _safe_asset_filename(asset_url: str) -> str:
    raw_name = Path(urlsplit(asset_url).path).name
    if not raw_name or raw_name in (".", "..") or "/" in raw_name or "\\" in raw_name:
        raise CandidateDownloadError(f"Unable to derive safe asset filename from URL: {asset_url!r}")
    return raw_name


def download_verify_and_install(
    *,
    feed_url: str,
    assets_url: str,
    asset_url: str,
    extension: str,
    pg_major: int,
    expected_asset_sha256: str,
    target_dir: Path,
    allowed_hosts: frozenset[str] | None = None,
    expected_cli_sha256: str = EXPECTED_CANDIDATE_CLI_SHA256,
    max_feed_bytes: int = DEFAULT_MAX_FEED_BYTES,
    max_asset_bytes: int = DEFAULT_MAX_ASSET_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    allow_loopback_http: bool = False,
    fail_after_write: bool = False,
) -> dict[str, Any]:
    """Download unsigned candidate feed/assets/payload into a temp staging dir, verify, and install."""
    asset_filename = _safe_asset_filename(asset_url)

    with tempfile.TemporaryDirectory(prefix="pgextwin-dl-stage-") as stage_str:
        stage_dir = Path(stage_str)
        staged_feed = stage_dir / "candidate-unsigned-feed.json"
        staged_assets = stage_dir / "candidate-feed-assets.json"
        staged_asset = stage_dir / asset_filename

        # 1. Fetch candidate feed + asset manifest into isolated staging dir
        feed_dl = fetch_candidate_file(
            feed_url,
            staged_feed,
            allowed_hosts=allowed_hosts,
            max_bytes=max_feed_bytes,
            timeout_seconds=timeout_seconds,
            allow_loopback_http=allow_loopback_http,
        )
        assets_dl = fetch_candidate_file(
            assets_url,
            staged_assets,
            allowed_hosts=allowed_hosts,
            max_bytes=max_feed_bytes,
            timeout_seconds=timeout_seconds,
            allow_loopback_http=allow_loopback_http,
        )

        # 2. Verify schema, hash integrity, candidate CLI SHA-256 pin, and null official fields BEFORE asset download
        verified = verify_candidate_feed(
            staged_feed,
            staged_assets,
            expected_cli_sha256=expected_cli_sha256,
        )

        # 3. Fetch candidate asset payload into isolated staging dir
        asset_dl = fetch_candidate_file(
            asset_url,
            staged_asset,
            allowed_hosts=allowed_hosts,
            max_bytes=max_asset_bytes,
            timeout_seconds=timeout_seconds,
            allow_loopback_http=allow_loopback_http,
        )

        # 4. Transactional placement with pre-write asset SHA-256 verification and automatic rollback on failure
        install_res = install_local_candidate(
            staged_feed,
            staged_assets,
            extension=extension,
            pg_major=pg_major,
            payload_path=staged_asset,
            payload_sha256=expected_asset_sha256,
            target_dir=target_dir,
            expected_cli_sha256=expected_cli_sha256,
            fail_after_write=fail_after_write,
        )

        return {
            "ok": True,
            "isCandidateOnly": True,
            "isOfficialRelease": False,
            "signed": False,
            "signatureVerificationStatus": verified["signatureVerificationStatus"],
            "downloads": {
                "feedBytes": feed_dl["bytes"],
                "feedSha256": feed_dl["sha256"],
                "assetsBytes": assets_dl["bytes"],
                "assetsSha256": assets_dl["sha256"],
                "assetBytes": asset_dl["bytes"],
                "assetSha256": asset_dl["sha256"],
            },
            "install": install_res,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Download -> verify -> install/rollback CLI for PR #1578 unsigned candidate feeds."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_dl = sub.add_parser("download-install", help="Download candidate feed/asset, verify, and install.")
    p_dl.add_argument("--feed-url", required=True)
    p_dl.add_argument("--assets-url", required=True)
    p_dl.add_argument("--asset-url", required=True)
    p_dl.add_argument("--extension", required=True)
    p_dl.add_argument("--pg-major", type=int, required=True)
    p_dl.add_argument("--asset-sha256", required=True)
    p_dl.add_argument("--target-dir", type=Path, required=True)
    p_dl.add_argument("--expected-cli-sha256", default=EXPECTED_CANDIDATE_CLI_SHA256)
    p_dl.add_argument("--max-feed-bytes", type=int, default=DEFAULT_MAX_FEED_BYTES)
    p_dl.add_argument("--max-asset-bytes", type=int, default=DEFAULT_MAX_ASSET_BYTES)
    p_dl.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    p_dl.add_argument(
        "--allow-loopback-http",
        action="store_true",
        help="Test-only flag permitting HTTP strictly on loopback hosts (127.0.0.1/localhost/::1).",
    )
    p_dl.add_argument("--fail-after-write", action="store_true")

    args = parser.parse_args(argv)
    try:
        res = download_verify_and_install(
            feed_url=args.feed_url,
            assets_url=args.assets_url,
            asset_url=args.asset_url,
            extension=args.extension,
            pg_major=args.pg_major,
            expected_asset_sha256=args.asset_sha256,
            target_dir=args.target_dir,
            expected_cli_sha256=args.expected_cli_sha256,
            max_feed_bytes=args.max_feed_bytes,
            max_asset_bytes=args.max_asset_bytes,
            timeout_seconds=args.timeout,
            allow_loopback_http=args.allow_loopback_http,
            fail_after_write=args.fail_after_write,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except CandidateConsumerError as exc:
        err = {"ok": False, "error": str(exc), "rolledBack": exc.rolled_back, "txId": exc.tx_id}
        print(json.dumps(err, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
