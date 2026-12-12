"""Shared utilities for reproducible dataset acquisition, hashing, and logging."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TIMEOUT = (15, 120)
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB chunks for fast streaming I/O


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_snapshot_id() -> str:
    """Return a filesystem-safe UTC timestamp suitable for snapshot directories."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def setup_logger(name: str, log_file: Path | None = None) -> logging.Logger:
    """Configure a console + optional file logger."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(fmt)
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(fmt)
        logger.addHandler(file_handler)

    return logger


def sha256_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Compute hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def md5_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Compute hex MD5 digest of a file (for GCS x-goog-hash / ETag comparison)."""
    h = hashlib.md5()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_gcs_md5_header(headers: dict[str, str]) -> str | None:
    """Extract lowercase hex MD5 from GCS x-goog-hash header if present."""
    goog_hash = headers.get("x-goog-hash") or headers.get("X-Goog-Hash") or ""
    for part in goog_hash.split(","):
        part = part.strip()
        if part.startswith("md5="):
            b64_val = part[len("md5="):]
            try:
                return base64.b64decode(b64_val).hex()
            except Exception:
                return None
    return None


def download_file_resumable(
    url: str,
    dest_path: Path,
    logger: logging.Logger,
    max_retries: int = 5,
    verify_gcs_md5: bool = True,
) -> dict[str, Any]:
    """Download a file to dest_path using a .part staging file with Range resume and hash checks.

    Returns download metadata including HTTP headers, byte size, SHA-256, MD5, and UTC timestamps.
    """
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest_path.with_name(dest_path.name + ".part")

    session = requests.Session()
    head_resp = session.head(url, allow_redirects=True, timeout=DEFAULT_TIMEOUT)
    head_resp.raise_for_status()
    latest_headers = dict(head_resp.headers)
    expected_length_raw = latest_headers.get("Content-Length")
    expected_length = int(expected_length_raw) if expected_length_raw is not None else None
    accept_ranges = "bytes" in (latest_headers.get("Accept-Ranges", "").lower())
    expected_md5 = parse_gcs_md5_header(latest_headers) if verify_gcs_md5 else None
    expected_generation = latest_headers.get("x-goog-generation")

    retrieval_started_utc = utc_now_iso()
    attempt = 0

    while True:
        attempt += 1
        existing_bytes = part_path.stat().st_size if part_path.exists() else 0

        # If server version changed or file exceeded expected size, restart cleanly.
        if expected_length is not None and existing_bytes > expected_length:
            logger.warning("Existing .part file larger than Content-Length; restarting clean download.")
            part_path.unlink(missing_ok=True)
            existing_bytes = 0

        if expected_length is not None and existing_bytes == expected_length and expected_length > 0:
            logger.info("Staging file %s already has expected %d bytes; verifying hashes.", part_path.name, existing_bytes)
            break

        headers: dict[str, str] = {}
        mode = "wb"
        if existing_bytes > 0 and accept_ranges:
            headers["Range"] = f"bytes={existing_bytes}-"
            mode = "ab"
            logger.info("Resuming %s from byte %d (attempt %d/%d)", dest_path.name, existing_bytes, attempt, max_retries)
        else:
            if existing_bytes > 0:
                part_path.unlink(missing_ok=True)
                existing_bytes = 0
            logger.info("Downloading %s from %s (attempt %d/%d)", dest_path.name, url, attempt, max_retries)

        try:
            with session.get(url, headers=headers, stream=True, timeout=DEFAULT_TIMEOUT) as resp:
                if existing_bytes > 0 and resp.status_code == 200:
                    # Server ignored Range and sent full content; reset file.
                    mode = "wb"
                    existing_bytes = 0
                elif resp.status_code == 416:
                    part_path.unlink(missing_ok=True)
                    raise RuntimeError("HTTP 416 Range Not Satisfiable; reset partial file.")
                resp.raise_for_status()

                # Guard against remote object changing mid-resume (GCS generation mismatch).
                resp_gen = resp.headers.get("x-goog-generation")
                if expected_generation and resp_gen and resp_gen != expected_generation:
                    logger.warning(
                        "Remote x-goog-generation changed (%s -> %s); restarting clean download.",
                        expected_generation,
                        resp_gen,
                    )
                    latest_headers = dict(resp.headers)
                    expected_generation = resp_gen
                    expected_length_raw = latest_headers.get("Content-Length")
                    expected_length = int(expected_length_raw) if expected_length_raw else None
                    expected_md5 = parse_gcs_md5_header(latest_headers) if verify_gcs_md5 else None
                    part_path.unlink(missing_ok=True)
                    continue

                bytes_written = existing_bytes
                last_log_mb = bytes_written // (100 * 1024 * 1024)
                with part_path.open(mode) as out:
                    for chunk in resp.iter_content(chunk_size=CHUNK_SIZE):
                        if not chunk:
                            continue
                        out.write(chunk)
                        bytes_written += len(chunk)
                        curr_mb = bytes_written // (100 * 1024 * 1024)
                        if curr_mb > last_log_mb:
                            last_log_mb = curr_mb
                            if expected_length:
                                pct = (bytes_written / expected_length) * 100.0
                                logger.info("  %s: %.1f MiB / %.1f MiB (%.1f%%)", dest_path.name, bytes_written / 1048576, expected_length / 1048576, pct)
                            else:
                                logger.info("  %s: %.1f MiB", dest_path.name, bytes_written / 1048576)

            actual_size = part_path.stat().st_size
            if expected_length is not None and actual_size != expected_length:
                raise IOError(f"Incomplete download for {dest_path.name}: got {actual_size} bytes, expected {expected_length}")
            break

        except (requests.RequestException, IOError, RuntimeError) as exc:
            logger.warning("Download attempt %d failed for %s: %s", attempt, dest_path.name, exc)
            if attempt >= max_retries:
                raise RuntimeError(f"Failed to download {url} after {max_retries} attempts: {exc}") from exc
            time.sleep(min(2 ** attempt, 30))

    actual_size = part_path.stat().st_size
    if expected_length is not None and actual_size != expected_length:
        raise IOError(f"Size mismatch for {dest_path.name}: {actual_size} != {expected_length}")

    logger.info("Computing SHA-256 and MD5 for %s (%d bytes)...", dest_path.name, actual_size)
    sha256_hex = sha256_file(part_path)
    md5_hex = md5_file(part_path)

    if expected_md5 and md5_hex != expected_md5:
        raise ValueError(
            f"MD5 verification failed for {dest_path.name}: computed {md5_hex} != GCS x-goog-hash {expected_md5}"
        )

    os.replace(part_path, dest_path)
    retrieval_completed_utc = utc_now_iso()
    logger.info("Saved %s cleanly (SHA-256: %s)", dest_path, sha256_hex)

    return {
        "url": url,
        "filename": dest_path.name,
        "local_path": str(dest_path.relative_to(REPO_ROOT)).replace("\\", "/"),
        "size_bytes": actual_size,
        "sha256": sha256_hex,
        "md5": md5_hex,
        "remote_md5_verified": bool(expected_md5 and md5_hex == expected_md5),
        "retrieval_started_utc": retrieval_started_utc,
        "retrieval_completed_utc": retrieval_completed_utc,
        "http_headers": {
            "content_length": latest_headers.get("Content-Length"),
            "last_modified": latest_headers.get("Last-Modified"),
            "etag": latest_headers.get("ETag"),
            "x_goog_generation": latest_headers.get("x-goog-generation"),
            "x_goog_metageneration": latest_headers.get("x-goog-metageneration"),
            "x_goog_hash": latest_headers.get("x-goog-hash"),
        },
    }


def write_json(path: Path, data: Any) -> None:
    """Atomically write pretty JSON to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp_path, path)
