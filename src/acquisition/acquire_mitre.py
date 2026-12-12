"""Acquire an immutable, pinned snapshot of MITRE ATT&CK STIX 2.1 data."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from src.acquisition.acquire_osv import update_latest_manifest_pointer
from src.acquisition.common import (
    REPO_ROOT,
    setup_logger,
    sha256_file,
    utc_now_iso,
    utc_snapshot_id,
    write_json,
)
from src.normalization.licensing import resolve_mitre_attack_license

MITRE_ATTACK_REPO_URL = "https://github.com/mitre-attack/attack-stix-data.git"
MITRE_ATTACK_DOCS_URL = "https://github.com/mitre-attack/attack-stix-data/blob/master/USAGE.md"


def _run_git(args: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed ({res.returncode}): {res.stderr.strip()}")
    return res.stdout.strip()


def _rmtree_readonly(path: Path) -> None:
    def _onexc(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if path.exists():
        shutil.rmtree(path, onexc=_onexc)


def acquire_mitre(snapshot_id: str | None = None, release_tag: str | None = None) -> Path:
    """Clone attack-stix-data (depth=1, optionally pinned to tag) and index pinned STIX 2.1 bundles."""
    snap_id = snapshot_id or utc_snapshot_id()
    log_path = REPO_ROOT / "reports" / "logs" / f"acquire_mitre_{snap_id}.log"
    logger = setup_logger(f"acquire_mitre.{snap_id}", log_path)

    snap_dir = REPO_ROOT / "data" / "raw" / "mitre" / "snapshots" / snap_id
    snap_dir.mkdir(parents=True, exist_ok=True)
    repo_dir = snap_dir / "attack-stix-data"

    if repo_dir.exists():
        raise FileExistsError(f"Target MITRE snapshot directory already exists: {repo_dir}")

    retrieval_started_utc = utc_now_iso()
    clone_args = ["clone", "-c", "core.autocrlf=false", "--depth", "1"]
    if release_tag:
        clone_args.extend(["--branch", release_tag])
    clone_args.extend([MITRE_ATTACK_REPO_URL, str(repo_dir)])

    logger.info("Cloning MITRE ATT&CK STIX 2.1 repo into %s...", repo_dir)
    try:
        _run_git(clone_args)
    except Exception:
        _rmtree_readonly(repo_dir)
        raise

    if not (repo_dir / "index.json").is_file() or not (repo_dir / "LICENSE.txt").is_file():
        _rmtree_readonly(repo_dir)
        raise RuntimeError("Cloned attack-stix-data repository missing index.json or LICENSE.txt")

    retrieval_completed_utc = utc_now_iso()

    commit_sha = _run_git(["rev-parse", "HEAD"], cwd=repo_dir)
    commit_ts = _run_git(["show", "-s", "--format=%cI", "HEAD"], cwd=repo_dir)
    tags = _run_git(["tag", "--points-at", "HEAD"], cwd=repo_dir).splitlines()

    index_data = json.loads((repo_dir / "index.json").read_text(encoding="utf-8"))
    domain_versions: dict[str, str] = {}
    domain_files: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []

    for doc_name in ("index.json", "LICENSE.txt", "README.md", "USAGE.md"):
        fpath = repo_dir / doc_name
        if fpath.is_file():
            artifacts.append(
                {
                    "filename": doc_name,
                    "local_path": str(fpath.relative_to(REPO_ROOT)).replace("\\", "/"),
                    "size_bytes": fpath.stat().st_size,
                    "sha256": sha256_file(fpath),
                }
            )

    for col in index_data.get("collections", []):
        col_id = col.get("id", "")
        col_name = col.get("name", "")
        versions = col.get("versions", [])
        if not versions:
            continue
        latest_ver = versions[0]
        ver_str = latest_ver.get("version")
        url_str = latest_ver.get("url", "")
        # Resolve relative path inside attack-stix-data from official URL
        rel_inside_repo = url_str.split("/master/", 1)[-1] if "/master/" in url_str else None
        if not rel_inside_repo:
            continue
        bundle_path = repo_dir / rel_inside_repo
        if not bundle_path.is_file():
            raise FileNotFoundError(f"Expected pinned STIX bundle missing: {bundle_path}")

        domain_slug = rel_inside_repo.split("/", 1)[0]
        domain_versions[col_id] = ver_str
        art = {
            "filename": bundle_path.name,
            "domain": domain_slug,
            "collection_id": col_id,
            "collection_name": col_name,
            "version": ver_str,
            "modified": latest_ver.get("modified"),
            "url": url_str,
            "local_path": str(bundle_path.relative_to(REPO_ROOT)).replace("\\", "/"),
            "size_bytes": bundle_path.stat().st_size,
            "sha256": sha256_file(bundle_path),
        }
        artifacts.append(art)
        domain_files.append(art)

    release_label = tags[0] if tags else f"v{next(iter(domain_versions.values()), 'unknown')}"
    manifest = {
        "source": "mitre",
        "dataset": "mitre_attack_stix_2_1",
        "snapshot_id": snap_id,
        "snapshot_dir": str(snap_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "repository_local_path": str(repo_dir.relative_to(REPO_ROOT)).replace("\\", "/"),
        "acquisition_method": "git_clone_depth_1",
        "repository_url": MITRE_ATTACK_REPO_URL,
        "documentation_url": MITRE_ATTACK_DOCS_URL,
        "retrieval_started_utc": retrieval_started_utc,
        "retrieval_completed_utc": retrieval_completed_utc,
        "source_version": {
            "commit_sha": commit_sha,
            "commit_timestamp": commit_ts,
            "tags_at_head": tags,
            "release_label": release_label,
            "domain_versions": domain_versions,
        },
        "licensing": resolve_mitre_attack_license(release_label),
        "pinned_domain_bundles": domain_files,
        "artifacts": artifacts,
    }

    write_json(snap_dir / "snapshot_metadata.json", manifest)
    manifest_path = REPO_ROOT / "manifests" / f"mitre_{snap_id}.manifest.json"
    write_json(manifest_path, manifest)
    update_latest_manifest_pointer(
        "mitre",
        snap_id,
        str(manifest_path.relative_to(REPO_ROOT)).replace("\\", "/"),
    )
    logger.info(
        "MITRE ATT&CK acquisition complete (commit %s, domains=%s). Manifest: %s",
        commit_sha,
        domain_versions,
        manifest_path,
    )
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Acquire MITRE ATT&CK STIX 2.1 snapshot.")
    parser.add_argument("--snapshot-id", default=None)
    parser.add_argument("--release-tag", default=None, help="Optional git tag to pin (e.g. v20.1).")
    args = parser.parse_args()
    acquire_mitre(snapshot_id=args.snapshot_id, release_tag=args.release_tag)


if __name__ == "__main__":
    main()
