#!/usr/bin/env python3
"""Build a clean, reproducible source-code submission archive."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import stat
import zipfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = PROJECT_ROOT.parent / "packages" / "传智杯-攻击面扫描系统-完整源代码.zip"
DEFAULT_STAGING = PROJECT_ROOT.parent / "packages" / "source-staging"
PACKAGES_ROOT = PROJECT_ROOT.parent / "packages"

EXCLUDED_DIRECTORIES = {
    ".git",
    ".pytest_cache",
    ".project-documentation",
    "__pycache__",
    "data",
    "dist",
    "node_modules",
    "offline-bundle",
    "output",
    "packages",
    "reports",
}

EXCLUDED_FILES = {
    ".env",
    "auth.local.yaml",
}

EXCLUDED_SUFFIXES = {
    ".log",
    ".pyc",
    ".pyo",
}


def should_exclude(relative_path: Path) -> bool:
    parts = relative_path.parts
    if any(part in EXCLUDED_DIRECTORIES for part in parts):
        return True
    if relative_path.name in EXCLUDED_FILES:
        return True
    if relative_path.suffix.lower() in EXCLUDED_SUFFIXES:
        return True
    if len(parts) >= 3 and parts[0] == "docs" and parts[1] == "competition":
        if parts[2] == "qa":
            return True
    if len(parts) >= 3 and parts[0] == "docs" and parts[1] == "project-manual":
        if parts[2].startswith("render-qa"):
            return True
    return False


def copy_source_tree(staging_root: Path) -> list[Path]:
    project_copy = staging_root / PROJECT_ROOT.name
    if project_copy.exists():
        shutil.rmtree(project_copy)
    project_copy.mkdir(parents=True)

    copied: list[Path] = []
    for source in sorted(PROJECT_ROOT.rglob("*")):
        relative = source.relative_to(PROJECT_ROOT)
        if should_exclude(relative):
            continue
        target = project_copy / relative
        if source.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            copied.append(relative)
    return copied


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def remove_staging_tree(path: Path) -> None:
    resolved = path.resolve()
    packages_root = PACKAGES_ROOT.resolve()
    if packages_root not in resolved.parents:
        raise RuntimeError(f"Refusing to remove staging outside packages: {resolved}")
    if resolved.exists():
        shutil.rmtree(resolved)


def build_archive(staging_root: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    if temporary.exists():
        temporary.unlink()

    with zipfile.ZipFile(
        temporary,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
    ) as archive:
        for path in sorted(staging_root.rglob("*")):
            relative = path.relative_to(staging_root).as_posix()
            if path.is_dir():
                info = zipfile.ZipInfo(relative.rstrip("/") + "/")
                info.external_attr = (stat.S_IFDIR | 0o755) << 16
                archive.writestr(info, b"")
            elif path.is_file():
                archive.write(path, relative)

    if output.exists():
        output.unlink()
    temporary.replace(output)


def validate_archive(output: Path) -> None:
    forbidden_parts = {
        ".env",
        "auth.local.yaml",
        "node_modules",
        "offline-bundle",
        ".project-documentation",
        "__pycache__",
    }
    with zipfile.ZipFile(output) as archive:
        bad_entries = archive.testzip()
        if bad_entries is not None:
            raise RuntimeError(f"ZIP CRC check failed: {bad_entries}")
        for name in archive.namelist():
            parts = Path(name).parts
            if any(part in forbidden_parts for part in parts):
                raise RuntimeError(f"Forbidden file included: {name}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--staging", type=Path, default=DEFAULT_STAGING)
    parser.add_argument("--keep-staging", action="store_true")
    args = parser.parse_args()

    output = args.output.resolve()
    staging = args.staging.resolve()
    remove_staging_tree(staging)
    staging.mkdir(parents=True)

    copied = copy_source_tree(staging)
    build_archive(staging, output)
    validate_archive(output)

    if not args.keep_staging:
        remove_staging_tree(staging)

    digest = sha256_file(output)
    print(f"Archive: {output}")
    print(f"Files: {len(copied)}")
    print(f"Size: {output.stat().st_size} bytes")
    print(f"SHA256: {digest}")


if __name__ == "__main__":
    main()
