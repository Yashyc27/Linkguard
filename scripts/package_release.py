"""Build versioned extension zip and full clean-source release archive in dist/."""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

from linkguard import __version__

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    ".pytest_cache",
    "__pycache__",
    ".superpowers",
    "dist",
    "staged",
    "archived",
    "node_modules",
}

EXCLUDED_FILES = {
    ".env",
    "linkguard.db",
    "linkguard.db-wal",
    "linkguard.db-shm",
    "first_run_credentials.txt",
}


def package_extension(root: Path, out_zip: Path) -> Path:
    ext_dir = root / "extension"
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(ext_dir.rglob("*")):
            if path.is_file() and path.name not in EXCLUDED_FILES:
                zf.write(path, arcname=path.relative_to(ext_dir).as_posix())
    return out_zip


def package_release(root: Path, version: str) -> tuple[Path, Path]:
    dist_dir = root / "dist"
    ext_zip = package_extension(root, dist_dir / f"linkguard-extension-v{version}.zip")
    rel_zip = dist_dir / f"linkguard-v{version}.zip"
    prefix = f"linkguard-v{version}"

    with zipfile.ZipFile(rel_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(root)
            if any(part in EXCLUDED_DIRS for part in rel.parts):
                continue
            if path.name in EXCLUDED_FILES or path.suffix == ".pyc":
                continue
            zf.write(path, arcname=f"{prefix}/{rel.as_posix()}")
        # Include the packaged extension zip inside release archive
        zf.write(ext_zip, arcname=f"{prefix}/dist/{ext_zip.name}")
    return ext_zip, rel_zip


def main() -> None:
    parser = argparse.ArgumentParser(description="Package LinkGuard extension and release artifacts.")
    parser.add_argument("--version", default=__version__)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    ext_zip, rel_zip = package_release(root, args.version)
    print(f"Packaged extension: {ext_zip}")
    print(f"Packaged release:   {rel_zip}")


if __name__ == "__main__":
    main()
