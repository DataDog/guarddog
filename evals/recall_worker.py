#!/usr/bin/env python3
"""
Sandboxed worker for scanning a single malicious package ZIP.

Runs inside a Nono sandbox with no network access and restricted filesystem.
Called by recall.py orchestrator as a subprocess.

Usage (called by recall.py, not directly):
    python recall_worker.py --zip-path /path/to.zip --ecosystem pypi --output-path /path/to/result.json
"""

import argparse
import json
import os
import platform
import shutil
import sys
import tempfile
import zipfile

MAX_EXTRACTED_FILES = 5000
MAX_EXTRACTED_BYTES = 500 * 1024 * 1024  # 500MB


def canonicalize_tmp():
    """On macOS, /tmp is a symlink to /private/tmp. Nono needs the real path."""
    tmp = tempfile.gettempdir()
    return os.path.realpath(tmp)


def sandbox_file_grants(
    zip_path: str, output_path: str, metadata_file: str | None = None
) -> list[tuple[str, str]]:
    """Per-file grants as (realpath, mode), mode being "read" or "read_write".

    The metadata sidecar may live anywhere (e.g. a --work-dir outside the
    repo), so it needs its own read grant rather than relying on the project
    root grant.
    """
    grants = [
        (os.path.realpath(zip_path), "read"),
        (os.path.realpath(output_path), "read_write"),
    ]
    if metadata_file:
        grants.append((os.path.realpath(metadata_file), "read"))
    return grants


def setup_sandbox(
    tmp_dir: str,
    zip_path: str,
    output_path: str,
    guarddog_bin: str | None = None,
    metadata_file: str | None = None,
):
    try:
        import nono_py as nono
    except ImportError:
        print(
            "ERROR: nono-py not installed. Refusing to scan malicious packages without sandbox.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not nono.is_supported():
        print(
            "ERROR: Nono sandbox not supported on this platform. Refusing to run.",
            file=sys.stderr,
        )
        sys.exit(1)

    from guarddog.sandbox import _get_common_read_paths, _path_variants

    caps = nono.CapabilitySet()
    caps.allow_path(tmp_dir, nono.AccessMode.READ_WRITE)
    modes = {"read": nono.AccessMode.READ, "read_write": nono.AccessMode.READ_WRITE}
    for path, mode in sandbox_file_grants(zip_path, output_path, metadata_file):
        caps.allow_file(path, modes[mode])

    # The worker execs the guarddog CLI after the sandbox is applied, so the new
    # process needs the dynamic loader, shared libraries (/usr, /lib) and CA certs.
    # Landlock (Linux) denies anything not listed, unlike Seatbelt (macOS), which is
    # why missing system paths only break scans in CI.
    for path in _get_common_read_paths():
        caps.allow_path(path, nono.AccessMode.READ)
    for stdlib_variant in _path_variants(os.path.dirname(os.__file__)):
        caps.allow_path(stdlib_variant, nono.AccessMode.READ)

    # Allow guarddog source tree (installed as editable via .pth, so the source
    # dir is separate from the venv and must be explicitly allowed)
    project_root = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
    caps.allow_path(project_root, nono.AccessMode.READ)

    # Allow guarddog binary and its directory (for subprocess execution)
    if guarddog_bin:
        for gd_dir in _path_variants(os.path.dirname(guarddog_bin)):
            caps.allow_path(gd_dir, nono.AccessMode.READ)

    caps.block_network()

    # Dry-run validation (only for directory paths; allow_file paths can't be query_path'd)
    ctx = nono.QueryContext(caps)
    result = ctx.query_path(tmp_dir, nono.AccessMode.READ_WRITE)
    status = (
        result.get("status")
        if isinstance(result, dict)
        else getattr(result, "status", None)
    )
    if status == "denied":
        print(
            f"ERROR: sandbox validation failed for tmp_dir ({tmp_dir})", file=sys.stderr
        )
        sys.exit(1)

    nono.apply(caps)


def extract_zip(zip_path: str, dest: str):
    """Extract ZIP with safety limits."""
    total_bytes = 0
    total_files = 0

    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if total_files >= MAX_EXTRACTED_FILES:
                raise RuntimeError(
                    f"Too many files in archive (>{MAX_EXTRACTED_FILES})"
                )

            # Skip symlinks and directories
            if info.is_dir():
                continue
            if info.external_attr >> 16 & 0o120000 == 0o120000:
                continue

            # Path traversal check
            target = os.path.realpath(os.path.join(dest, info.filename))
            if not target.startswith(os.path.realpath(dest)):
                continue

            total_bytes += info.file_size
            if total_bytes > MAX_EXTRACTED_BYTES:
                raise RuntimeError(f"Archive too large (>{MAX_EXTRACTED_BYTES} bytes)")

            total_files += 1
            zf.extract(info, dest, pwd=b"infected")


def find_metadata_file(extracted_dir: str) -> str | None:
    """Find a package_info-*.json metadata file in the extracted directory."""
    for root, _dirs, files in os.walk(extracted_dir):
        for f in files:
            if f.startswith("package_info-") and f.endswith(".json"):
                return os.path.join(root, f)
    return None


def scan_package(
    extracted_dir: str,
    ecosystem: str,
    guarddog_bin: str | None = None,
    metadata_file: str | None = None,
) -> dict:
    """Run guarddog scan on the extracted directory via CLI."""
    import subprocess as sp

    if not guarddog_bin:
        guarddog_bin = shutil.which("guarddog")
    if not guarddog_bin:
        return {"results": {}, "error": "guarddog not found on PATH"}

    # --no-sandbox: the worker process is already sandboxed; guarddog must not apply a second sandbox
    cmd = [
        guarddog_bin,
        ecosystem,
        "scan",
        "--no-sandbox",
        "--output-format",
        "json",
        extracted_dir,
    ]

    # Pass metadata file if available (enables metadata rules for local scans):
    # either an explicitly supplied sidecar, or one shipped inside the extracted dir
    metadata_file = metadata_file or find_metadata_file(extracted_dir)
    if metadata_file:
        cmd.extend(["--metadata", metadata_file])

    try:
        proc = sp.run(cmd, capture_output=True, text=True, timeout=90)
        stdout = proc.stdout.strip()
        if stdout:
            return {"results": json.loads(stdout), "error": None}
        return {"results": {}, "error": f"Exit {proc.returncode}: {proc.stderr[:500]}"}
    except sp.TimeoutExpired:
        return {"results": {}, "error": "guarddog scan timeout"}
    except Exception as e:
        return {"results": {}, "error": str(e)[:500]}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zip-path", required=True)
    parser.add_argument("--ecosystem", required=True, choices=["pypi", "npm", "go"])
    parser.add_argument("--output-path", required=True)
    parser.add_argument("--guarddog-bin", default=None, help="Path to guarddog binary")
    parser.add_argument(
        "--metadata-file",
        default=None,
        help="Optional package metadata JSON sidecar (enables metadata rules)",
    )
    parser.add_argument(
        "--no-sandbox",
        action="store_true",
        help="Skip sandbox (DANGEROUS, for testing only)",
    )
    return parser


def main():
    args = build_parser().parse_args()

    zip_path = os.path.realpath(args.zip_path)
    output_path = os.path.realpath(args.output_path)

    tmp_base = canonicalize_tmp()
    tmp_dir = tempfile.mkdtemp(dir=tmp_base, prefix="guarddog_recall_")

    guarddog_bin = args.guarddog_bin or shutil.which("guarddog")

    try:
        if not args.no_sandbox:
            setup_sandbox(
                tmp_dir,
                zip_path,
                output_path,
                guarddog_bin,
                metadata_file=args.metadata_file,
            )

        extract_zip(zip_path, tmp_dir)
        scan_result = scan_package(
            tmp_dir, args.ecosystem, guarddog_bin, metadata_file=args.metadata_file
        )

        with open(output_path, "w") as f:
            json.dump(scan_result, f, indent=2)

    except Exception as e:
        error_result = {"results": {}, "error": str(e)[:500]}
        try:
            with open(output_path, "w") as f:
                json.dump(error_result, f, indent=2)
        except Exception:
            pass
        sys.exit(1)

    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
