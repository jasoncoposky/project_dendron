#!/usr/bin/env python3
"""Independent cvc5 Dual-Solver Cross-Checker for Telos --emit-smt2 VC Bundles.

Stdlib-only Python 3 CLI that independently verifies every exported *.smt2
verification condition in a directory using a pinned cvc5 binary (default:
tools/specular/cache/cvc5). Fails closed on missing/empty directories, escaping
symlinks, manifest tampering, NUL/non-UTF-8 inputs, timeouts, bounded-output
overflows, multi-line stdout, syntax/solver errors, or any non-`unsat` result.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CVC5_BIN = SCRIPT_DIR / "cache" / "cvc5"
_MAX_ERROR_CHARS = 1000
_MAX_STREAM_BYTES = 65536
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _cap_error(msg: str, max_chars: int = _MAX_ERROR_CHARS) -> str:
    text = msg.strip()
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


def _has_nul(s: str | None) -> bool:
    return s is not None and "\x00" in s


def _is_valid_utf8_name(name: str) -> bool:
    try:
        name.encode("utf-8", errors="strict")
        return "\x00" not in name
    except UnicodeEncodeError:
        return False


def _run_bounded(
    cmd: list[str],
    timeout_s: float,
    max_stream_bytes: int = _MAX_STREAM_BYTES,
) -> tuple[int, bytes, bytes, bool, bool]:
    """Run subprocess with stdin=DEVNULL and strict per-stream byte caps.

    Returns (returncode, stdout_bytes, stderr_bytes, timed_out, output_exceeded).
    """
    proc = subprocess.Popen(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_exceeded = [False]
    err_exceeded = [False]
    kill_lock = threading.Lock()

    def _terminate_proc() -> None:
        with kill_lock:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass

    def _reader(stream: Any, chunks: list[bytes], exceeded_flag: list[bool]) -> None:
        total = 0
        try:
            while True:
                data = stream.read(4096)
                if not data:
                    break
                if total + len(data) > max_stream_bytes:
                    keep = max(0, max_stream_bytes - total)
                    if keep:
                        chunks.append(data[:keep])
                    exceeded_flag[0] = True
                    _terminate_proc()
                    break
                chunks.append(data)
                total += len(data)
        except OSError:
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    t_out = threading.Thread(target=_reader, args=(proc.stdout, out_chunks, out_exceeded), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, err_chunks, err_exceeded), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_proc()
        try:
            rc = proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            rc = -1

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    return rc, b"".join(out_chunks), b"".join(err_chunks), timed_out, (out_exceeded[0] or err_exceeded[0])


def _discover_cvc5(explicit: str | None) -> tuple[Path | None, str | None]:
    if explicit is not None:
        if _has_nul(explicit) or not explicit.strip():
            return None, "invalid --cvc5 path"
        p = Path(explicit).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve(), None
        return None, f"cvc5 binary not found or not executable: {explicit}"

    env_raw = os.environ.get("CVC5_BIN")
    if _has_nul(env_raw):
        return None, "NUL byte rejected in CVC5_BIN environment variable"

    candidates: list[Path] = [DEFAULT_CVC5_BIN]
    if env_raw and env_raw.strip():
        candidates.append(Path(env_raw.strip()).expanduser())
    which_bin = shutil.which("cvc5")
    if which_bin:
        candidates.append(Path(which_bin))

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve(), None
    return None, "cvc5 binary not found; run tools/specular/fetch_cvc5.sh or pass --cvc5 <bin>"


def _get_solver_version(cvc5_bin: Path) -> str:
    try:
        rc, out_b, err_b, timed_out, _ = _run_bounded([str(cvc5_bin), "--version"], timeout_s=5.0)
        if timed_out or rc != 0:
            return "unknown"
        text = out_b.decode("utf-8", errors="replace") + "\n" + err_b.decode("utf-8", errors="replace")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped:
                return _cap_error(stripped, 200)
    except OSError:
        pass
    return "unknown"


def _is_contained_in(path: Path, container: Path) -> bool:
    try:
        return path.resolve(strict=True).is_relative_to(container.resolve(strict=True))
    except OSError:
        return False


def _compute_bundle_sha256_ordered(items: list[tuple[str, bytes]]) -> str:
    """Canonical SHA-256 framing: <filename_utf8>\\0<ascii_decimal_byte_len>\\0<file_bytes>."""
    h = hashlib.sha256()
    for name, data in items:
        h.update(name.encode("utf-8", errors="strict"))
        h.update(b"\x00")
        h.update(str(len(data)).encode("ascii"))
        h.update(b"\x00")
        h.update(data)
    return h.hexdigest()


def _validate_manifest(
    resolved_dir: Path,
    disk_bytes_by_name: dict[str, bytes],
) -> tuple[list[str] | None, str | None, str | None]:
    """Validate <smt2_dir>/manifest.json if present.

    Returns (manifest_file_order, manifest_sha256, error_msg).
    If manifest.json does not exist, returns (None, None, None).
    """
    manifest_path = resolved_dir / "manifest.json"
    if not os.path.lexists(manifest_path):
        return None, None, None

    if manifest_path.is_symlink() and not _is_contained_in(manifest_path, resolved_dir):
        return None, None, "manifest.json symlink escapes --smt2-dir (rejected fail-closed)"
    if not _is_contained_in(manifest_path, resolved_dir) or not manifest_path.is_file():
        return None, None, "manifest.json is not a regular contained file (rejected fail-closed)"

    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        return None, None, f"failed to read manifest.json: {exc}"

    if b"\x00" in raw:
        return None, None, "manifest.json contains NUL byte (rejected fail-closed)"

    try:
        text = raw.decode("utf-8", errors="strict")
        doc = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, None, f"invalid UTF-8/JSON in manifest.json: {exc}"

    if not isinstance(doc, dict):
        return None, None, "manifest.json root must be a JSON object"
    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        return None, None, f"unsupported manifest.json schema_version: {doc.get('schema_version')!r}"
    if doc.get("digest_alg") != "sha256":
        return None, None, f"unsupported manifest.json digest_alg: {doc.get('digest_alg')!r}"

    claimed_sha = doc.get("smt2_bundle_sha256")
    if not isinstance(claimed_sha, str) or not _SHA256_HEX_RE.match(claimed_sha):
        return None, None, "manifest.json smt2_bundle_sha256 must be 64 lowercase hex chars"

    files = doc.get("files")
    if not isinstance(files, list):
        return None, None, "manifest.json files must be a JSON list"

    seen: set[str] = set()
    ordered_names: list[str] = []
    for item in files:
        if not isinstance(item, str) or not _is_valid_utf8_name(item):
            return None, None, "manifest.json contains invalid filename entry"
        if "/" in item or "\\" in item or item in (".", "..") or not item.endswith(".smt2"):
            return None, None, f"manifest.json contains invalid relative .smt2 filename: {item!r}"
        if item in seen:
            return None, None, f"manifest.json contains duplicate filename: {item!r}"
        seen.add(item)
        ordered_names.append(item)

    disk_names = set(disk_bytes_by_name.keys())
    if seen != disk_names:
        missing = sorted(seen - disk_names)
        extra = sorted(disk_names - seen)
        return (
            None,
            None,
            f"manifest.json file set mismatch (missing={missing[:5]}, extra={extra[:5]})",
        )

    recomputed = _compute_bundle_sha256_ordered([(n, disk_bytes_by_name[n]) for n in ordered_names])
    if recomputed != claimed_sha:
        return (
            None,
            None,
            f"manifest.json smt2_bundle_sha256 mismatch (claimed={claimed_sha}, actual={recomputed})",
        )

    return ordered_names, claimed_sha, None


def _check_one_file(cvc5_bin: Path, file_path: Path, timeout_ms: int) -> dict[str, Any]:
    cmd = [
        str(cvc5_bin),
        "--lang",
        "smt2",
        f"--tlimit={timeout_ms}",
        str(file_path),
    ]
    hard_timeout_s = max(2.0, (timeout_ms / 1000.0) + 5.0)
    t0 = time.monotonic()
    try:
        rc, out_b, err_b, timed_out, exceeded = _run_bounded(cmd, timeout_s=hard_timeout_s)
    except OSError as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "file": file_path.name,
            "ok": False,
            "status": "exec_error",
            "returncode": -1,
            "elapsed_ms": elapsed_ms,
            "error": _cap_error(str(exc)),
        }

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    stdout_text = out_b.decode("utf-8", errors="replace")
    stderr_text = err_b.decode("utf-8", errors="replace")

    if timed_out:
        return {
            "file": file_path.name,
            "ok": False,
            "status": "timeout",
            "returncode": rc,
            "elapsed_ms": elapsed_ms,
            "error": _cap_error(f"cvc5 exceeded hard timeout ({hard_timeout_s:.1f}s)"),
        }

    if exceeded:
        return {
            "file": file_path.name,
            "ok": False,
            "status": "output_limit_exceeded",
            "returncode": rc,
            "elapsed_ms": elapsed_ms,
            "error": _cap_error(f"cvc5 output exceeded {_MAX_STREAM_BYTES} bytes per stream"),
        }

    stdout_lines = [ln.strip() for ln in stdout_text.splitlines() if ln.strip()]

    if rc == 0 and stdout_lines == ["unsat"]:
        return {
            "file": file_path.name,
            "ok": True,
            "status": "unsat",
            "returncode": 0,
            "elapsed_ms": elapsed_ms,
        }

    if any(ln == "sat" for ln in stdout_lines):
        status = "sat"
    elif any(ln == "unknown" for ln in stdout_lines):
        status = "unknown"
    elif "timeout" in (stderr_text + "\n" + stdout_text).lower():
        status = "timeout"
    else:
        status = "error"

    err_parts: list[str] = []
    if stdout_lines:
        err_parts.append("stdout=" + " | ".join(stdout_lines))
    if stderr_text.strip():
        err_parts.append("stderr=" + stderr_text.strip())
    if not err_parts:
        err_parts.append(f"returncode={rc}")

    return {
        "file": file_path.name,
        "ok": False,
        "status": status,
        "returncode": rc,
        "elapsed_ms": elapsed_ms,
        "error": _cap_error("; ".join(err_parts)),
    }


def _emit_report(report: dict[str, Any], as_json: bool) -> int:
    if as_json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        status = "OK" if report["ok"] else "FAIL"
        sys.stdout.write(
            f"dual-solver ({report['solver']}): {status} "
            f"checked={report['checked']} unsat={report['unsat']} "
            f"disagreements={len(report['disagreements'])} "
            f"elapsed_ms={report['elapsed_ms']}\n"
        )
        if report.get("error"):
            sys.stderr.write(f"error: {report['error']}\n")
        for d in report["disagreements"]:
            sys.stderr.write(
                f"  DISAGREEMENT {d.get('file', '?')}: status={d.get('status', '?')} "
                f"{d.get('error', '')}\n"
            )
    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independently cross-check Telos --emit-smt2 VC bundles using cvc5."
    )
    parser.add_argument("--smt2-dir", required=True, help="Directory containing exported *.smt2 VC files")
    parser.add_argument("--cvc5", default=None, help="Path to cvc5 binary (default: tools/specular/cache/cvc5)")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker count (1..16)")
    parser.add_argument("--timeout-ms", type=int, default=5000, help="Per-VC solver timeout in ms (100..60000)")
    parser.add_argument("--filter-prefix", default="", help="Optional filename prefix filter")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary on stdout")
    args = parser.parse_args(argv)

    t_start = time.monotonic()

    def _fail_report(
        err: str,
        solver_version: str = "unknown",
        disagreements: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "ok": False,
            "solver": "cvc5",
            "solver_version": solver_version,
            "checked": 0,
            "unsat": 0,
            "smt2_bundle_sha256": "",
            "elapsed_ms": int((time.monotonic() - t_start) * 1000),
            "disagreements": disagreements or [],
            "error": _cap_error(err),
        }

    if _has_nul(args.smt2_dir) or _has_nul(args.cvc5) or _has_nul(args.filter_prefix):
        return _emit_report(_fail_report("NUL byte rejected in CLI argument"), args.json)

    if args.workers <= 0:
        return _emit_report(_fail_report(f"invalid --workers {args.workers} (must be >= 1)"), args.json)
    if args.timeout_ms <= 0:
        return _emit_report(_fail_report(f"invalid --timeout-ms {args.timeout_ms} (must be >= 1)"), args.json)

    workers = min(args.workers, 16)
    timeout_ms = max(100, min(args.timeout_ms, 60000))

    smt2_dir = Path(args.smt2_dir)
    if not smt2_dir.exists() or not smt2_dir.is_dir():
        return _emit_report(_fail_report(f"--smt2-dir does not exist or is not a directory: {args.smt2_dir}"), args.json)

    try:
        resolved_dir = smt2_dir.resolve(strict=True)
    except OSError as exc:
        return _emit_report(_fail_report(f"failed to resolve --smt2-dir: {exc}"), args.json)

    cvc5_bin, cvc5_err = _discover_cvc5(args.cvc5)
    if cvc5_bin is None:
        return _emit_report(_fail_report(cvc5_err or "cvc5 binary not found"), args.json)

    solver_version = _get_solver_version(cvc5_bin)

    try:
        entries = sorted(resolved_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        return _emit_report(_fail_report(f"failed to list --smt2-dir: {exc}", solver_version), args.json)

    all_valid_by_name: dict[str, Path] = {}
    all_bytes_by_name: dict[str, bytes] = {}
    disagreements: list[dict[str, Any]] = []
    prefix = args.filter_prefix

    for entry in entries:
        if not entry.name.endswith(".smt2"):
            continue
        if not _is_valid_utf8_name(entry.name):
            safe_name = entry.name.encode("utf-8", errors="replace").decode("utf-8")
            disagreements.append(
                {
                    "file": safe_name,
                    "status": "invalid_filename_utf8",
                    "returncode": -1,
                    "error": "non-UTF-8 .smt2 filename rejected fail-closed",
                }
            )
            continue
        if entry.is_symlink() and not _is_contained_in(entry, resolved_dir):
            disagreements.append(
                {
                    "file": entry.name,
                    "status": "symlink_escape",
                    "returncode": -1,
                    "error": "symlink escapes --smt2-dir (rejected fail-closed)",
                }
            )
            continue
        if not _is_contained_in(entry, resolved_dir):
            disagreements.append(
                {
                    "file": entry.name,
                    "status": "path_escape",
                    "returncode": -1,
                    "error": "file path escapes --smt2-dir (rejected fail-closed)",
                }
            )
            continue
        if not entry.is_file():
            disagreements.append(
                {
                    "file": entry.name,
                    "status": "not_regular_file",
                    "returncode": -1,
                    "error": "non-regular .smt2 entry rejected fail-closed",
                }
            )
            continue

        try:
            raw_bytes = entry.read_bytes()
        except OSError as exc:
            disagreements.append(
                {
                    "file": entry.name,
                    "status": "read_error",
                    "returncode": -1,
                    "error": _cap_error(f"failed to read .smt2 file: {exc}"),
                }
            )
            continue

        if b"\x00" in raw_bytes:
            disagreements.append(
                {
                    "file": entry.name,
                    "status": "nul_byte",
                    "returncode": -1,
                    "error": ".smt2 file contains NUL byte (rejected fail-closed)",
                }
            )
            continue

        try:
            raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            disagreements.append(
                {
                    "file": entry.name,
                    "status": "invalid_utf8",
                    "returncode": -1,
                    "error": _cap_error(f".smt2 file is not valid UTF-8: {exc}"),
                }
            )
            continue

        all_valid_by_name[entry.name] = entry
        all_bytes_by_name[entry.name] = raw_bytes

    # Validate manifest.json against full directory contents if present (fail-closed)
    manifest_order, manifest_sha, manifest_err = _validate_manifest(resolved_dir, all_bytes_by_name)
    if manifest_err is not None:
        return _emit_report(_fail_report(manifest_err, solver_version, disagreements), args.json)

    # Order files by manifest.json order when present, otherwise sorted by filename
    ordered_names = manifest_order if manifest_order is not None else sorted(all_valid_by_name.keys())
    selected_names = [n for n in ordered_names if not prefix or n.startswith(prefix)]
    selected_files = [all_valid_by_name[n] for n in selected_names]

    if not selected_files:
        return _emit_report(
            _fail_report("no valid .smt2 files found in --smt2-dir (fail-closed)", solver_version, disagreements),
            args.json,
        )

    if manifest_sha is not None and not prefix:
        bundle_sha256 = manifest_sha
    else:
        bundle_sha256 = _compute_bundle_sha256_ordered([(n, all_bytes_by_name[n]) for n in selected_names])

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_check_one_file, cvc5_bin, f, timeout_ms) for f in selected_files]
        for fut in futs:
            results.append(fut.result())

    unsat_count = 0
    for res in results:
        if res["ok"]:
            unsat_count += 1
        else:
            disagreements.append(
                {
                    "file": res["file"],
                    "status": res["status"],
                    "returncode": res["returncode"],
                    "error": res["error"],
                }
            )

    disagreements.sort(key=lambda item: item.get("file", ""))
    checked_count = len(selected_files)
    all_ok = checked_count > 0 and unsat_count == checked_count and len(disagreements) == 0

    report = {
        "ok": all_ok,
        "solver": "cvc5",
        "solver_version": solver_version,
        "checked": checked_count,
        "unsat": unsat_count,
        "smt2_bundle_sha256": bundle_sha256,
        "elapsed_ms": int((time.monotonic() - t_start) * 1000),
        "disagreements": disagreements,
    }
    return _emit_report(report, args.json)


if __name__ == "__main__":
    raise SystemExit(main())
