#!/usr/bin/env python3
"""Unified Cross-Stack Formal Verification Runner (Telos Vertical + Specular TLA+ Horizontal).

Stdlib-only Python 3 CLI that discovers Telos workspaces and Specular TLA+ protocol
specifications across sibling repositories, runs vertical SMT verification/tests,
optional `telos ws explain` contract-strength & TCB accounting (`--with-explain`),
optional independent `cvc5` dual-solver cross-checking (`--dual-solver` /
`--dual-solver-all`), deterministic 3-bucket C++ LOC accounting, horizontal TLC
model checks, optional auto-sync of `docs/ASSURANCE.md` (`--write-assurance`),
and emits a deterministic schema_version=1 JSON report.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DENDRON_ROOT = SCRIPT_DIR.parent.parent
DEFAULT_ROOT = DENDRON_ROOT.parent
SPECULAR_RUNNER = SCRIPT_DIR / "specular_run.py"
DUAL_SOLVER_CHECKER = SCRIPT_DIR / "dual_solver_check.py"
DEFAULT_CVC5_BIN = SCRIPT_DIR / "cache" / "cvc5"

ASSURANCE_BEGIN_MARKER = "<!-- BEGIN:AUTO_ASSURANCE -->"
ASSURANCE_END_MARKER = "<!-- END:AUTO_ASSURANCE -->"
PROVEN_TIERS = frozenset({"proven_kernel", "proven_policy"})

_PASS_LINE_RE = re.compile(r"^PASS\b")
_FAIL_LINE_RE = re.compile(r"^FAIL\b")
_WS_TEST_SUMMARY_RE = re.compile(r"ws\s+test:\s*(\d+)\s*/\s*(\d+)\s+passed", re.IGNORECASE)
_MAX_ERROR_CHARS = 2000

_CPP_EXTENSIONS = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"})
_CPP_SCAN_TOP_DIRS = (
    "src",
    "include",
    "tools",
    "ui",
    "studio",
    "bench",
    "benchmarks",
    "benchmark",
    "examples",
    "cli",
)
_CPP_EXCLUDED_DIR_NAMES = frozenset(
    {".git", "third_party", "vendor", "tests", "test", "external", "deps", "node_modules"}
)
_OFFLINE_TOOLING_DIR_NAMES = frozenset(
    {
        "tools",
        "ui",
        "studio",
        "bench",
        "benchmarks",
        "benchmark",
        "examples",
        "cli",
        "synth",
        "modelcheck",
        "mcp",
    }
)
_OFFLINE_TOOLING_EXACT_STEMS = frozenset(
    {
        "cli_main",
        "cli_client",
        "verify_main",
        "http_ui",
        "synth",
        "synth_z3",
        "synth_profiles",
        "synthesis",
        "modelcheck_tla",
    }
)
_OFFLINE_TOOLING_PREFIXES = ("cli_", "bench_", "demo_", "synth_", "mcp_", "studio_")
_OFFLINE_TOOLING_SUFFIXES = ("_demo", "_bench", "_benchmark", "_cli", "_ui", "_mcp")

_FRONTEND_DIR_NAMES = frozenset(
    {"plugin", "server", "http", "s3", "fuse", "rpc", "wire", "frontend"}
)
_FRONTEND_EXACT_STEMS = frozenset(
    {
        "main",
        "server_main",
        "protocol_heads",
        "http_server",
        "http_helpers",
        "zmq_server",
        "rpc_server",
        "rpc_protocol",
        "remote_client",
        "sigv4",
        "gateway",
    }
)
_FRONTEND_PREFIXES = (
    "http_routes",
    "http_server",
    "http_helpers",
    "s3_",
    "fuse_",
    "irods_",
    "protocol_heads",
    "wire_",
    "plugin_",
    "re_plugin",
    "db_plugin",
    "db_ops_",
    "server_main",
)
_FRONTEND_SUFFIXES = ("_server_main", "_routes", "_gateway", "_wire")


def _cap_error(msg: str, max_chars: int = _MAX_ERROR_CHARS) -> str:
    text = msg.strip()
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


def _has_nul(s: str | None) -> bool:
    return s is not None and "\x00" in s


def _safe_resolve(path: Path, strict: bool = False) -> Path | None:
    try:
        return path.resolve(strict=strict)
    except (OSError, RuntimeError):
        return None


def _is_contained_in(path: Path, container: Path) -> bool:
    try:
        return path.resolve(strict=False).is_relative_to(container.resolve(strict=False))
    except (OSError, RuntimeError):
        return False


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_text(path: Path, payload: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fp:
            tmp_path = Path(fp.name)
            fp.write(payload)
            fp.flush()
            if mode is not None:
                os.fchmod(fp.fileno(), mode)
            os.fsync(fp.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _validate_out_target(raw_out: str) -> Path:
    """Validate --out target fail-closed without resolving the final component."""
    if _has_nul(raw_out):
        raise ValueError("--out must not contain null bytes")
    if not raw_out.strip():
        raise ValueError("--out must not be empty or whitespace-only")
    out_path = Path(raw_out).expanduser()
    try:
        st = os.lstat(out_path)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise ValueError(f"--out path cannot be stat'd: '{out_path}' ({exc})") from exc

    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"--out target must not be a symlink: '{out_path}'")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"--out target must be a regular file: '{out_path}'")
    return out_path


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    mode = 0o644
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"--out target must not be a symlink: '{path}'")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"--out target must be a regular file: '{path}'")
        mode = stat.S_IMODE(st.st_mode)
    payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
    _atomic_write_text(path, payload, mode=mode)


def _discover_telos_bin(root: Path, explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        return p.resolve() if p.exists() else p

    candidates: list[Path] = [root / "project_telos" / "build" / "telos"]
    env_bin = os.environ.get("TELOS_BIN", "").strip()
    if env_bin and not _has_nul(env_bin):
        candidates.append(Path(env_bin).expanduser())
    which_bin = shutil.which("telos")
    if which_bin:
        candidates.append(Path(which_bin))
    candidates.append(Path.home() / ".local" / "bin" / "telos")

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    return None


def _discover_cvc5_bin(explicit: str | None) -> tuple[Path | None, str | None]:
    """Auto-discover cvc5 in strict precedence order:
    1. --cvc5-bin
    2. CVC5_BIN environment variable
    3. tools/specular/cache/cvc5
    4. shutil.which("cvc5")
    """
    if explicit is not None:
        if _has_nul(explicit) or not explicit.strip():
            return None, "invalid --cvc5-bin path"
        p = Path(explicit).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve(), None
        return None, f"cvc5 binary not found or not executable: '{explicit}'"

    env_raw = os.environ.get("CVC5_BIN")
    if _has_nul(env_raw):
        return None, "NUL byte rejected in CVC5_BIN environment variable"

    candidates: list[Path] = []
    if env_raw and env_raw.strip():
        candidates.append(Path(env_raw.strip()).expanduser())
    candidates.append(DEFAULT_CVC5_BIN)
    which_bin = shutil.which("cvc5")
    if which_bin:
        candidates.append(Path(which_bin))

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve(), None
    return (
        None,
        "cvc5 binary not found or not executable (pass --cvc5-bin, set CVC5_BIN, or run tools/specular/fetch_cvc5.sh)",
    )


def _get_cvc5_version(cvc5_bin: Path) -> str:
    try:
        proc = subprocess.run(
            [str(cvc5_bin), "--version"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5,
        )
        if proc.returncode != 0:
            return "unknown"
        combined = f"{proc.stdout}\n{proc.stderr}"
        for line in combined.splitlines():
            stripped = line.strip()
            if stripped:
                return _cap_error(stripped, 200)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return "unknown"


def _has_tla_specs(repo_dir: Path) -> bool:
    resolved_repo = _safe_resolve(repo_dir)
    if resolved_repo is None:
        return False
    tla_dir = repo_dir / "specs" / "tla"
    if not tla_dir.is_dir() or not _is_contained_in(tla_dir, resolved_repo):
        return False
    return any(
        p.is_file() and _is_contained_in(p, resolved_repo)
        for p in tla_dir.glob("*.tla")
    )


def _discover_repos(root: Path, repos_arg: str | None) -> list[tuple[str, Path]]:
    resolved_root = _safe_resolve(root)
    if resolved_root is None:
        return []
    if repos_arg is not None:
        names = sorted({item.strip() for item in repos_arg.split(",") if item.strip()})
        return [(name, root / name) for name in names]

    discovered: list[tuple[str, Path]] = []
    if not root.is_dir():
        return discovered

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if not _is_contained_in(entry, resolved_root):
            continue
        resolved_entry = _safe_resolve(entry)
        if resolved_entry is None:
            continue
        ws_dir = entry / "telos"
        ws_file = ws_dir / "telos.workspace.json"
        has_telos = (
            ws_file.is_file()
            and _is_contained_in(ws_dir, resolved_entry)
            and _is_contained_in(ws_file, resolved_entry)
        )
        has_tla = _has_tla_specs(entry)
        if has_telos or has_tla:
            discovered.append((entry.name, entry))
    return discovered


def _parse_json_from_stdout(stdout_text: str) -> dict[str, Any]:
    text = stdout_text.strip()
    if not text:
        raise ValueError("empty stdout")
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    pos = 0
    while True:
        idx = text.find("{", pos)
        if idx == -1:
            break
        try:
            parsed, _end = decoder.raw_decode(text, idx)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        pos = idx + 1
    raise ValueError("no valid JSON object found in stdout")


def _count_file_lines(path: Path) -> int:
    try:
        with path.open("rb") as fp:
            return sum(1 for _ in fp)
    except OSError:
        return 0


def _count_telos_loc(ws_dir: Path, resolved_repo: Path) -> int:
    """Count total lines across all contained non-symlink *.telos files under ws_dir."""
    if ws_dir.is_symlink():
        return 0
    resolved_ws = _safe_resolve(ws_dir)
    if resolved_ws is None or not resolved_ws.is_dir() or not _is_contained_in(resolved_ws, resolved_repo):
        return 0

    seen_real: set[Path] = set()
    total = 0
    for dirpath, dirnames, filenames in os.walk(resolved_ws, followlinks=False):
        cur_dir = Path(dirpath)
        pruned_dirs: list[str] = []
        for d in sorted(dirnames):
            if d.startswith(".") or d.lower().startswith("build"):
                continue
            sub = cur_dir / d
            if sub.is_symlink():
                continue
            if not _is_contained_in(sub, resolved_ws) or not _is_contained_in(sub, resolved_repo):
                continue
            pruned_dirs.append(d)
        dirnames[:] = pruned_dirs
        for fname in sorted(filenames):
            if not fname.endswith(".telos"):
                continue
            fpath = cur_dir / fname
            if fpath.is_symlink():
                continue
            if not _is_contained_in(fpath, resolved_ws) or not _is_contained_in(
                fpath, resolved_repo
            ):
                continue
            if not fpath.is_file():
                continue
            real_path = _safe_resolve(fpath)
            if real_path is None or real_path in seen_real:
                continue
            seen_real.add(real_path)
            total += _count_file_lines(real_path)
    return total


def _classify_cpp_file(rel: Path) -> str:
    """Deterministically classify a repo-relative C/C++ file into exactly one bucket.

    Precedence (checked in order so every file lands in exactly 1 bucket):
      1. `offline_tooling_ui_loc`:
         - Any parent directory segment in {tools, ui, studio, bench, benchmarks,
           benchmark, examples, cli, synth, modelcheck, mcp}; OR
         - Stem in {cli_main, cli_client, verify_main, http_ui, synth, synth_z3,
           synth_profiles, synthesis, modelcheck_tla}; OR
         - Stem prefix in {cli_, bench_, demo_, synth_, mcp_, studio_}; OR
         - Stem suffix in {_demo, _bench, _benchmark, _cli, _ui, _mcp}.
      2. `runtime_frontend_loc`:
         - Any parent directory segment in {plugin, server, http, s3, fuse, rpc,
           wire, frontend}; OR
         - Stem in {main, server_main, protocol_heads, http_server, http_helpers,
           zmq_server, rpc_server, rpc_protocol, remote_client, sigv4, gateway}; OR
         - Stem prefix in {http_routes, http_server, http_helpers, s3_, fuse_,
           irods_, protocol_heads, wire_, plugin_, re_plugin, db_plugin, db_ops_,
           server_main}; OR
         - Stem suffix in {_server_main, _routes, _gateway, _wire}.
      3. `runtime_trusted_loc`:
         - All remaining C/C++ files under `src/` and `include/` (core runtime,
           storage, KV, codec, PEP engine, ProofCert loader, crypto, capability /
           lease / federation glue).
    """
    parent_parts = [p.lower() for p in rel.parts[:-1]]
    stem = rel.stem.lower()

    if any(p in _OFFLINE_TOOLING_DIR_NAMES for p in parent_parts):
        return "offline_tooling_ui_loc"
    if (
        stem in _OFFLINE_TOOLING_EXACT_STEMS
        or stem.startswith(_OFFLINE_TOOLING_PREFIXES)
        or stem.endswith(_OFFLINE_TOOLING_SUFFIXES)
    ):
        return "offline_tooling_ui_loc"

    if any(p in _FRONTEND_DIR_NAMES for p in parent_parts):
        return "runtime_frontend_loc"
    if (
        stem in _FRONTEND_EXACT_STEMS
        or stem.startswith(_FRONTEND_PREFIXES)
        or stem.endswith(_FRONTEND_SUFFIXES)
    ):
        return "runtime_frontend_loc"

    return "runtime_trusted_loc"


def _empty_cpp_loc() -> dict[str, Any]:
    return {
        "runtime_trusted_loc": 0,
        "runtime_frontend_loc": 0,
        "offline_tooling_ui_loc": 0,
        "total_cpp_loc": 0,
        "files_counted": 0,
        "bucket_files": {
            "runtime_trusted": 0,
            "runtime_frontend": 0,
            "offline_tooling_ui": 0,
        },
    }


def _count_cpp_loc(repo_dir: Path, resolved_repo: Path) -> dict[str, Any]:
    """Containment-checked 3-bucket C/C++ LOC scan across a repository."""
    buckets = {
        "runtime_trusted_loc": 0,
        "runtime_frontend_loc": 0,
        "offline_tooling_ui_loc": 0,
    }
    bucket_files = {
        "runtime_trusted": 0,
        "runtime_frontend": 0,
        "offline_tooling_ui": 0,
    }
    bucket_to_file_key = {
        "runtime_trusted_loc": "runtime_trusted",
        "runtime_frontend_loc": "runtime_frontend",
        "offline_tooling_ui_loc": "offline_tooling_ui",
    }
    seen_real: set[Path] = set()

    for top_name in _CPP_SCAN_TOP_DIRS:
        top_dir = repo_dir / top_name
        if top_dir.is_symlink() or not top_dir.is_dir() or not _is_contained_in(top_dir, resolved_repo):
            continue
        for dirpath, dirnames, filenames in os.walk(top_dir, followlinks=False):
            cur_dir = Path(dirpath)
            pruned: list[str] = []
            for d in sorted(dirnames):
                d_low = d.lower()
                if (
                    d_low in _CPP_EXCLUDED_DIR_NAMES
                    or d_low.startswith("build")
                    or d.startswith(".")
                ):
                    continue
                sub = cur_dir / d
                if sub.is_symlink() or not _is_contained_in(sub, resolved_repo):
                    continue
                pruned.append(d)
            dirnames[:] = pruned

            for fname in sorted(filenames):
                fpath = cur_dir / fname
                if fpath.suffix.lower() not in _CPP_EXTENSIONS:
                    continue
                if fpath.is_symlink():
                    continue
                if not _is_contained_in(fpath, resolved_repo) or not fpath.is_file():
                    continue
                real_path = _safe_resolve(fpath)
                if real_path is None or real_path in seen_real:
                    continue
                seen_real.add(real_path)

                try:
                    rel = fpath.relative_to(repo_dir)
                except ValueError:
                    continue
                if any(
                    seg.lower() in _CPP_EXCLUDED_DIR_NAMES
                    or seg.lower().startswith("build")
                    or seg.startswith(".")
                    for seg in rel.parts[:-1]
                ):
                    continue

                loc = _count_file_lines(real_path)
                bucket = _classify_cpp_file(rel)
                buckets[bucket] += loc
                bucket_files[bucket_to_file_key[bucket]] += 1

    total_cpp_loc = (
        buckets["runtime_trusted_loc"]
        + buckets["runtime_frontend_loc"]
        + buckets["offline_tooling_ui_loc"]
    )
    files_counted = sum(bucket_files.values())
    return {
        "runtime_trusted_loc": buckets["runtime_trusted_loc"],
        "runtime_frontend_loc": buckets["runtime_frontend_loc"],
        "offline_tooling_ui_loc": buckets["offline_tooling_ui_loc"],
        "total_cpp_loc": total_cpp_loc,
        "files_counted": files_counted,
        "bucket_files": bucket_files,
    }


def _run_telos_verify(
    telos_bin: Path | None,
    ws_dir: Path,
    timeout: int,
    emit_smt2_dir: Path | None = None,
) -> dict[str, Any]:
    if telos_bin is None or not telos_bin.is_file():
        return {
            "ok": False,
            "vc_checks_passed": 0,
            "vc_checks_failed": 0,
            "loops_proved": 0,
            "slice_bounds_proved": 0,
            "module_count": 0,
            "module_tiers": {},
            "elapsed_ms": 0,
            "error": _cap_error(
                f"telos binary not found ('{telos_bin}')"
                if telos_bin
                else "telos binary not found (pass --telos-bin or build project_telos)"
            ),
        }

    t0 = time.monotonic()
    cmd = [str(telos_bin), "ws", "verify", "--dir", str(ws_dir)]
    if emit_smt2_dir is not None:
        cmd.extend(["--emit-smt2", str(emit_smt2_dir), "--json"])
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "vc_checks_passed": 0,
            "vc_checks_failed": 0,
            "loops_proved": 0,
            "slice_bounds_proved": 0,
            "module_count": 0,
            "module_tiers": {},
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": _cap_error(f"telos ws verify timed out after {timeout}s"),
        }
    except OSError as exc:
        return {
            "ok": False,
            "vc_checks_passed": 0,
            "vc_checks_failed": 0,
            "loops_proved": 0,
            "slice_bounds_proved": 0,
            "module_count": 0,
            "module_tiers": {},
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": _cap_error(f"failed to execute telos ws verify: {exc}"),
        }

    elapsed_ms = int(round((time.monotonic() - t0) * 1000))
    try:
        data = _parse_json_from_stdout(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        stderr_snippet = _cap_error(proc.stderr)
        return {
            "ok": False,
            "vc_checks_passed": 0,
            "vc_checks_failed": 0,
            "loops_proved": 0,
            "slice_bounds_proved": 0,
            "module_count": 0,
            "module_tiers": {},
            "elapsed_ms": elapsed_ms,
            "error": _cap_error(
                f"failed to parse telos ws verify JSON (rc={proc.returncode}): {exc}"
                + (f"; stderr={stderr_snippet}" if stderr_snippet else "")
            ),
        }

    rep = data.get("report") if isinstance(data.get("report"), dict) else {}
    vc_passed = int(data.get("vc_checks_passed", rep.get("vc_checks_passed", 0)) or 0)
    vc_failed = int(data.get("vc_checks_failed", rep.get("vc_checks_failed", 0)) or 0)
    loops_proved = int(data.get("loops_proved", rep.get("loops_proved", 0)) or 0)
    slice_bounds_proved = int(
        data.get("slice_bounds_proved", rep.get("slice_bounds_proved", 0)) or 0
    )

    ordered = data.get("ordered_module_names")
    mod_reports = data.get("module_reports")
    module_tiers: dict[str, str] = {}
    if isinstance(mod_reports, dict):
        for mod_name, info in sorted(mod_reports.items()):
            if isinstance(mod_name, str) and isinstance(info, dict):
                tier = str(info.get("tier") or "unspecified").strip() or "unspecified"
                module_tiers[mod_name] = tier
    if isinstance(ordered, list):
        module_count = len(ordered)
        for mod_name in ordered:
            if isinstance(mod_name, str) and mod_name not in module_tiers:
                module_tiers[mod_name] = "unspecified"
    elif isinstance(mod_reports, dict):
        module_count = len(mod_reports)
    else:
        module_count = 0

    ok = bool(data.get("ok", False)) and proc.returncode == 0 and vc_failed == 0
    error = ""
    if not ok:
        diags = data.get("diagnostics")
        if isinstance(diags, list) and diags:
            error = f"verification failed with {len(diags)} diagnostic(s)"
        elif proc.stderr.strip():
            error = _cap_error(proc.stderr)
        else:
            error = f"telos ws verify failed (rc={proc.returncode}, vc_checks_failed={vc_failed})"

    return {
        "ok": ok,
        "vc_checks_passed": vc_passed,
        "vc_checks_failed": vc_failed,
        "loops_proved": loops_proved,
        "slice_bounds_proved": slice_bounds_proved,
        "module_count": module_count,
        "module_tiers": dict(sorted(module_tiers.items())),
        "elapsed_ms": elapsed_ms,
        "error": _cap_error(error) if error else "",
    }


def _run_telos_test(telos_bin: Path | None, ws_dir: Path, timeout: int) -> dict[str, Any]:
    if telos_bin is None or not telos_bin.is_file():
        return {
            "ok": False,
            "tests_passed": 0,
            "tests_failed": 0,
            "elapsed_ms": 0,
            "error": _cap_error(
                f"telos binary not found ('{telos_bin}')"
                if telos_bin
                else "telos binary not found (pass --telos-bin or build project_telos)"
            ),
        }

    t0 = time.monotonic()
    cmd = [str(telos_bin), "ws", "test", "--dir", str(ws_dir)]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "tests_passed": 0,
            "tests_failed": 0,
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": _cap_error(f"telos ws test timed out after {timeout}s"),
        }
    except OSError as exc:
        return {
            "ok": False,
            "tests_passed": 0,
            "tests_failed": 0,
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": _cap_error(f"failed to execute telos ws test: {exc}"),
        }

    elapsed_ms = int(round((time.monotonic() - t0) * 1000))
    combined = proc.stdout if not proc.stderr else f"{proc.stdout}\n{proc.stderr}"

    pass_lines = 0
    fail_lines = 0
    summary_passed: int | None = None
    summary_total: int | None = None

    for raw in combined.splitlines():
        line = raw.strip()
        if _PASS_LINE_RE.match(line):
            pass_lines += 1
        elif _FAIL_LINE_RE.match(line):
            fail_lines += 1
        m = _WS_TEST_SUMMARY_RE.search(line)
        if m:
            summary_passed = int(m.group(1))
            summary_total = int(m.group(2))

    if pass_lines > 0 or fail_lines > 0:
        tests_passed = pass_lines
        tests_failed = fail_lines
        if summary_total is not None and summary_passed is not None:
            summary_failed = max(0, summary_total - summary_passed)
            if summary_failed > tests_failed:
                tests_failed = summary_failed
    elif summary_passed is not None and summary_total is not None:
        tests_passed = summary_passed
        tests_failed = max(0, summary_total - summary_passed)
    else:
        tests_passed = 0
        tests_failed = 0

    ok = (proc.returncode == 0) and (tests_failed == 0)
    error = ""
    if not ok:
        stderr_snippet = _cap_error(proc.stderr)
        if stderr_snippet:
            error = stderr_snippet
        else:
            error = f"telos ws test failed (rc={proc.returncode}, tests_failed={tests_failed})"

    return {
        "ok": ok,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "elapsed_ms": elapsed_ms,
        "error": _cap_error(error) if error else "",
    }


def _empty_explain(enabled: bool, present: bool, skipped: bool = False) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "present": present,
        "skipped": skipped,
        "ok": None,
        "telos_loc": 0,
        "functions": 0,
        "strong": 0,
        "partial": 0,
        "unconstrained": 0,
        "vacuous": 0,
        "strong_pct": 0.0,
        "tcb_contracted": 0,
        "tcb_uncontracted": 0,
        "uncontracted_extern_names": [],
        "module_tiers": {},
        "tiers": {},
        "proven_modules": [],
        "elapsed_ms": 0,
        "error": "",
    }


def _run_telos_explain(
    telos_bin: Path | None,
    ws_dir: Path,
    resolved_repo: Path,
    timeout: int,
    verify_module_tiers: dict[str, str] | None = None,
) -> dict[str, Any]:
    telos_loc = _count_telos_loc(ws_dir, resolved_repo)

    def _fail(err: str, elapsed_ms: int = 0) -> dict[str, Any]:
        res = _empty_explain(enabled=True, present=True, skipped=False)
        res["ok"] = False
        res["telos_loc"] = telos_loc
        res["elapsed_ms"] = elapsed_ms
        res["error"] = _cap_error(err)
        return res

    if telos_bin is None or not telos_bin.is_file():
        return _fail(
            f"telos binary not found ('{telos_bin}')"
            if telos_bin
            else "telos binary not found (pass --telos-bin or build project_telos)"
        )

    t0 = time.monotonic()
    cmd = [
        str(telos_bin),
        "ws",
        "explain",
        "--dir",
        str(ws_dir),
        "--max-examples",
        "0",
        "--max-rejected",
        "0",
        "--json",
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return _fail(
            f"telos ws explain timed out after {timeout}s",
            int(round((time.monotonic() - t0) * 1000)),
        )
    except OSError as exc:
        return _fail(
            f"failed to execute telos ws explain: {exc}",
            int(round((time.monotonic() - t0) * 1000)),
        )

    elapsed_ms = int(round((time.monotonic() - t0) * 1000))
    try:
        data = _parse_json_from_stdout(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        stderr_snippet = _cap_error(proc.stderr)
        return _fail(
            f"failed to parse telos ws explain JSON (rc={proc.returncode}): {exc}"
            + (f"; stderr={stderr_snippet}" if stderr_snippet else ""),
            elapsed_ms,
        )

    if proc.returncode != 0 or not bool(data.get("ok", False)):
        err_msg = str(data.get("error") or "").strip() or _cap_error(proc.stderr)
        if not err_msg:
            err_msg = f"telos ws explain failed (rc={proc.returncode})"
        return _fail(err_msg, elapsed_ms)

    functions = data.get("functions")
    if not isinstance(functions, list):
        return _fail("telos ws explain JSON missing 'functions' list", elapsed_ms)

    strong = 0
    partial = 0
    unconstrained = 0
    vacuous = 0
    module_tiers: dict[str, str] = {}
    if isinstance(verify_module_tiers, dict):
        module_tiers.update(verify_module_tiers)

    contracted_names: set[str] = set()
    uncontracted_names: set[str] = set()

    for fn in functions:
        if not isinstance(fn, dict):
            return _fail("telos ws explain 'functions' contains non-object entry", elapsed_ms)
        mod_name = str(fn.get("module_name") or "").strip()
        tier = str(fn.get("tier") or "unspecified").strip() or "unspecified"
        if mod_name:
            module_tiers[mod_name] = tier

        strength = str(fn.get("strength") or "unconstrained").strip().lower()
        if strength == "strong":
            strong += 1
        elif strength == "partial":
            partial += 1
        elif strength in ("vacuous", "tautological"):
            vacuous += 1
        else:
            unconstrained += 1

        assumptions = fn.get("tcb_assumptions")
        if isinstance(assumptions, list):
            for item in assumptions:
                if not isinstance(item, dict):
                    continue
                ext_name = str(item.get("c_name") or item.get("symbol") or "").strip()
                if not ext_name:
                    continue
                if bool(item.get("has_contract", False)):
                    contracted_names.add(ext_name)
                else:
                    uncontracted_names.add(ext_name)

    # Fail-closed distinct TCB accounting: if an extern is ever uncontracted, treat as uncontracted
    contracted_names -= uncontracted_names

    tier_counts: dict[str, int] = {}
    for tier_val in module_tiers.values():
        tier_counts[tier_val] = tier_counts.get(tier_val, 0) + 1
    proven_modules = sorted(m for m, t in module_tiers.items() if t in PROVEN_TIERS)

    total_fns = len(functions)
    strong_pct = round((strong * 100.0) / total_fns, 1) if total_fns > 0 else 0.0

    return {
        "enabled": True,
        "present": True,
        "skipped": False,
        "ok": True,
        "telos_loc": telos_loc,
        "functions": total_fns,
        "strong": strong,
        "partial": partial,
        "unconstrained": unconstrained,
        "vacuous": vacuous,
        "strong_pct": strong_pct,
        "tcb_contracted": len(contracted_names),
        "tcb_uncontracted": len(uncontracted_names),
        "uncontracted_extern_names": sorted(uncontracted_names),
        "module_tiers": dict(sorted(module_tiers.items())),
        "tiers": dict(sorted(tier_counts.items())),
        "proven_modules": proven_modules,
        "elapsed_ms": elapsed_ms,
        "error": "",
    }


def _empty_dual_solver(
    enabled: bool,
    solver_version: str = "",
    ok: bool | None = None,
    error: str = "",
) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "solver": "cvc5",
        "solver_version": solver_version if enabled else "",
        "modules_checked": [],
        "checked": 0,
        "unsat": 0,
        "disagreements": [],
        "ok": ok,
        "elapsed_ms": 0,
        "error": _cap_error(error) if error else "",
    }


def _run_dual_solver(
    telos_bin: Path | None,
    ws_dir: Path,
    cvc5_bin: Path | None,
    cvc5_err: str | None,
    cvc5_version: str,
    module_tiers: dict[str, str],
    dual_solver_all: bool,
    workers: int,
    timeout: int,
    pre_emitted_smt2_dir: Path | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()

    if cvc5_bin is None:
        return _empty_dual_solver(
            enabled=True,
            solver_version="unknown",
            ok=False,
            error=cvc5_err or "cvc5 binary not found or not executable",
        )
    if telos_bin is None or not telos_bin.is_file():
        return _empty_dual_solver(
            enabled=True,
            solver_version=cvc5_version,
            ok=False,
            error="telos binary not found for --emit-smt2",
        )
    if not DUAL_SOLVER_CHECKER.is_file():
        return _empty_dual_solver(
            enabled=True,
            solver_version=cvc5_version,
            ok=False,
            error=f"dual_solver_check.py not found at '{DUAL_SOLVER_CHECKER}'",
        )

    if dual_solver_all:
        target_modules = sorted(module_tiers.keys())
    else:
        target_modules = sorted(m for m, t in module_tiers.items() if t in PROVEN_TIERS)
        if not target_modules:
            return {
                "enabled": True,
                "solver": "cvc5",
                "solver_version": cvc5_version,
                "modules_checked": [],
                "checked": 0,
                "unsat": 0,
                "disagreements": [],
                "ok": True,
                "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                "error": "",
            }

    total_checked = 0
    total_unsat = 0
    disagreements: list[dict[str, Any]] = []
    errors: list[str] = []
    ds_workers = str(min(16, max(1, workers)))

    def _check_in_dir(smt2_dir_str: str) -> None:
        nonlocal total_checked, total_unsat
        invocations: list[tuple[str | None, str]] = (
            [(None, "")]
            if dual_solver_all
            else [(mod, f"{mod}__") for mod in target_modules]
        )

        for mod_label, prefix in invocations:
            ds_cmd = [
                sys.executable,
                str(DUAL_SOLVER_CHECKER),
                "--smt2-dir",
                smt2_dir_str,
                "--cvc5",
                str(cvc5_bin),
                "--workers",
                ds_workers,
                "--json",
            ]
            if prefix:
                ds_cmd.extend(["--filter-prefix", prefix])

            try:
                ds_proc = subprocess.run(
                    ds_cmd,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                errors.append(
                    f"dual_solver_check.py timed out after {timeout}s"
                    + (f" for module {mod_label}" if mod_label else "")
                )
                continue
            except OSError as exc:
                errors.append(f"failed to execute dual_solver_check.py: {exc}")
                continue

            try:
                ds_data = _parse_json_from_stdout(ds_proc.stdout)
            except Exception as exc:  # noqa: BLE001
                stderr_snip = _cap_error(ds_proc.stderr)
                errors.append(
                    f"failed to parse dual_solver_check.py JSON (rc={ds_proc.returncode}): {exc}"
                    + (f"; stderr={stderr_snip}" if stderr_snip else "")
                )
                continue

            checked = int(ds_data.get("checked", 0) or 0)
            unsat = int(ds_data.get("unsat", 0) or 0)
            total_checked += checked
            total_unsat += unsat

            ds_dis = ds_data.get("disagreements")
            if isinstance(ds_dis, list):
                for item in ds_dis:
                    if isinstance(item, dict):
                        entry = dict(item)
                        if mod_label and "module" not in entry:
                            entry["module"] = mod_label
                        disagreements.append(entry)

            if checked == 0:
                err_txt = str(ds_data.get("error") or "").strip() or (
                    f"0 exported VCs checked for module '{mod_label}'"
                    if mod_label
                    else "0 exported VCs checked in workspace"
                )
                disagreements.append(
                    {
                        "module": mod_label or "*",
                        "file": f"{prefix}*" if prefix else "*",
                        "status": "no_vcs",
                        "returncode": ds_proc.returncode,
                        "error": _cap_error(err_txt),
                    }
                )
                errors.append(err_txt)
            elif ds_proc.returncode != 0 or not bool(ds_data.get("ok", False)) or unsat != checked:
                err_txt = str(ds_data.get("error") or "").strip() or (
                    f"dual-solver failed for '{mod_label or '*'}' "
                    f"(checked={checked}, unsat={unsat}, rc={ds_proc.returncode})"
                )
                errors.append(err_txt)

    if pre_emitted_smt2_dir is not None:
        _check_in_dir(str(pre_emitted_smt2_dir))
    else:
        with tempfile.TemporaryDirectory(prefix="verify_stack_smt2_") as tmp_smt2:
            emit_cmd = [
                str(telos_bin),
                "ws",
                "verify",
                "--dir",
                str(ws_dir),
                "--emit-smt2",
                tmp_smt2,
                "--json",
            ]
            try:
                emit_proc = subprocess.run(
                    emit_cmd,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                return {
                    **_empty_dual_solver(
                        enabled=True,
                        solver_version=cvc5_version,
                        ok=False,
                        error=f"telos ws verify --emit-smt2 timed out after {timeout}s",
                    ),
                    "modules_checked": target_modules,
                    "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                }
            except OSError as exc:
                return {
                    **_empty_dual_solver(
                        enabled=True,
                        solver_version=cvc5_version,
                        ok=False,
                        error=f"failed to execute telos ws verify --emit-smt2: {exc}",
                    ),
                    "modules_checked": target_modules,
                    "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                }

            try:
                emit_data = _parse_json_from_stdout(emit_proc.stdout)
            except Exception as exc:  # noqa: BLE001
                stderr_snip = _cap_error(emit_proc.stderr)
                return {
                    **_empty_dual_solver(
                        enabled=True,
                        solver_version=cvc5_version,
                        ok=False,
                        error=f"failed to parse telos ws verify --emit-smt2 JSON (rc={emit_proc.returncode}): {exc}"
                        + (f"; stderr={stderr_snip}" if stderr_snip else ""),
                    ),
                    "modules_checked": target_modules,
                    "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                }

            if emit_proc.returncode != 0 or not bool(emit_data.get("ok", False)):
                return {
                    **_empty_dual_solver(
                        enabled=True,
                        solver_version=cvc5_version,
                        ok=False,
                        error=f"telos ws verify --emit-smt2 failed (rc={emit_proc.returncode})",
                    ),
                    "modules_checked": target_modules,
                    "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                }

            _check_in_dir(tmp_smt2)

    ds_ok = (
        len(errors) == 0
        and len(disagreements) == 0
        and total_checked > 0
        and total_unsat == total_checked
    )
    return {
        "enabled": True,
        "solver": "cvc5",
        "solver_version": cvc5_version,
        "modules_checked": target_modules,
        "checked": total_checked,
        "unsat": total_unsat,
        "disagreements": disagreements,
        "ok": ds_ok,
        "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
        "error": _cap_error("; ".join(errors)) if errors else "",
    }


def _discover_protocols(specs_dir: Path, repo_root: Path) -> list[dict[str, Any]]:
    protocols: list[dict[str, Any]] = []
    resolved_repo = _safe_resolve(repo_root)
    if resolved_repo is None:
        return protocols
    if not specs_dir.is_dir() or not _is_contained_in(specs_dir, resolved_repo):
        return protocols

    for tla_path in sorted(specs_dir.glob("*.tla"), key=lambda p: p.name):
        if not tla_path.is_file():
            continue
        stem = tla_path.stem
        if stem.endswith("Trace") or stem.endswith("TraceData"):
            continue
        cfg_path = specs_dir / f"{stem}.cfg"
        if not cfg_path.is_file():
            continue
        if not _is_contained_in(tla_path, resolved_repo) or not _is_contained_in(
            cfg_path, resolved_repo
        ):
            continue
        trace_tla = specs_dir / f"{stem}Trace.tla"
        trace_cfg = specs_dir / f"{stem}Trace.cfg"
        has_trace_spec = (
            trace_tla.is_file()
            and trace_cfg.is_file()
            and _is_contained_in(trace_tla, resolved_repo)
            and _is_contained_in(trace_cfg, resolved_repo)
        )
        protocols.append(
            {
                "name": stem,
                "spec": tla_path.resolve(),
                "cfg": cfg_path.resolve(),
                "has_trace_spec": has_trace_spec,
            }
        )
    return protocols


def _run_tlc_protocol(
    proto: dict[str, Any],
    workers: int,
    timeout: int,
    skip_tlc: bool,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": proto["name"],
        "spec": str(proto["spec"]),
        "cfg": str(proto["cfg"]),
        "has_trace_spec": bool(proto["has_trace_spec"]),
    }
    if skip_tlc:
        base.update(
            {
                "skipped": True,
                "ok": None,
                "verdict": "SKIPPED",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "elapsed_ms": 0,
                "violated_invariant": "",
                "error": "",
            }
        )
        return base

    if not SPECULAR_RUNNER.is_file():
        base.update(
            {
                "skipped": False,
                "ok": False,
                "verdict": "ERROR",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "elapsed_ms": 0,
                "violated_invariant": "",
                "error": f"specular_run.py not found at '{SPECULAR_RUNNER}'",
            }
        )
        return base

    t0 = time.monotonic()
    cmd = [
        sys.executable,
        str(SPECULAR_RUNNER),
        "--mode",
        "check",
        "--spec",
        str(proto["spec"]),
        "--cfg",
        str(proto["cfg"]),
        "--workers",
        str(max(1, workers)),
        "--timeout",
        str(timeout),
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout + 30,
        )
    except subprocess.TimeoutExpired:
        base.update(
            {
                "skipped": False,
                "ok": False,
                "verdict": "TIMEOUT",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                "violated_invariant": "",
                "error": f"specular_run.py timed out after {timeout}s",
            }
        )
        return base
    except OSError as exc:
        base.update(
            {
                "skipped": False,
                "ok": False,
                "verdict": "ERROR",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
                "violated_invariant": "",
                "error": f"failed to execute specular_run.py: {exc}",
            }
        )
        return base

    elapsed_ms = int(round((time.monotonic() - t0) * 1000))
    try:
        data = _parse_json_from_stdout(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        stderr_snippet = _cap_error(proc.stderr)
        base.update(
            {
                "skipped": False,
                "ok": False,
                "verdict": "ERROR",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "elapsed_ms": elapsed_ms,
                "violated_invariant": "",
                "error": _cap_error(
                    f"failed to parse specular_run.py JSON (rc={proc.returncode}): {exc}"
                    + (f"; stderr={stderr_snippet}" if stderr_snippet else "")
                ),
            }
        )
        return base

    verdict = str(data.get("verdict", "ERROR") or "ERROR")
    ok = proc.returncode == 0 and verdict == "PASS"
    violated_invariant = str(data.get("violated_invariant", "") or "")
    error = _cap_error(str(data.get("error", "") or ""))
    if not ok and not error:
        if violated_invariant:
            error = f"TLC violated invariant '{violated_invariant}'"
        elif str(data.get("tlc_stderr", "")).strip():
            error = _cap_error(str(data["tlc_stderr"]))
        else:
            error = f"TLC check failed (verdict={verdict}, rc={proc.returncode})"

    base.update(
        {
            "skipped": False,
            "ok": ok,
            "verdict": verdict,
            "states_generated": int(data.get("states_generated", 0) or 0),
            "distinct_states": int(data.get("distinct_states", 0) or 0),
            "depth": int(data.get("depth", 0) or 0),
            "elapsed_ms": elapsed_ms,
            "violated_invariant": violated_invariant,
            "error": _cap_error(error) if error else "",
        }
    )
    return base


def _verify_repo(
    name: str,
    repo_dir: Path,
    root: Path,
    telos_bin: Path | None,
    workers: int,
    timeout: int,
    skip_tlc: bool,
    skip_vertical: bool,
    with_explain: bool = False,
    dual_solver: bool = False,
    dual_solver_all: bool = False,
    cvc5_bin: Path | None = None,
    cvc5_err: str | None = None,
    cvc5_version: str = "",
) -> dict[str, Any]:
    ds_enabled = bool(dual_solver or dual_solver_all)

    if not repo_dir.is_dir():
        return {
            "name": name,
            "path": str(repo_dir),
            "ok": False,
            "error": _cap_error(f"repository directory not found: '{repo_dir}'"),
            "vertical": {"present": False, "skipped": False, "ok": None},
            "horizontal": {"present": False, "skipped": False, "ok": None, "protocols": []},
            "explain": _empty_explain(enabled=with_explain, present=False),
            "dual_solver": _empty_dual_solver(enabled=ds_enabled, solver_version=cvc5_version),
            "cpp_loc": _empty_cpp_loc(),
        }

    resolved_root = _safe_resolve(root)
    resolved_repo = _safe_resolve(repo_dir)
    if resolved_root is None or resolved_repo is None or not resolved_repo.is_relative_to(resolved_root):
        return {
            "name": name,
            "path": str(repo_dir),
            "ok": False,
            "error": _cap_error(
                f"repository path '{repo_dir}' resolves outside --root ('{resolved_repo}')"
            ),
            "vertical": {"present": False, "skipped": False, "ok": None},
            "horizontal": {"present": False, "skipped": False, "ok": None, "protocols": []},
            "explain": _empty_explain(enabled=with_explain, present=False),
            "dual_solver": _empty_dual_solver(enabled=ds_enabled, solver_version=cvc5_version),
            "cpp_loc": _empty_cpp_loc(),
        }

    # Vertical layer (Telos workspace)
    ws_dir = repo_dir / "telos"
    ws_file = ws_dir / "telos.workspace.json"
    has_workspace = (
        ws_file.is_file()
        and _is_contained_in(ws_dir, resolved_repo)
        and _is_contained_in(ws_file, resolved_repo)
    )
    verify_module_tiers: dict[str, str] = {}

    # Under --dual-solver-all, emit .smt2 in the initial ws verify pass (single pass per workspace)
    single_pass_smt2_ctx: tempfile.TemporaryDirectory[str] | None = None
    pre_emitted_smt2_dir: Path | None = None
    if (
        has_workspace
        and not skip_vertical
        and dual_solver_all
        and cvc5_bin is not None
        and telos_bin is not None
        and telos_bin.is_file()
    ):
        single_pass_smt2_ctx = tempfile.TemporaryDirectory(prefix="verify_stack_smt2_")
        pre_emitted_smt2_dir = Path(single_pass_smt2_ctx.name)

    try:
        if not has_workspace:
            vertical: dict[str, Any] = {
                "present": False,
                "skipped": False,
                "ok": None,
            }
            vertical_pass = True
        elif skip_vertical:
            vertical = {
                "present": True,
                "skipped": True,
                "ok": None,
                "workspace_dir": str(ws_dir.resolve()),
            }
            vertical_pass = True
        else:
            verify_res = _run_telos_verify(
                telos_bin,
                ws_dir.resolve(),
                timeout,
                emit_smt2_dir=pre_emitted_smt2_dir,
            )
            test_res = _run_telos_test(telos_bin, ws_dir.resolve(), timeout)
            v_ok = bool(verify_res["ok"] and test_res["ok"])
            if isinstance(verify_res.get("module_tiers"), dict):
                verify_module_tiers.update(verify_res["module_tiers"])
            vertical = {
                "present": True,
                "skipped": False,
                "ok": v_ok,
                "workspace_dir": str(ws_dir.resolve()),
                "verify": verify_res,
                "test": test_res,
            }
            vertical_pass = v_ok

        # Telos explain layer (--with-explain)
        if not with_explain:
            explain_res = _empty_explain(enabled=False, present=has_workspace)
            explain_pass = True
        elif not has_workspace:
            explain_res = _empty_explain(enabled=True, present=False)
            explain_pass = True
        elif skip_vertical:
            explain_res = _empty_explain(enabled=True, present=True, skipped=True)
            explain_pass = True
        else:
            explain_res = _run_telos_explain(
                telos_bin=telos_bin,
                ws_dir=ws_dir.resolve(),
                resolved_repo=resolved_repo,
                timeout=timeout,
                verify_module_tiers=verify_module_tiers,
            )
            explain_pass = explain_res["ok"] is True

        # Merge module tiers from verify + explain for dual-solver target selection
        merged_module_tiers = dict(verify_module_tiers)
        if isinstance(explain_res.get("module_tiers"), dict):
            merged_module_tiers.update(explain_res["module_tiers"])

        # Dual-solver layer (--dual-solver / --dual-solver-all)
        if not ds_enabled:
            dual_solver_res = _empty_dual_solver(enabled=False)
            dual_solver_pass = True
        elif not has_workspace:
            dual_solver_res = _empty_dual_solver(
                enabled=True,
                solver_version=cvc5_version,
                ok=None,
            )
            dual_solver_pass = True
        elif skip_vertical:
            dual_solver_res = _empty_dual_solver(
                enabled=True,
                solver_version=cvc5_version,
                ok=None,
            )
            dual_solver_pass = True
        elif not vertical.get("verify", {}).get("ok", False):
            dual_solver_res = _empty_dual_solver(
                enabled=True,
                solver_version=cvc5_version,
                ok=False,
                error="dual-solver failed closed because telos ws verify did not succeed",
            )
            dual_solver_pass = False
        else:
            dual_solver_res = _run_dual_solver(
                telos_bin=telos_bin,
                ws_dir=ws_dir.resolve(),
                cvc5_bin=cvc5_bin,
                cvc5_err=cvc5_err,
                cvc5_version=cvc5_version,
                module_tiers=merged_module_tiers,
                dual_solver_all=dual_solver_all,
                workers=workers,
                timeout=timeout,
                pre_emitted_smt2_dir=pre_emitted_smt2_dir,
            )
            dual_solver_pass = dual_solver_res["ok"] is True
    finally:
        if single_pass_smt2_ctx is not None:
            single_pass_smt2_ctx.cleanup()

    # Horizontal layer (Specular TLA+ specs)
    specs_dir = repo_dir / "specs" / "tla"
    specs_contained = specs_dir.is_dir() and _is_contained_in(specs_dir, resolved_repo)
    discovered_protos = _discover_protocols(specs_dir, resolved_repo) if specs_contained else []
    if not specs_contained or not discovered_protos:
        horizontal: dict[str, Any] = {
            "present": specs_contained,
            "skipped": False,
            "ok": None,
            "specs_dir": str(specs_dir.resolve()) if specs_contained else "",
            "protocols": [],
        }
        horizontal_pass = True
    else:
        proto_results = [
            _run_tlc_protocol(p, workers=workers, timeout=timeout, skip_tlc=skip_tlc)
            for p in discovered_protos
        ]
        if skip_tlc:
            h_ok: bool | None = None
            horizontal_pass = True
        else:
            h_ok = all(pr["ok"] is True for pr in proto_results)
            horizontal_pass = h_ok
        horizontal = {
            "present": True,
            "skipped": skip_tlc,
            "ok": h_ok,
            "specs_dir": str(specs_dir.resolve()),
            "protocols": proto_results,
        }

    # 3-bucket C++ LOC accounting
    cpp_loc = _count_cpp_loc(repo_dir, resolved_repo)

    return {
        "name": name,
        "path": str(resolved_repo),
        "ok": vertical_pass and horizontal_pass and explain_pass and dual_solver_pass,
        "error": "",
        "vertical": vertical,
        "horizontal": horizontal,
        "explain": explain_res,
        "dual_solver": dual_solver_res,
        "cpp_loc": cpp_loc,
    }


def _build_report(
    root: Path,
    repo_reports: list[dict[str, Any]],
    with_explain: bool = False,
    dual_solver_enabled: bool = False,
    dual_solver_all: bool = False,
    skip_vertical: bool = False,
    cvc5_version: str = "",
    cvc5_err: str | None = None,
) -> dict[str, Any]:
    vertical_workspaces = 0
    vertical_ok = 0
    total_vcs_passed = 0
    total_vcs_failed = 0
    total_telos_tests_passed = 0
    total_telos_tests_failed = 0
    horizontal_protocols = 0
    horizontal_ok = 0
    protocols_with_trace_spec = 0
    total_states_generated = 0
    total_distinct_states = 0

    exp_workspaces = 0
    exp_telos_loc = 0
    exp_functions = 0
    exp_strong = 0
    exp_partial = 0
    exp_unconstrained = 0
    exp_vacuous = 0
    exp_tcb_contracted = 0
    exp_tcb_uncontracted = 0
    exp_tiers: dict[str, int] = {}
    exp_proven_modules: list[str] = []
    exp_any_failed = False

    ds_modules_checked: list[str] = []
    ds_checked = 0
    ds_unsat = 0
    ds_disagreements_count = 0
    ds_any_failed = False

    cpp_trusted = 0
    cpp_frontend = 0
    cpp_offline = 0
    cpp_files = 0

    for rep in repo_reports:
        repo_name = str(rep.get("name", ""))
        vert = rep.get("vertical", {})
        if vert.get("present"):
            vertical_workspaces += 1
            if vert.get("ok") is True:
                vertical_ok += 1
            verify = vert.get("verify")
            if isinstance(verify, dict):
                total_vcs_passed += int(verify.get("vc_checks_passed", 0))
                total_vcs_failed += int(verify.get("vc_checks_failed", 0))
            test = vert.get("test")
            if isinstance(test, dict):
                total_telos_tests_passed += int(test.get("tests_passed", 0))
                total_telos_tests_failed += int(test.get("tests_failed", 0))

        horiz = rep.get("horizontal", {})
        for proto in horiz.get("protocols", []):
            horizontal_protocols += 1
            if proto.get("ok") is True:
                horizontal_ok += 1
            if proto.get("has_trace_spec"):
                protocols_with_trace_spec += 1
            total_states_generated += int(proto.get("states_generated", 0))
            total_distinct_states += int(proto.get("distinct_states", 0))

        exp = rep.get("explain", {})
        if with_explain and isinstance(exp, dict) and exp.get("present") and not exp.get("skipped"):
            exp_workspaces += 1
            exp_telos_loc += int(exp.get("telos_loc", 0))
            exp_functions += int(exp.get("functions", 0))
            exp_strong += int(exp.get("strong", 0))
            exp_partial += int(exp.get("partial", 0))
            exp_unconstrained += int(exp.get("unconstrained", 0))
            exp_vacuous += int(exp.get("vacuous", 0))
            exp_tcb_contracted += int(exp.get("tcb_contracted", 0))
            exp_tcb_uncontracted += int(exp.get("tcb_uncontracted", 0))
            for tier_k, tier_cnt in (exp.get("tiers") or {}).items():
                exp_tiers[tier_k] = exp_tiers.get(tier_k, 0) + int(tier_cnt)
            for mod in exp.get("proven_modules") or []:
                exp_proven_modules.append(f"{repo_name}/{mod}")
            if exp.get("ok") is not True:
                exp_any_failed = True

        ds = rep.get("dual_solver", {})
        if dual_solver_enabled and isinstance(ds, dict) and ds.get("enabled"):
            ds_checked += int(ds.get("checked", 0))
            ds_unsat += int(ds.get("unsat", 0))
            ds_disagreements_count += len(ds.get("disagreements") or [])
            for mod in ds.get("modules_checked") or []:
                ds_modules_checked.append(f"{repo_name}/{mod}")
            if ds.get("ok") is False:
                ds_any_failed = True

        loc = rep.get("cpp_loc", {})
        if isinstance(loc, dict):
            cpp_trusted += int(loc.get("runtime_trusted_loc", 0))
            cpp_frontend += int(loc.get("runtime_frontend_loc", 0))
            cpp_offline += int(loc.get("offline_tooling_ui_loc", 0))
            cpp_files += int(loc.get("files_counted", 0))

    if with_explain:
        explain_ok: bool | None = None if skip_vertical else (not exp_any_failed)
    else:
        explain_ok = None

    explain_summary = {
        "enabled": with_explain,
        "workspaces": exp_workspaces,
        "telos_loc": exp_telos_loc,
        "functions": exp_functions,
        "strong": exp_strong,
        "partial": exp_partial,
        "unconstrained": exp_unconstrained,
        "vacuous": exp_vacuous,
        "strong_pct": round((exp_strong * 100.0) / exp_functions, 1) if exp_functions > 0 else 0.0,
        "tcb_contracted": exp_tcb_contracted,
        "tcb_uncontracted": exp_tcb_uncontracted,
        "tiers": dict(sorted(exp_tiers.items())),
        "proven_modules": sorted(exp_proven_modules),
        "ok": explain_ok,
    }

    if dual_solver_enabled:
        if cvc5_err is not None:
            ds_summary_ok: bool | None = False
        elif skip_vertical:
            ds_summary_ok = None
        else:
            ds_summary_ok = (
                (not ds_any_failed)
                and (ds_disagreements_count == 0)
                and (ds_unsat == ds_checked)
            )
    else:
        ds_summary_ok = None

    dual_solver_summary = {
        "enabled": dual_solver_enabled,
        "mode": ("all" if dual_solver_all else "proven") if dual_solver_enabled else "",
        "solver": "cvc5",
        "solver_version": cvc5_version if dual_solver_enabled else "",
        "modules_checked": sorted(ds_modules_checked),
        "checked": ds_checked,
        "unsat": ds_unsat,
        "disagreements_count": ds_disagreements_count,
        "ok": ds_summary_ok,
        "error": _cap_error(cvc5_err) if (dual_solver_enabled and cvc5_err) else "",
    }

    cpp_loc_summary = {
        "runtime_trusted_loc": cpp_trusted,
        "runtime_frontend_loc": cpp_frontend,
        "offline_tooling_ui_loc": cpp_offline,
        "total_cpp_loc": cpp_trusted + cpp_frontend + cpp_offline,
        "files_counted": cpp_files,
    }

    all_ok = all(bool(r.get("ok")) for r in repo_reports)
    if with_explain and (not skip_vertical) and explain_ok is not True:
        all_ok = False
    if dual_solver_enabled and (cvc5_err is not None or ((not skip_vertical) and ds_summary_ok is not True)):
        all_ok = False

    return {
        "schema_version": 1,
        "generated_at": _utc_now_iso(),
        "root": str(root.resolve()),
        "all_ok": all_ok,
        "summary": {
            "repos_scanned": len(repo_reports),
            "vertical_workspaces": vertical_workspaces,
            "vertical_ok": vertical_ok,
            "total_vcs_passed": total_vcs_passed,
            "total_vcs_failed": total_vcs_failed,
            "total_telos_tests_passed": total_telos_tests_passed,
            "total_telos_tests_failed": total_telos_tests_failed,
            "horizontal_protocols": horizontal_protocols,
            "horizontal_ok": horizontal_ok,
            "protocols_with_trace_spec": protocols_with_trace_spec,
            "total_states_generated": total_states_generated,
            "total_distinct_states": total_distinct_states,
        },
        "explain_summary": explain_summary,
        "dual_solver_summary": dual_solver_summary,
        "cpp_loc_summary": cpp_loc_summary,
        "repos": repo_reports,
    }


def _validate_assurance_target(path: Path) -> tuple[str, int, int, int]:
    """Validate --write-assurance target fail-closed via O_NOFOLLOW + fstat.

    Returns (text, begin_idx, end_idx, orig_mode).
    """
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP or os.path.islink(path):
            raise ValueError(f"--write-assurance target must not be a symlink: '{path}'") from exc
        raise ValueError(
            f"--write-assurance target does not exist or cannot be opened: '{path}' ({exc})"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise ValueError(f"--write-assurance target must be a regular file: '{path}'")
        orig_mode = stat.S_IMODE(st.st_mode)
        with os.fdopen(fd, "r", encoding="utf-8") as fp:
            text = fp.read()
    except ValueError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"failed to read --write-assurance target '{path}': {exc}") from exc

    begin_count = text.count(ASSURANCE_BEGIN_MARKER)
    end_count = text.count(ASSURANCE_END_MARKER)
    if begin_count != 1 or end_count != 1:
        raise ValueError(
            f"--write-assurance target '{path}' must contain exactly 1 "
            f"'{ASSURANCE_BEGIN_MARKER}' (found {begin_count}) and 1 "
            f"'{ASSURANCE_END_MARKER}' (found {end_count})"
        )
    begin_idx = text.index(ASSURANCE_BEGIN_MARKER)
    end_idx = text.index(ASSURANCE_END_MARKER)
    if begin_idx >= end_idx:
        raise ValueError(
            f"--write-assurance markers in '{path}' are inverted "
            f"(begin={begin_idx} >= end={end_idx})"
        )
    return text, begin_idx, end_idx, orig_mode


def _pluralize(count: int, singular: str, plural: str | None = None) -> str:
    word = singular if count == 1 else (plural or f"{singular}s")
    return f"{count:,} {word}"


def _render_assurance_block(report: dict[str, Any]) -> str:
    """Render deterministic Markdown tables for ASSURANCE.md from a verified v2 report."""
    generated_at = str(report.get("generated_at", ""))
    measured_date = generated_at[:10] if len(generated_at) >= 10 else generated_at
    s = report["summary"]
    es = report["explain_summary"]
    dss = report["dual_solver_summary"]
    cs = report["cpp_loc_summary"]

    ds_mode_all = dss.get("mode") == "all"
    ds_col_header = (
        "Dual-solver `cvc5` (`all`)" if ds_mode_all else "Dual-solver `cvc5` (`proven_*`)"
    )

    meta_parts = [
        _pluralize(int(s["repos_scanned"]), "repo"),
        _pluralize(int(s["vertical_workspaces"]), "Telos workspace"),
        _pluralize(int(s["horizontal_protocols"]), "TLA+ protocol"),
    ]
    if dss.get("enabled"):
        sv = dss.get("solver_version") or "cvc5"
        meta_parts.append(f"dual-solver `{sv}`")
    meta_parts.append(f"`all_ok={'true' if report.get('all_ok') else 'false'}`")

    lines: list[str] = [
        f"**Measured:** {measured_date} (auto-generated at `{generated_at}` by `tools/specular/verify_stack.py` — "
        + ", ".join(meta_parts)
        + ").",
        "",
        "### 2.1 Vertical (Z3 SMT + Dual-Solver `cvc5`), per workspace",
        "",
        f"| Workspace | Telos LOC | Functions | `strong` | `partial` | `unconstrained` | VCs (0 failed) | {ds_col_header} | External calls (uncontracted, distinct) |",
        "|---|---:|---:|---:|---:|---:|---:|---|---|",
    ]

    for rep in report["repos"]:
        vert = rep.get("vertical", {})
        if not vert.get("present"):
            continue
        exp = rep.get("explain", {})
        verify = vert.get("verify", {})
        ds = rep.get("dual_solver", {})

        ws_label = f"`{rep['name']}/telos`"
        telos_loc = int(exp.get("telos_loc", 0))
        fns = int(exp.get("functions", 0))
        strong = int(exp.get("strong", 0))
        partial = int(exp.get("partial", 0))
        unconstrained = int(exp.get("unconstrained", 0))
        vcs_passed = int(verify.get("vc_checks_passed", 0))
        vcs_failed = int(verify.get("vc_checks_failed", 0))
        vc_cell = f"{vcs_passed:,}" if vcs_failed == 0 else f"{vcs_passed:,} ({vcs_failed:,} failed)"

        if ds.get("enabled"):
            mods = ds.get("modules_checked") or []
            if mods:
                if ds_mode_all and len(mods) > 3:
                    ds_cell = f"{ds['unsat']:,}/{ds['checked']:,} unsat ({_pluralize(len(mods), 'module')})"
                else:
                    mod_list = ", ".join(f"`{m}`" for m in mods)
                    ds_cell = f"{ds['unsat']:,}/{ds['checked']:,} unsat ({mod_list})"
            else:
                ds_cell = "— (0 `proven_*`)"
        else:
            ds_cell = "— (not run)"

        uncon_cnt = int(exp.get("tcb_uncontracted", 0))
        uncon_names = exp.get("uncontracted_extern_names") or []
        if uncon_cnt == 0:
            ext_cell = "0"
        else:
            ext_list = ", ".join(f"`{x}`" for x in uncon_names)
            ext_cell = f"{uncon_cnt} ({ext_list})"

        lines.append(
            f"| {ws_label} | {telos_loc:,} | {fns:,} | {strong:,} | {partial:,} | {unconstrained:,} "
            f"| {vc_cell} | {ds_cell} | {ext_cell} |"
        )

    strong_pct_display = f"{es['strong_pct']:.1f}%"
    if dss.get("enabled"):
        ds_mod_cnt = len(dss["modules_checked"])
        ds_tot_cell = (
            f"**{dss['unsat']:,}/{dss['checked']:,} unsat** ({_pluralize(ds_mod_cnt, 'module')})"
            if ds_mod_cnt
            else "**0/0** (0 `proven_*`)"
        )
    else:
        ds_tot_cell = "— (not run)"

    tot_vcs_cell = (
        f"**{s['total_vcs_passed']:,}**"
        if s["total_vcs_failed"] == 0
        else f"**{s['total_vcs_passed']:,} ({s['total_vcs_failed']:,} failed)**"
    )
    lines.append(
        f"| **Total** | **{es['telos_loc']:,}** | **{es['functions']:,}** "
        f"| **{es['strong']:,} ({strong_pct_display})** | **{es['partial']:,}** | **{es['unconstrained']:,}** "
        f"| {tot_vcs_cell} | {ds_tot_cell} | **{es['tcb_uncontracted']:,}** |"
    )
    lines.append("")

    vacuous_note = (
        f" (`vacuous`/`tautological`: {es['vacuous']:,})."
        if es["vacuous"] > 0
        else " (`vacuous`/`tautological`: 0)."
    )
    tiers_dict = es.get("tiers") or {}
    tier_breakdown = ", ".join(
        f"`{k}`: {v:,}" for k, v in sorted(tiers_dict.items())
    )
    tier_note = f" Module tiers: {tier_breakdown}." if tier_breakdown else ""
    proven_note = (
        f" Declared `proven_*` modules: {', '.join(f'`{m}`' for m in es['proven_modules'])}."
        if es["proven_modules"]
        else ""
    )
    lines.append(
        f"Every Telos function is safety-verified. **{es['strong']:,}/{es['functions']:,} ({strong_pct_display})** "
        f"carry `strong` functional contracts{vacuous_note}{tier_note}{proven_note}"
    )

    # Horizontal TLA+/TLC table
    lines.extend(
        [
            "",
            "### 2.2 Horizontal (TLA+/TLC, Specular dual-loop)",
            "",
            "| Protocol | Repo | Verdict | Distinct states | States generated | Depth | Loop A trace spec |",
            "|---|---|---|---:|---:|---:|---|",
        ]
    )
    proto_rows: list[tuple[int, str, str, dict[str, Any]]] = []
    for rep in report["repos"]:
        for proto in rep.get("horizontal", {}).get("protocols", []):
            proto_rows.append(
                (int(proto.get("distinct_states", 0)), rep["name"], proto["name"], proto)
            )
    proto_rows.sort(key=lambda item: (-item[0], item[1], item[2]))

    if not proto_rows:
        lines.append("| — | — | None discovered | 0 | 0 | 0 | — |")
    else:
        for _ds_cnt, repo_name, proto_name, proto in proto_rows:
            verdict = "SKIPPED (`--skip-tlc`)" if proto.get("skipped") else f"`{proto['verdict']}`"
            distinct_s = "—" if proto.get("skipped") else f"{int(proto['distinct_states']):,}"
            gen_s = "—" if proto.get("skipped") else f"{int(proto['states_generated']):,}"
            depth_s = "—" if proto.get("skipped") else f"{int(proto['depth']):,}"
            trace_s = "Yes (`*Trace.tla`)" if proto.get("has_trace_spec") else "No"
            lines.append(
                f"| `{proto_name}` | `{repo_name}` | {verdict} | {distinct_s} | {gen_s} | {depth_s} | {trace_s} |"
            )
        lines.append("")
        lines.append(
            "Each model-checked protocol's test suite also lowers a TLC counterexample from a deliberately "
            "buggy model into an executable Telos `@test` and shows it fails on the buggy kernel and passes on the real one."
        )

    # 3-Bucket C++ LOC table
    lines.extend(
        [
            "",
            "### 2.3 C++ Codebase Accounting (3-Bucket LOC)",
            "",
            "| Repo | Runtime Trusted LOC | Runtime Frontend LOC | Offline / Tooling / UI LOC | Total C++ LOC |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for rep in report["repos"]:
        loc = rep.get("cpp_loc", _empty_cpp_loc())
        lines.append(
            f"| `{rep['name']}` | {int(loc['runtime_trusted_loc']):,} "
            f"| {int(loc['runtime_frontend_loc']):,} "
            f"| {int(loc['offline_tooling_ui_loc']):,} "
            f"| {int(loc['total_cpp_loc']):,} |"
        )
    lines.append(
        f"| **Total** | **{int(cs['runtime_trusted_loc']):,}** "
        f"| **{int(cs['runtime_frontend_loc']):,}** "
        f"| **{int(cs['offline_tooling_ui_loc']):,}** "
        f"| **{int(cs['total_cpp_loc']):,}** |"
    )
    lines.append("")
    lines.append(
        "Deterministic 3-bucket classifier (`tools/specular/verify_stack.py`, excluding `tests/`, `build*/`, "
        "`third_party/`, `vendor/`, `.git/`, and symlinks): **Runtime Trusted** = core runtime, "
        "storage/KV, codec, PEP engine, ProofCert loader, crypto, capability/lease/federation glue; "
        "**Runtime Frontend** = HTTP/S3/FUSE/iRODS/RPC/wire/plugin adapters & server entrypoints; "
        "**Offline / Tooling / UI** = CLI tools, synthesizers, TLA+ modelcheck runner, web UI, benchmarks, and examples."
    )
    return "\n".join(lines) + "\n"


def _write_assurance_markdown(path: Path, report: dict[str, Any]) -> None:
    text, begin_idx, end_idx, orig_mode = _validate_assurance_target(path)
    block = _render_assurance_block(report)
    new_content = (
        text[: begin_idx + len(ASSURANCE_BEGIN_MARKER)]
        + "\n"
        + block.strip()
        + "\n"
        + text[end_idx:]
    )
    # Re-check target is still a regular non-symlink right before atomic replace
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"--write-assurance target changed to symlink/non-regular file: '{path}'")
    _atomic_write_text(path, new_content, mode=orig_mode)


def _format_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    es = report["explain_summary"]
    dss = report["dual_solver_summary"]
    cs = report["cpp_loc_summary"]

    lines: list[str] = [
        f"Specular Stack Verification ({report['generated_at']})",
        f"Root: {report['root']}",
        "-" * 72,
    ]
    for r in report["repos"]:
        status = "PASS" if r["ok"] else "FAIL"
        lines.append(f"[{status}] {r['name']}")
        if r.get("error"):
            lines.append(f"  error: {r['error']}")
        vert = r.get("vertical", {})
        if vert.get("present"):
            if vert.get("skipped"):
                lines.append("  vertical: SKIPPED")
            else:
                v = vert["verify"]
                t = vert["test"]
                v_st = "OK" if vert["ok"] else "FAIL"
                lines.append(
                    f"  vertical [{v_st}]: "
                    f"VCs {v['vc_checks_passed']} passed / {v['vc_checks_failed']} failed "
                    f"({v['module_count']} modules, {v['loops_proved']} loops, {v['slice_bounds_proved']} slices), "
                    f"tests {t['tests_passed']} passed / {t['tests_failed']} failed"
                )
                if v.get("error"):
                    lines.append(f"    verify error: {v['error']}")
                if t.get("error"):
                    lines.append(f"    test error: {t['error']}")
        exp = r.get("explain", {})
        if exp.get("enabled") and exp.get("present"):
            if exp.get("skipped"):
                lines.append("  explain: SKIPPED")
            else:
                e_st = "OK" if exp["ok"] else "FAIL"
                lines.append(
                    f"  explain [{e_st}]: "
                    f"telos_loc={exp['telos_loc']} fns={exp['functions']} "
                    f"(strong={exp['strong']} [{exp['strong_pct']}%], partial={exp['partial']}, "
                    f"unconstrained={exp['unconstrained']}, vacuous={exp['vacuous']}) "
                    f"tcb_externs={exp['tcb_contracted']}c/{exp['tcb_uncontracted']}u"
                )
                if exp.get("error"):
                    lines.append(f"    explain error: {exp['error']}")
        ds = r.get("dual_solver", {})
        if ds.get("enabled") and ds.get("ok") is not None:
            d_st = "OK" if ds["ok"] else "FAIL"
            lines.append(
                f"  dual-solver [{d_st}]: solver={ds['solver']} "
                f"modules={len(ds['modules_checked'])} "
                f"checked={ds['checked']} unsat={ds['unsat']} "
                f"disagreements={len(ds['disagreements'])}"
            )
            if ds.get("error"):
                lines.append(f"    dual-solver error: {ds['error']}")
        horiz = r.get("horizontal", {})
        for p in horiz.get("protocols", []):
            trace_tag = "trace" if p["has_trace_spec"] else "no-trace"
            if p.get("skipped"):
                lines.append(f"  horizontal [SKIPPED]: {p['name']} ({trace_tag})")
            else:
                p_st = p["verdict"]
                lines.append(
                    f"  horizontal [{p_st}]: {p['name']} ({trace_tag}) "
                    f"states={p['states_generated']} distinct={p['distinct_states']} "
                    f"depth={p['depth']} ({p['elapsed_ms']}ms)"
                )
                if p.get("error"):
                    lines.append(f"    error: {p['error']}")
        loc = r.get("cpp_loc", {})
        if loc.get("total_cpp_loc", 0) > 0:
            lines.append(
                f"  cpp_loc: trusted={loc['runtime_trusted_loc']} "
                f"frontend={loc['runtime_frontend_loc']} "
                f"offline={loc['offline_tooling_ui_loc']} "
                f"total={loc['total_cpp_loc']}"
            )

    lines.append("-" * 72)
    extra_parts: list[str] = []
    if es["enabled"]:
        extra_parts.append(
            f"explain={es['strong']}/{es['functions']}strong({es['strong_pct']}%) "
            f"telos_loc={es['telos_loc']} tcb_u={es['tcb_uncontracted']}"
        )
    if dss["enabled"]:
        extra_parts.append(
            f"dual_solver={dss['unsat']}/{dss['checked']}unsat "
            f"(mods={len(dss['modules_checked'])}, dis={dss['disagreements_count']})"
        )
    if cs["total_cpp_loc"] > 0:
        extra_parts.append(
            f"cpp_loc={cs['runtime_trusted_loc']}t/{cs['runtime_frontend_loc']}f/"
            f"{cs['offline_tooling_ui_loc']}o(tot={cs['total_cpp_loc']})"
        )
    extra_str = (" " + " ".join(extra_parts)) if extra_parts else ""
    lines.append(
        f"Summary: repos={s['repos_scanned']} "
        f"vertical={s['vertical_ok']}/{s['vertical_workspaces']} "
        f"(VCs={s['total_vcs_passed']}/{s['total_vcs_passed'] + s['total_vcs_failed']}, "
        f"tests={s['total_telos_tests_passed']}/{s['total_telos_tests_passed'] + s['total_telos_tests_failed']}) "
        f"horizontal={s['horizontal_ok']}/{s['horizontal_protocols']} "
        f"(trace_specs={s['protocols_with_trace_spec']}, "
        f"states={s['total_states_generated']}, distinct={s['total_distinct_states']})"
        f"{extra_str} "
        f"all_ok={report['all_ok']}"
    )
    return "\n".join(lines) + "\n"


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Unified cross-stack Telos (vertical) + Specular TLA+ (horizontal) verification runner."
    )
    parser.add_argument(
        "--root",
        default=str(DEFAULT_ROOT),
        help=f"Workspace root containing repositories (default: {DEFAULT_ROOT})",
    )
    parser.add_argument(
        "--repos",
        default=None,
        help="Optional comma-separated repository names to scan (default: auto-discover)",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional atomic JSON output file path",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="print_json",
        help="Print full JSON report to stdout instead of concise summary",
    )
    parser.add_argument(
        "--telos-bin",
        default=None,
        help="Path to telos binary (default: <root>/project_telos/build/telos or PATH)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Worker threads for TLC / cvc5 (default: 4)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Per-command timeout in seconds (default: 120)",
    )
    parser.add_argument(
        "--skip-tlc",
        action="store_true",
        help="Skip running TLC; inventory TLA+ specs only",
    )
    parser.add_argument(
        "--skip-vertical",
        action="store_true",
        help="Skip running telos ws verify and telos ws test",
    )
    parser.add_argument(
        "--with-explain",
        action="store_true",
        help="Run telos ws explain --json per workspace for contract strength, tiers, and TCB externs",
    )
    parser.add_argument(
        "--dual-solver",
        action="store_true",
        help="Run independent cvc5 cross-check on exported .smt2 VCs for proven_kernel/proven_policy modules",
    )
    parser.add_argument(
        "--dual-solver-all",
        action="store_true",
        help="Run independent cvc5 cross-check on exported .smt2 VCs for ALL modules in each workspace",
    )
    parser.add_argument(
        "--cvc5-bin",
        default=None,
        help="Path to cvc5 binary (default: CVC5_BIN, tools/specular/cache/cvc5, or PATH)",
    )
    parser.add_argument(
        "--write-assurance",
        default=None,
        help="Atomically update generated tables between AUTO_ASSURANCE markers in the given markdown file (requires --with-explain)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.workers <= 0:
        parser.error("--workers must be a positive integer")
    if args.timeout <= 0:
        parser.error("--timeout must be a positive integer")

    if _has_nul(args.root):
        parser.error("--root must not contain null bytes")
    if _has_nul(args.out):
        parser.error("--out must not contain null bytes")
    if _has_nul(args.telos_bin):
        parser.error("--telos-bin must not contain null bytes")
    if _has_nul(args.cvc5_bin):
        parser.error("--cvc5-bin must not contain null bytes")
    if _has_nul(args.write_assurance):
        parser.error("--write-assurance must not contain null bytes")

    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        parser.error(f"--root directory does not exist or is not a directory: '{root}'")

    if args.repos is not None:
        if _has_nul(args.repos):
            parser.error("--repos must not contain null bytes")
        parsed_names = [item.strip() for item in args.repos.split(",") if item.strip()]
        if not parsed_names:
            parser.error("--repos must specify at least one repository name")
        for repo_name in parsed_names:
            if (
                repo_name in (".", "..")
                or "/" in repo_name
                or "\\" in repo_name
                or "\x00" in repo_name
            ):
                parser.error(f"invalid repository name in --repos: '{repo_name}'")

    out_path: Path | None = None
    if args.out is not None:
        try:
            out_path = _validate_out_target(args.out)
        except ValueError as exc:
            parser.error(str(exc))

    assurance_path: Path | None = None
    if args.write_assurance is not None:
        if not args.with_explain:
            parser.error("--write-assurance requires --with-explain")
        if args.skip_vertical:
            parser.error("--write-assurance cannot be combined with --skip-vertical")
        assurance_path = Path(args.write_assurance).expanduser()
        try:
            _validate_assurance_target(assurance_path)
        except ValueError as exc:
            parser.error(str(exc))

    dual_solver_enabled = bool(args.dual_solver or args.dual_solver_all)
    cvc5_bin: Path | None = None
    cvc5_err: str | None = None
    cvc5_version = ""
    if dual_solver_enabled:
        cvc5_bin, cvc5_err = _discover_cvc5_bin(args.cvc5_bin)
        if cvc5_bin is not None:
            cvc5_version = _get_cvc5_version(cvc5_bin)
        else:
            cvc5_version = "unknown"

    telos_bin = _discover_telos_bin(root, args.telos_bin)
    targets = _discover_repos(root, args.repos)

    repo_reports = [
        _verify_repo(
            name=name,
            repo_dir=repo_dir,
            root=root,
            telos_bin=telos_bin,
            workers=args.workers,
            timeout=args.timeout,
            skip_tlc=args.skip_tlc,
            skip_vertical=args.skip_vertical,
            with_explain=args.with_explain,
            dual_solver=args.dual_solver,
            dual_solver_all=args.dual_solver_all,
            cvc5_bin=cvc5_bin,
            cvc5_err=cvc5_err,
            cvc5_version=cvc5_version,
        )
        for name, repo_dir in targets
    ]

    report = _build_report(
        root=root,
        repo_reports=repo_reports,
        with_explain=args.with_explain,
        dual_solver_enabled=dual_solver_enabled,
        dual_solver_all=args.dual_solver_all,
        skip_vertical=args.skip_vertical,
        cvc5_version=cvc5_version,
        cvc5_err=cvc5_err,
    )

    out_write_failed = False
    if out_path is not None:
        try:
            _atomic_write_json(out_path, report)
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"error: failed to write --out '{out_path}': {exc}\n")
            out_write_failed = True

    write_assurance_failed = False
    if assurance_path is not None:
        if not report["all_ok"]:
            sys.stderr.write(
                f"error: refusing to update '{assurance_path}' because all_ok=False\n"
            )
            write_assurance_failed = True
        else:
            try:
                _write_assurance_markdown(assurance_path, report)
            except (ValueError, OSError) as exc:
                sys.stderr.write(f"error: failed to update '{assurance_path}': {exc}\n")
                write_assurance_failed = True

    if args.print_json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=False) + "\n")
    else:
        sys.stdout.write(_format_summary(report))

    return 0 if (report["all_ok"] and not write_assurance_failed and not out_write_failed) else 1


if __name__ == "__main__":
    raise SystemExit(main())
