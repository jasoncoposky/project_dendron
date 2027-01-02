#!/usr/bin/env python3
"""Unified Cross-Stack Formal Verification Runner (Telos Vertical + Specular TLA+ Horizontal).

Stdlib-only Python 3 CLI that discovers Telos workspaces and Specular TLA+ protocol
specifications across sibling repositories, runs vertical SMT verification/tests and
horizontal TLC model checks, and emits a deterministic schema_version=1 JSON report.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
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

_PASS_LINE_RE = re.compile(r"^PASS\b")
_FAIL_LINE_RE = re.compile(r"^FAIL\b")
_WS_TEST_SUMMARY_RE = re.compile(r"ws\s+test:\s*(\d+)\s*/\s*(\d+)\s+passed", re.IGNORECASE)
_MAX_ERROR_CHARS = 2000


def _cap_error(msg: str, max_chars: int = _MAX_ERROR_CHARS) -> str:
    text = msg.strip()
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


def _is_contained_in(path: Path, container: Path) -> bool:
    try:
        return path.resolve(strict=False).is_relative_to(container.resolve(strict=False))
    except OSError:
        return False


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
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
            os.fsync(fp.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _discover_telos_bin(root: Path, explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        return p.resolve() if p.exists() else p

    candidates: list[Path] = [root / "project_telos" / "build" / "telos"]
    env_bin = os.environ.get("TELOS_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    which_bin = shutil.which("telos")
    if which_bin:
        candidates.append(Path(which_bin))
    candidates.append(Path.home() / ".local" / "bin" / "telos")

    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    return None


def _has_tla_specs(repo_dir: Path) -> bool:
    resolved_repo = repo_dir.resolve()
    tla_dir = repo_dir / "specs" / "tla"
    if not tla_dir.is_dir() or not _is_contained_in(tla_dir, resolved_repo):
        return False
    return any(
        p.is_file() and _is_contained_in(p, resolved_repo)
        for p in tla_dir.glob("*.tla")
    )


def _discover_repos(root: Path, repos_arg: str | None) -> list[tuple[str, Path]]:
    resolved_root = root.resolve()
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
        resolved_entry = entry.resolve()
        ws_file = entry / "telos" / "telos.workspace.json"
        has_telos = ws_file.is_file() and _is_contained_in(ws_file, resolved_entry)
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


def _run_telos_verify(telos_bin: Path | None, ws_dir: Path, timeout: int) -> dict[str, Any]:
    if telos_bin is None or not telos_bin.is_file():
        return {
            "ok": False,
            "vc_checks_passed": 0,
            "vc_checks_failed": 0,
            "loops_proved": 0,
            "slice_bounds_proved": 0,
            "module_count": 0,
            "elapsed_ms": 0,
            "error": (
                f"telos binary not found ('{telos_bin}')"
                if telos_bin
                else "telos binary not found (pass --telos-bin or build project_telos)"
            ),
        }

    t0 = time.monotonic()
    cmd = [str(telos_bin), "ws", "verify", "--dir", str(ws_dir)]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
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
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": f"telos ws verify timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "ok": False,
            "vc_checks_passed": 0,
            "vc_checks_failed": 0,
            "loops_proved": 0,
            "slice_bounds_proved": 0,
            "module_count": 0,
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": f"failed to execute telos ws verify: {exc}",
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
    if isinstance(ordered, list):
        module_count = len(ordered)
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
            "error": (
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
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "tests_passed": 0,
            "tests_failed": 0,
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": f"telos ws test timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "ok": False,
            "tests_passed": 0,
            "tests_failed": 0,
            "elapsed_ms": int(round((time.monotonic() - t0) * 1000)),
            "error": f"failed to execute telos ws test: {exc}",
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


def _discover_protocols(specs_dir: Path, repo_root: Path) -> list[dict[str, Any]]:
    protocols: list[dict[str, Any]] = []
    resolved_repo = repo_root.resolve()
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
            capture_output=True,
            text=True,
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
) -> dict[str, Any]:
    if not repo_dir.is_dir():
        return {
            "name": name,
            "path": str(repo_dir),
            "ok": False,
            "error": _cap_error(f"repository directory not found: '{repo_dir}'"),
            "vertical": {"present": False, "skipped": False, "ok": None},
            "horizontal": {"present": False, "skipped": False, "ok": None, "protocols": []},
        }

    resolved_root = root.resolve()
    resolved_repo = repo_dir.resolve()
    if not resolved_repo.is_relative_to(resolved_root):
        return {
            "name": name,
            "path": str(repo_dir),
            "ok": False,
            "error": _cap_error(
                f"repository path '{repo_dir}' resolves outside --root ('{resolved_repo}')"
            ),
            "vertical": {"present": False, "skipped": False, "ok": None},
            "horizontal": {"present": False, "skipped": False, "ok": None, "protocols": []},
        }

    # Vertical layer (Telos workspace)
    ws_dir = repo_dir / "telos"
    ws_file = ws_dir / "telos.workspace.json"
    has_workspace = (
        ws_file.is_file()
        and _is_contained_in(ws_dir, resolved_repo)
        and _is_contained_in(ws_file, resolved_repo)
    )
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
        verify_res = _run_telos_verify(telos_bin, ws_dir.resolve(), timeout)
        test_res = _run_telos_test(telos_bin, ws_dir.resolve(), timeout)
        v_ok = bool(verify_res["ok"] and test_res["ok"])
        vertical = {
            "present": True,
            "skipped": False,
            "ok": v_ok,
            "workspace_dir": str(ws_dir.resolve()),
            "verify": verify_res,
            "test": test_res,
        }
        vertical_pass = v_ok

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

    return {
        "name": name,
        "path": str(repo_dir.resolve()),
        "ok": vertical_pass and horizontal_pass,
        "error": "",
        "vertical": vertical,
        "horizontal": horizontal,
    }


def _build_report(
    root: Path,
    repo_reports: list[dict[str, Any]],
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

    for rep in repo_reports:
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

    all_ok = all(bool(r.get("ok")) for r in repo_reports)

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
        "repos": repo_reports,
    }


def _format_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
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

    lines.append("-" * 72)
    lines.append(
        f"Summary: repos={s['repos_scanned']} "
        f"vertical={s['vertical_ok']}/{s['vertical_workspaces']} "
        f"(VCs={s['total_vcs_passed']}/{s['total_vcs_passed'] + s['total_vcs_failed']}, "
        f"tests={s['total_telos_tests_passed']}/{s['total_telos_tests_passed'] + s['total_telos_tests_failed']}) "
        f"horizontal={s['horizontal_ok']}/{s['horizontal_protocols']} "
        f"(trace_specs={s['protocols_with_trace_spec']}, "
        f"states={s['total_states_generated']}, distinct={s['total_distinct_states']}) "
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
        help="TLC worker threads per protocol (default: 4)",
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
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.workers <= 0:
        parser.error("--workers must be a positive integer")
    if args.timeout <= 0:
        parser.error("--timeout must be a positive integer")

    if "\x00" in args.root:
        parser.error("--root must not contain null bytes")
    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        parser.error(f"--root directory does not exist or is not a directory: '{root}'")

    if args.repos is not None:
        if "\x00" in args.repos:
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
        )
        for name, repo_dir in targets
    ]

    report = _build_report(root, repo_reports)

    if args.out:
        _atomic_write_json(Path(args.out).expanduser().resolve(), report)

    if args.print_json:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=False) + "\n")
    else:
        sys.stdout.write(_format_summary(report))

    return 0 if report["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
