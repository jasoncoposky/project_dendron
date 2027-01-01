#!/usr/bin/env python3
"""Specular Dual-Loop Verification Runner (Loop A Trace Validation + Loop B TLC + Telos Replay).

Stdlib-only Python 3 CLI for project_dendron and downstream Telos/Dendron repositories.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_TLA2TOOLS = SCRIPT_DIR / "cache" / "tla2tools.jar"

_SUMMARY_PREFIXES = (
    "Finished in ",
    "The depth of the complete",
    "Progress(",
    "Model checking completed",
    "Error:",
    "Warning:",
    "TLC2 Version",
    "The trace was written",
)

_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_CE_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STATE_HDR_RE = re.compile(r"^State\s+(\d+)\s*:\s*(.*)$")
_BACK_TO_STATE_RE = re.compile(r"^Back\s+to\s+state\s+(\d+)(?:\s*:\s*(.*))?$")
_STATES_GEN_RE = re.compile(r"(\d+)\s+states\s+generated,\s+(\d+)\s+distinct\s+states\s+found")
_DEPTH_RE = re.compile(r"The depth of the complete state graph search is\s+(\d+)\.")

_TLA_ESCAPES = {
    "\\": "\\\\",
    '"': '\\"',
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


def _extract_action_name(descriptor: str) -> str:
    d = descriptor.strip()
    if d == "Initial predicate":
        return "Initial predicate"
    if d == "Stuttering":
        return "Stuttering"
    m = re.match(r"^([^\s(]+)", d)
    return m.group(1) if m else d


def _is_summary_line(line: str) -> bool:
    if any(line.startswith(p) for p in _SUMMARY_PREFIXES):
        return True
    if " states generated, " in line:
        return True
    return False


def parse_tlc_output(stdout_text: str, stderr_text: str = "") -> dict[str, Any]:
    combined = stdout_text if not stderr_text else f"{stdout_text}\n{stderr_text}"
    states_generated = 0
    distinct_states = 0
    depth = 0
    violated_invariant = ""
    loop_back_state = 0
    steps: list[dict[str, Any]] = []
    in_state = False
    last_var_key: str | None = None

    for raw_line in combined.splitlines():
        line = raw_line.strip()

        m_gen = _STATES_GEN_RE.search(line)
        if m_gen:
            states_generated = int(m_gen.group(1))
            distinct_states = int(m_gen.group(2))

        m_depth = _DEPTH_RE.search(line)
        if m_depth:
            depth = int(m_depth.group(1))

        if line.startswith("Error: Invariant "):
            in_state = False
            last_var_key = None
            rest = line[len("Error: Invariant "):]
            idx = rest.find(" is violated")
            if idx != -1:
                violated_invariant = rest[:idx].strip()
            continue
        if line.startswith("Error: Action property "):
            in_state = False
            last_var_key = None
            rest = line[len("Error: Action property "):]
            idx = rest.find(" is violated")
            if idx != -1:
                violated_invariant = rest[:idx].strip()
            continue
        if line.startswith("Error: Deadlock reached"):
            in_state = False
            last_var_key = None
            if not violated_invariant:
                violated_invariant = "Deadlock"
            continue
        if line.startswith("Error: Temporal properties were violated"):
            in_state = False
            last_var_key = None
            if not violated_invariant:
                violated_invariant = "TemporalProperty"
            continue
        if line.startswith("Error: The following behavior constitutes a counter-example:"):
            in_state = False
            last_var_key = None
            if not violated_invariant:
                violated_invariant = "TemporalProperty"
            continue
        if line.startswith("Error: The behavior up to this point is:"):
            in_state = False
            last_var_key = None
            continue

        m_back = _BACK_TO_STATE_RE.match(line)
        if m_back:
            loop_back_state = int(m_back.group(1))
            in_state = False
            last_var_key = None
            continue

        if line == "Stuttering":
            in_state = False
            last_var_key = None
            continue

        m_state = _STATE_HDR_RE.match(line)
        if m_state:
            snum = int(m_state.group(1))
            desc = m_state.group(2).strip()
            lt = desc.find("<")
            gt = desc.rfind(">")
            if lt != -1 and gt > lt:
                action = _extract_action_name(desc[lt + 1 : gt])
            else:
                action = desc
            steps.append({"state_num": snum, "action": action, "vars": {}})
            in_state = True
            last_var_key = None
            continue

        if in_state:
            if not line or _is_summary_line(line):
                in_state = False
                last_var_key = None
                continue
            assign = line
            has_conj = assign.startswith("/\\")
            if has_conj:
                assign = assign[2:].strip()
            allow_assign = has_conj or (len(steps[-1]["vars"]) == 0)
            if allow_assign and "=" in assign:
                lhs, rhs = assign.split("=", 1)
                lhs = lhs.strip()
                rhs = rhs.strip()
                if _CE_VAR_RE.match(lhs):
                    steps[-1]["vars"][lhs] = rhs
                    last_var_key = lhs
                    continue
            if last_var_key is not None and steps:
                steps[-1]["vars"][last_var_key] = f"{steps[-1]['vars'][last_var_key]} {line}"

    if depth == 0 and steps:
        depth = max(s["state_num"] for s in steps)

    completed_ok = "Model checking completed. No error has been found." in combined
    has_violation = bool(violated_invariant) or (
        "Error: The behavior up to this point is:" in combined
        or "Error: The following behavior constitutes a counter-example:" in combined
    )

    return {
        "completed_ok": completed_ok,
        "has_violation": has_violation,
        "states_generated": states_generated,
        "distinct_states": distinct_states,
        "depth": depth,
        "violated_invariant": violated_invariant,
        "loop_back_state": loop_back_state,
        "counterexample": steps,
    }


def _write_json(path: str | None, data: dict[str, Any]) -> None:
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if path:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)


def _check_jar(jar_path: Path) -> str | None:
    if not jar_path.is_file():
        return (
            f"tla2tools.jar not found at '{jar_path}'. "
            f"Run 'bash {SCRIPT_DIR / 'fetch_tla2tools.sh'}' first."
        )
    return None


def _copy_spec_context(spec_path: Path, workdir: Path) -> None:
    # Copy sibling .tla files in case spec EXTENDS local helper modules.
    for p in spec_path.parent.glob("*.tla"):
        if p.is_file():
            shutil.copy2(p, workdir / p.name)


def _decode_stream(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _run_tlc(
    jar_path: Path,
    workdir: Path,
    spec_filename: str,
    cfg_filename: str,
    workers: int,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    metadir = workdir / "tlc_meta"
    metadir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "java",
        "-XX:+UseParallelGC",
        "-cp",
        str(jar_path),
        "tlc2.TLC",
        "-cleanup",
        "-noGenerateSpecTE",
        "-metadir",
        str(metadir),
        "-workers",
        str(max(1, workers)),
        "-config",
        cfg_filename,
        spec_filename,
    ]
    return subprocess.run(
        cmd,
        cwd=str(workdir),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def run_check_mode(args: argparse.Namespace) -> int:
    jar_path = Path(args.tla2tools).resolve()
    jar_err = _check_jar(jar_path)
    if jar_err:
        report = {
            "mode": "check",
            "verdict": "ERROR",
            "error": jar_err,
            "states_generated": 0,
            "distinct_states": 0,
            "depth": 0,
            "violated_invariant": "",
            "loop_back_state": 0,
            "counterexample": [],
        }
        _write_json(args.out_json, report)
        return 1

    spec_path = Path(args.spec).resolve()
    cfg_path = Path(args.cfg).resolve()
    if not spec_path.is_file() or not cfg_path.is_file():
        report = {
            "mode": "check",
            "verdict": "ERROR",
            "error": f"Missing spec ('{spec_path}') or cfg ('{cfg_path}')",
            "states_generated": 0,
            "distinct_states": 0,
            "depth": 0,
            "violated_invariant": "",
            "loop_back_state": 0,
            "counterexample": [],
        }
        _write_json(args.out_json, report)
        return 1

    with tempfile.TemporaryDirectory(prefix="specular_check_") as tmp:
        workdir = Path(tmp)
        _copy_spec_context(spec_path, workdir)
        shutil.copy2(spec_path, workdir / spec_path.name)
        shutil.copy2(cfg_path, workdir / cfg_path.name)

        try:
            proc = _run_tlc(
                jar_path,
                workdir,
                spec_path.name,
                cfg_path.name,
                args.workers,
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            report = {
                "mode": "check",
                "spec": str(spec_path),
                "cfg": str(cfg_path),
                "verdict": "TIMEOUT",
                "error": f"TLC timed out after {args.timeout}s",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "violated_invariant": "",
                "loop_back_state": 0,
                "counterexample": [],
                "tlc_stdout": _decode_stream(exc.stdout),
                "tlc_stderr": _decode_stream(exc.stderr),
            }
            _write_json(args.out_json, report)
            return 1
        except FileNotFoundError as exc:
            report = {
                "mode": "check",
                "spec": str(spec_path),
                "cfg": str(cfg_path),
                "verdict": "ERROR",
                "error": f"java runtime not found: {exc}",
                "states_generated": 0,
                "distinct_states": 0,
                "depth": 0,
                "violated_invariant": "",
                "loop_back_state": 0,
                "counterexample": [],
            }
            _write_json(args.out_json, report)
            return 1

        parsed = parse_tlc_output(proc.stdout, proc.stderr)

        if proc.returncode == 0 and parsed["completed_ok"] and not parsed["has_violation"]:
            verdict = "PASS"
            exit_code = 0
        elif parsed["has_violation"] or parsed["counterexample"]:
            verdict = "VIOLATION"
            exit_code = 2
        else:
            verdict = "ERROR"
            exit_code = 1

        report = {
            "mode": "check",
            "spec": str(spec_path),
            "cfg": str(cfg_path),
            "verdict": verdict,
            "states_generated": parsed["states_generated"],
            "distinct_states": parsed["distinct_states"],
            "depth": parsed["depth"],
            "violated_invariant": parsed["violated_invariant"],
            "loop_back_state": parsed["loop_back_state"],
            "counterexample": parsed["counterexample"],
            "tlc_exit_code": proc.returncode,
            "tlc_stdout": proc.stdout,
            "tlc_stderr": proc.stderr,
        }
        _write_json(args.out_json, report)
        return exit_code


def _tla_escape_string(s: str) -> str:
    out: list[str] = ['"']
    for ch in s:
        if ch in _TLA_ESCAPES:
            out.append(_TLA_ESCAPES[ch])
        else:
            code = ord(ch)
            if code < 0x20 or code == 0x7F:
                raise ValueError(
                    f"String contains control character U+{code:04X} not representable in TLA+ SANY string literals"
                )
            out.append(ch)
    out.append('"')
    return "".join(out)


def _json_to_tla(val: Any) -> str:
    if isinstance(val, bool):
        return "TRUE" if val else "FALSE"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, str):
        return _tla_escape_string(val)
    if isinstance(val, (set, frozenset)):
        inner = ", ".join(sorted(_json_to_tla(x) for x in val))
        return "{" + inner + "}"
    if isinstance(val, list):
        inner = ", ".join(_json_to_tla(x) for x in val)
        return f"<<{inner}>>"
    if isinstance(val, dict):
        if not val:
            return "[x \\in {} |-> x]"
        if len(val) == 1 and "$set" in val:
            elems = val["$set"]
            if not isinstance(elems, list):
                raise ValueError("'$set' encoding requires a JSON list value")
            inner = ", ".join(_json_to_tla(x) for x in elems)
            return "{" + inner + "}"
        parts = []
        for k in sorted(val.keys()):
            if not _IDENT_RE.match(str(k)):
                raise ValueError(f"State record key '{k}' is not a valid TLA+ identifier")
            parts.append(f"{k} |-> {_json_to_tla(val[k])}")
        return "[" + ", ".join(parts) + "]"
    if val is None:
        return '"null"'
    raise ValueError(f"Unsupported JSON value type for TLA+ encoding: {type(val).__name__}")


def _render_trace_data_tla(module_name: str, events: list[dict[str, Any]]) -> str:
    lines = [
        f"---- MODULE {module_name}TraceData ----",
        "EXTENDS Integers, Sequences",
        "",
        "Trace == <<",
    ]
    for idx, ev in enumerate(events):
        action_tla = _tla_escape_string(ev["action"])
        state_tla = _json_to_tla(ev["state"])
        comma = "," if idx + 1 < len(events) else ""
        lines.append(f"    [action |-> {action_tla}, state |-> {state_tla}]{comma}")
    lines.append(">>")
    lines.append("====")
    return "\n".join(lines) + "\n"


def run_validate_trace_mode(args: argparse.Namespace) -> int:
    jar_path = Path(args.tla2tools).resolve()
    jar_err = _check_jar(jar_path)
    if jar_err:
        _write_json(
            args.out_json,
            {"mode": "validate-trace", "verdict": "ERROR", "error": jar_err},
        )
        return 1

    spec_path = Path(args.spec).resolve()
    trace_spec_path = Path(args.trace_spec).resolve()
    trace_cfg_path = Path(args.trace_cfg).resolve()
    trace_path = Path(args.trace).resolve()

    for label, p in (
        ("spec", spec_path),
        ("trace-spec", trace_spec_path),
        ("trace-cfg", trace_cfg_path),
        ("trace", trace_path),
    ):
        if not p.is_file():
            _write_json(
                args.out_json,
                {
                    "mode": "validate-trace",
                    "verdict": "ERROR",
                    "error": f"Missing {label} file '{p}'",
                },
            )
            return 1

    events: list[dict[str, Any]] = []
    action_counts: dict[str, int] = {}
    try:
        for lineno, raw in enumerate(trace_path.read_text(encoding="utf-8").splitlines(), start=1):
            s = raw.strip()
            if not s:
                continue
            obj = json.loads(s)
            if not isinstance(obj, dict):
                raise ValueError(f"Line {lineno}: expected JSON object")
            action = obj.get("action")
            state = obj.get("state")
            if not isinstance(action, str) or not action:
                raise ValueError(f"Line {lineno}: missing/invalid 'action' string")
            if not isinstance(state, dict):
                raise ValueError(f"Line {lineno}: missing/invalid 'state' JSON object")
            events.append({"action": action, "state": state})
            action_counts[action] = action_counts.get(action, 0) + 1
    except Exception as exc:  # noqa: BLE001
        _write_json(
            args.out_json,
            {
                "mode": "validate-trace",
                "verdict": "ERROR",
                "error": f"Invalid NDJSON trace '{trace_path}': {exc}",
            },
        )
        return 1

    if not events:
        _write_json(
            args.out_json,
            {
                "mode": "validate-trace",
                "verdict": "VACUOUS_TRACE",
                "error": "Trace file contains 0 events",
                "trace_length": 0,
                "action_counts": {},
                "missing_actions": [],
            },
        )
        return 2

    # Anti-Vacuity Action-Coverage Guard
    expected_actions: list[str] = []
    if args.expected_actions:
        expected_actions = [a.strip() for a in args.expected_actions.split(",") if a.strip()]
    missing_actions = [a for a in expected_actions if action_counts.get(a, 0) == 0]
    if missing_actions:
        _write_json(
            args.out_json,
            {
                "mode": "validate-trace",
                "spec": str(spec_path),
                "trace": str(trace_path),
                "verdict": "VACUOUS_TRACE",
                "trace_length": len(events),
                "action_counts": action_counts,
                "expected_actions": expected_actions,
                "missing_actions": missing_actions,
                "error": f"Anti-vacuity guard failed: missing actions {missing_actions}",
            },
        )
        return 2

    module_name = spec_path.stem
    if not _IDENT_RE.match(module_name):
        _write_json(
            args.out_json,
            {
                "mode": "validate-trace",
                "verdict": "ERROR",
                "error": f"Spec filename stem '{module_name}' is not a valid TLA+ module identifier",
            },
        )
        return 1

    try:
        trace_data_tla = _render_trace_data_tla(module_name, events)
    except Exception as exc:  # noqa: BLE001
        _write_json(
            args.out_json,
            {
                "mode": "validate-trace",
                "verdict": "ERROR",
                "error": f"Failed to encode trace to TLA+: {exc}",
            },
        )
        return 1

    with tempfile.TemporaryDirectory(prefix="specular_trace_") as tmp:
        workdir = Path(tmp)
        _copy_spec_context(spec_path, workdir)
        shutil.copy2(spec_path, workdir / spec_path.name)
        shutil.copy2(trace_spec_path, workdir / trace_spec_path.name)
        shutil.copy2(trace_cfg_path, workdir / trace_cfg_path.name)
        (workdir / f"{module_name}TraceData.tla").write_text(trace_data_tla, encoding="utf-8")

        try:
            proc = _run_tlc(
                jar_path,
                workdir,
                trace_spec_path.name,
                trace_cfg_path.name,
                args.workers,
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            report = {
                "mode": "validate-trace",
                "spec": str(spec_path),
                "trace_spec": str(trace_spec_path),
                "trace_cfg": str(trace_cfg_path),
                "trace": str(trace_path),
                "verdict": "TIMEOUT",
                "error": f"TLC timed out after {args.timeout}s",
                "trace_length": len(events),
                "action_counts": action_counts,
                "expected_actions": expected_actions,
                "missing_actions": [],
                "mismatch_step": None,
                "loop_back_state": 0,
                "tlc_stdout": _decode_stream(exc.stdout),
                "tlc_stderr": _decode_stream(exc.stderr),
            }
            _write_json(args.out_json, report)
            return 1
        except FileNotFoundError as exc:
            report = {
                "mode": "validate-trace",
                "spec": str(spec_path),
                "trace_spec": str(trace_spec_path),
                "trace_cfg": str(trace_cfg_path),
                "trace": str(trace_path),
                "verdict": "ERROR",
                "error": f"java runtime not found: {exc}",
                "trace_length": len(events),
                "action_counts": action_counts,
                "expected_actions": expected_actions,
                "missing_actions": [],
                "mismatch_step": None,
                "loop_back_state": 0,
            }
            _write_json(args.out_json, report)
            return 1

        parsed = parse_tlc_output(proc.stdout, proc.stderr)

        if proc.returncode == 0 and parsed["completed_ok"] and not parsed["has_violation"]:
            verdict = "PASS"
            exit_code = 0
            mismatch_step = None
        elif parsed["has_violation"] or parsed["counterexample"] or "Deadlock" in proc.stdout:
            verdict = "TRACE_MISMATCH"
            exit_code = 2
            mismatch_step = None
            if parsed["counterexample"]:
                last_vars = parsed["counterexample"][-1].get("vars", {})
                if "specularPc" in last_vars:
                    try:
                        mismatch_step = int(last_vars["specularPc"]) + 1
                    except ValueError:
                        mismatch_step = None
        else:
            verdict = "ERROR"
            exit_code = 1
            mismatch_step = None

        report = {
            "mode": "validate-trace",
            "spec": str(spec_path),
            "trace_spec": str(trace_spec_path),
            "trace_cfg": str(trace_cfg_path),
            "trace": str(trace_path),
            "verdict": verdict,
            "trace_length": len(events),
            "action_counts": action_counts,
            "expected_actions": expected_actions,
            "missing_actions": [],
            "mismatch_step": mismatch_step,
            "states_generated": parsed["states_generated"],
            "distinct_states": parsed["distinct_states"],
            "violated_invariant": parsed["violated_invariant"],
            "loop_back_state": parsed["loop_back_state"],
            "counterexample": parsed["counterexample"],
            "tlc_exit_code": proc.returncode,
            "tlc_stdout": proc.stdout,
            "tlc_stderr": proc.stderr,
        }
        _write_json(args.out_json, report)
        return exit_code


def _normalize_tla_val(raw: str, as_i64: bool) -> str:
    t = str(raw).strip()
    if t == "TRUE":
        return "1" if as_i64 else "true"
    if t == "FALSE":
        return "0" if as_i64 else "false"
    return t


def _substitute_placeholders(
    tmpl: str,
    cur_step: dict[str, Any],
    prev_step: dict[str, Any] | None,
    violated_invariant: str,
) -> str:
    cur_vars = cur_step.get("vars", {})
    prev_vars = prev_step.get("vars", {}) if prev_step else {}

    def _repl(m: re.Match[str]) -> str:
        token = m.group(1).strip()
        as_i64 = False
        if token.endswith(":i64"):
            as_i64 = True
            token = token[:-4].strip()
        if token == "step":
            return str(cur_step.get("state_num", 0))
        if token == "violated_invariant":
            return violated_invariant
        if token.startswith("prev."):
            key = token[5:]
            if key in prev_vars:
                return _normalize_tla_val(prev_vars[key], as_i64)
            return m.group(0)
        if token in cur_vars:
            return _normalize_tla_val(cur_vars[token], as_i64)
        return m.group(0)

    return re.sub(r"\{\{([^{}]+)\}\}", _repl, tmpl)


def _has_balanced_sexpr_parens(src: str) -> bool:
    depth = 0
    in_string = False
    in_comment = False
    escaped = False
    for ch in src:
        if in_comment:
            if ch == "\n":
                in_comment = False
            continue
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == ";":
            in_comment = True
        elif ch == '"':
            in_string = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return (not in_string) and depth == 0


def _indent_block(text: str, prefix: str) -> str:
    t = text.strip()
    if not t:
        return ""
    return "\n".join(f"{prefix}{ln}" for ln in t.splitlines()) + "\n"


def _has_newline(s: str) -> bool:
    return "\n" in s or "\r" in s


def _has_quote_or_newline(s: str) -> bool:
    return _has_newline(s) or '"' in s


def run_emit_telos_replay_mode(args: argparse.Namespace) -> int:
    report_path = Path(args.report).resolve()
    binding_path = Path(args.binding).resolve()
    out_path = Path(args.out).resolve()

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        binding = json.loads(binding_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"error: failed to load report/binding JSON: {exc}\n")
        return 1

    if not isinstance(report, dict):
        sys.stderr.write("error: report JSON root must be a JSON object\n")
        return 1
    if not isinstance(binding, dict):
        sys.stderr.write("error: binding JSON root must be a JSON object\n")
        return 1

    steps = report.get("counterexample", [])
    if not isinstance(steps, list) or not steps:
        sys.stderr.write("error: report JSON must contain a non-empty 'counterexample' list\n")
        return 1
    for idx, st in enumerate(steps):
        if not isinstance(st, dict):
            sys.stderr.write(f"error: report.counterexample[{idx}] must be a JSON object\n")
            return 1
        st_vars = st.get("vars", {})
        if not isinstance(st_vars, dict):
            sys.stderr.write(f"error: report.counterexample[{idx}].vars must be a JSON object\n")
            return 1
        act_raw = st.get("action", "")
        if not isinstance(act_raw, str) or _has_newline(act_raw):
            sys.stderr.write(
                f"error: report.counterexample[{idx}].action must be a single-line string\n"
            )
            return 1

    raw_violated = report.get("violated_invariant", "")
    if raw_violated is None:
        raw_violated = ""
    if not isinstance(raw_violated, str):
        sys.stderr.write("error: report.violated_invariant must be a string\n")
        return 1
    violated_inv = raw_violated
    if _has_quote_or_newline(violated_inv):
        sys.stderr.write("error: report.violated_invariant must not contain quotes or newlines\n")
        return 1

    raw_mod_name = binding.get("module_name")
    if not isinstance(raw_mod_name, str) or not raw_mod_name.strip():
        sys.stderr.write("error: binding.module_name must be a non-empty string\n")
        return 1
    module_name = raw_mod_name.strip()
    if _has_quote_or_newline(module_name) or "\\" in module_name:
        sys.stderr.write(
            "error: binding.module_name must not contain quotes, backslashes, or newlines\n"
        )
        return 1

    raw_rules = binding.get("action_rules", [])
    rule_map: dict[str, str] = {}
    if isinstance(raw_rules, dict):
        for k, v in raw_rules.items():
            if not isinstance(k, str) or not k or not isinstance(v, str):
                sys.stderr.write(
                    "error: binding.action_rules object must map non-empty string action names to string templates\n"
                )
                return 1
            rule_map[k] = v
    elif isinstance(raw_rules, list):
        for idx, r in enumerate(raw_rules):
            if not isinstance(r, dict):
                sys.stderr.write(f"error: binding.action_rules[{idx}] must be a JSON object\n")
                return 1
            act_name = r.get("action_name")
            tmpl = r.get("telos_expr_template")
            if not isinstance(act_name, str) or not act_name or not isinstance(tmpl, str):
                sys.stderr.write(
                    f"error: binding.action_rules[{idx}] requires string 'action_name' and 'telos_expr_template'\n"
                )
                return 1
            rule_map[act_name] = tmpl
    else:
        sys.stderr.write("error: binding.action_rules must be a list or object\n")
        return 1

    for field in ("effects", "target_module_import", "state_init_telos", "invariant_check_telos"):
        val = binding.get(field)
        if val is not None and not isinstance(val, str):
            sys.stderr.write(f"error: binding.{field} must be a string\n")
            return 1

    effects = (binding.get("effects") or "pure").strip() or "pure"
    if _has_quote_or_newline(effects) or "(" in effects or ")" in effects:
        sys.stderr.write(
            "error: binding.effects must not contain quotes, newlines, or parentheses\n"
        )
        return 1

    target_imp = (binding.get("target_module_import") or "").strip()
    rendered_import = ""
    if target_imp:
        if target_imp.startswith("(import "):
            if _has_newline(target_imp):
                sys.stderr.write("error: binding.target_module_import must not contain newlines\n")
                return 1
            rendered_import = f"  {target_imp}\n\n"
        else:
            if _has_quote_or_newline(target_imp) or "\\" in target_imp:
                sys.stderr.write(
                    "error: binding.target_module_import must not contain quotes, backslashes, or newlines\n"
                )
                return 1
            if ":" in target_imp:
                m, a = (x.strip() for x in target_imp.split(":", 1))
                if not m or not a:
                    sys.stderr.write(
                        "error: binding.target_module_import 'module:alias' must have non-empty module and alias\n"
                    )
                    return 1
                rendered_import = f'  (import "{m}" (as "{a}"))\n\n'
            else:
                rendered_import = f'  (import "{target_imp}" (as "{target_imp}"))\n\n'

    state_init = binding.get("state_init_telos") or ""
    inv_check = binding.get("invariant_check_telos") or ""

    out_parts = [
        f'(module "{module_name}"\n',
        "  (ir_version 7)\n\n",
        "  ; Specular TLC counterexample replay module\n",
    ]
    if violated_inv:
        out_parts.append(f"  ; Violated invariant: {violated_inv}\n")
    out_parts.append(f"  ; States: {len(steps)}\n")
    if rendered_import:
        out_parts.append(rendered_import)

    out_parts.extend(
        [
            '  (fn "fn:replay_counterexample"\n',
            '    (name "replay_counterexample")\n',
            "    (export_c false)\n",
            "    (vis private)\n",
            "    (params)\n",
            "    (ret i32)\n",
            f"    (effects {effects})\n",
            "    (body\n",
        ]
    )

    init_step = steps[0]
    if state_init.strip():
        out_parts.append(
            f"      ; State {init_step.get('state_num', 1)}: {init_step.get('action', 'Init')}\n"
        )
        out_parts.append(
            _indent_block(_substitute_placeholders(state_init, init_step, None, violated_inv), "      ")
        )

    if init_step.get("action") in rule_map:
        out_parts.append(
            _indent_block(
                _substitute_placeholders(rule_map[init_step["action"]], init_step, None, violated_inv),
                "      ",
            )
        )

    if len(steps) == 1 and inv_check.strip():
        out_parts.append(
            _indent_block(_substitute_placeholders(inv_check, init_step, None, violated_inv), "      ")
        )

    for i in range(1, len(steps)):
        step = steps[i]
        prev = steps[i - 1]
        act = str(step.get("action", ""))
        if act == "Stuttering":
            out_parts.append(f"      ; State {step.get('state_num', i + 1)}: Stuttering\n")
            continue
        if act not in rule_map:
            sys.stderr.write(
                f"error: missing action_rules entry for counterexample action '{act}' at State {step.get('state_num', i + 1)}\n"
            )
            return 1
        out_parts.append(f"      ; State {step.get('state_num', i + 1)}: {act}\n")
        out_parts.append(
            _indent_block(_substitute_placeholders(rule_map[act], step, prev, violated_inv), "      ")
        )
        if inv_check.strip():
            out_parts.append(
                _indent_block(_substitute_placeholders(inv_check, step, prev, violated_inv), "      ")
            )

    out_parts.extend(
        [
            "      (ret (i32 0))))\n\n",
            '  (test "test:replay_counterexample"\n',
            '    (target "fn:replay_counterexample")\n',
            "    (args)\n",
            "    (expect (i32 0)))\n",
            ")\n",
        ]
    )

    rendered = "".join(out_parts)
    if "{{" in rendered or "}}" in rendered:
        sys.stderr.write("error: unresolved '{{...}}' placeholder remained in generated Telos replay module\n")
        return 1
    if not _has_balanced_sexpr_parens(rendered):
        sys.stderr.write("error: generated Telos replay module has unbalanced S-expression parentheses\n")
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Specular Dual-Loop Verification Runner")
    p.add_argument(
        "--mode",
        required=True,
        choices=("check", "validate-trace", "emit-telos-replay"),
        help="Execution mode",
    )
    p.add_argument("--spec", help="Path to <Name>.tla")
    p.add_argument("--cfg", help="Path to <Name>.cfg (mode=check)")
    p.add_argument("--trace-spec", help="Path to <Name>Trace.tla (mode=validate-trace)")
    p.add_argument("--trace-cfg", help="Path to <Name>Trace.cfg (mode=validate-trace)")
    p.add_argument("--trace", help="Path to NDJSON trace file (mode=validate-trace)")
    p.add_argument(
        "--expected-actions",
        default="",
        help="Comma-separated action names required for anti-vacuity coverage (mode=validate-trace)",
    )
    p.add_argument("--tla2tools", default=str(DEFAULT_TLA2TOOLS), help="Path to tla2tools.jar")
    p.add_argument("--workers", type=int, default=2, help="TLC worker threads")
    p.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="TLC execution timeout in seconds (default: 300)",
    )
    p.add_argument("--out-json", default=None, help="Output JSON report file path")
    p.add_argument("--report", help="Input TLC check report JSON (mode=emit-telos-replay)")
    p.add_argument("--binding", help="Input Telos replay binding JSON (mode=emit-telos-replay)")
    p.add_argument("--out", help="Output .telos file path (mode=emit-telos-replay)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be a positive integer")
    if args.mode == "check":
        if not args.spec or not args.cfg:
            parser.error("--mode check requires --spec and --cfg")
        return run_check_mode(args)
    if args.mode == "validate-trace":
        if not args.spec or not args.trace_spec or not args.trace_cfg or not args.trace:
            parser.error("--mode validate-trace requires --spec, --trace-spec, --trace-cfg, and --trace")
        return run_validate_trace_mode(args)
    if args.mode == "emit-telos-replay":
        if not args.report or not args.binding or not args.out:
            parser.error("--mode emit-telos-replay requires --report, --binding, and --out")
        return run_emit_telos_replay_mode(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
