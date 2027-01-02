#!/usr/bin/env python3
"""Fast self-contained CLI & schema regression tests for tools/specular/verify_stack.py."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr
from pathlib import Path

DENDRON_ROOT = Path(__file__).resolve().parent.parent
VERIFY_STACK = DENDRON_ROOT / "tools" / "specular" / "verify_stack.py"

REQUIRED_SUMMARY_KEYS = {
    "repos_scanned",
    "vertical_workspaces",
    "vertical_ok",
    "total_vcs_passed",
    "total_vcs_failed",
    "total_telos_tests_passed",
    "total_telos_tests_failed",
    "horizontal_protocols",
    "horizontal_ok",
    "protocols_with_trace_spec",
    "total_states_generated",
    "total_distinct_states",
}


def _make_fake_telos(
    path: Path,
    fail_verify: bool = False,
    fail_test: bool = False,
    explain_json: dict | None = None,
    fail_explain: bool = False,
    module_reports: dict | None = None,
    emit_smt2_files: dict[str, str] | None = None,
) -> None:
    verify_payload = {
        "ok": not fail_verify,
        "vc_checks_passed": 42,
        "loops_proved": 3,
        "slice_bounds_proved": 7,
        "ordered_module_names": list(module_reports.keys()) if module_reports else ["mod_a", "mod_b"],
        "report": {
            "vc_checks_passed": 42,
            "vc_checks_failed": 2 if fail_verify else 0,
            "loops_proved": 3,
            "slice_bounds_proved": 7,
        },
        "module_reports": module_reports
        if module_reports is not None
        else {
            "mod_a": {"ok": not fail_verify, "tier": "verified_safe", "protocol": ""},
            "mod_b": {"ok": not fail_verify, "tier": "verified_safe", "protocol": ""},
        },
        "diagnostics": [{"msg": "boom"}] if fail_verify else [],
    }
    verify_json = json.dumps(verify_payload)
    verify_rc = 1 if fail_verify else 0
    test_lines = (
        "PASS test:one\nFAIL test:two\nws test: 1/2 passed\n"
        if fail_test
        else "PASS test:one\nPASS test:two\nws test: 2/2 passed\n"
    )
    test_rc = 1 if fail_test else 0
    explain_payload_str = (
        json.dumps(explain_json)
        if explain_json is not None
        else json.dumps(
            {
                "ok": True,
                "workspace_or_module": "",
                "error": "",
                "functions": [
                    {
                        "module_name": "mod_a",
                        "tier": "verified_safe",
                        "fn_id": "fn:a",
                        "fn_name": "a",
                        "strength": "strong",
                        "tcb_assumptions": [],
                    }
                ],
            }
        )
    )
    explain_rc = 1 if fail_explain else 0
    emit_files_repr = repr(emit_smt2_files if emit_smt2_files is not None else {})

    script = f"""#!{sys.executable}
import pathlib, sys
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "verify":
    if "--emit-smt2" in sys.argv:
        idx = sys.argv.index("--emit-smt2")
        out_dir = pathlib.Path(sys.argv[idx + 1])
        out_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in {emit_files_repr}.items():
            (out_dir / fname).write_text(content, encoding="utf-8")
    print({verify_json!r})
    raise SystemExit({verify_rc})
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "test":
    sys.stdout.write({test_lines!r})
    raise SystemExit({test_rc})
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "explain":
    if {fail_explain!r}:
        sys.stderr.write("explain failed\\n")
        sys.stdout.write("not valid json\\n")
        raise SystemExit({explain_rc})
    print({explain_payload_str!r})
    raise SystemExit(0)
sys.stderr.write("unexpected args\\n")
raise SystemExit(2)
"""
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _assert_schema(report: dict) -> None:
    assert report.get("schema_version") == 1, f"bad schema_version: {report.get('schema_version')}"
    assert isinstance(report.get("generated_at"), str) and report["generated_at"].endswith("Z")
    assert isinstance(report.get("root"), str) and report["root"]
    assert isinstance(report.get("all_ok"), bool)
    summary = report.get("summary")
    assert isinstance(summary, dict), "missing summary object"
    missing = REQUIRED_SUMMARY_KEYS - set(summary.keys())
    assert not missing, f"missing summary keys: {missing}"
    assert isinstance(report.get("repos"), list)


def test_discovery_inventory_and_fake_vertical() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_test_") as tmp:
        root = Path(tmp)

        # repo_zeta: has both telos workspace and 1 protocol WITH trace spec + TraceData + orphan .tla
        zeta = root / "repo_zeta"
        (zeta / "telos").mkdir(parents=True)
        (zeta / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        (zeta / "specs" / "tla").mkdir(parents=True)
        for fname in (
            "Alpha.tla",
            "Alpha.cfg",
            "AlphaTrace.tla",
            "AlphaTrace.cfg",
            "AlphaTraceData.tla",
            "Orphan.tla",
        ):
            (zeta / "specs" / "tla" / fname).write_text("---- MODULE X ----\n====\n", encoding="utf-8")

        # repo_alpha: has 1 protocol WITHOUT trace spec (verifies deterministic alphabetical sorting)
        alpha = root / "repo_alpha"
        (alpha / "specs" / "tla").mkdir(parents=True)
        (alpha / "specs" / "tla" / "Beta.tla").write_text("---- MODULE B ----\n====\n", encoding="utf-8")
        (alpha / "specs" / "tla" / "Beta.cfg").write_text("SPECIFICATION Spec\n", encoding="utf-8")

        # repo_ignored: neither telos nor specs/tla
        (root / "repo_ignored").mkdir()

        fake_telos = root / "fake_telos.py"
        _make_fake_telos(fake_telos, fail_verify=False, fail_test=False)

        out_json = root / "out" / "report.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--skip-tlc",
                "--out",
                str(out_json),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, f"expected rc=0, got {proc.returncode}: {proc.stderr}\n{proc.stdout}"
        assert out_json.is_file(), "expected --out report file to exist"

        report_stdout = json.loads(proc.stdout)
        report_file = json.loads(out_json.read_text(encoding="utf-8"))
        assert report_stdout == report_file, "stdout JSON and --out file must match"
        _assert_schema(report_stdout)

        assert report_stdout["all_ok"] is True
        repo_names = [r["name"] for r in report_stdout["repos"]]
        assert repo_names == ["repo_alpha", "repo_zeta"], f"unexpected repo order: {repo_names}"

        s = report_stdout["summary"]
        assert s["repos_scanned"] == 2
        assert s["vertical_workspaces"] == 1
        assert s["vertical_ok"] == 1
        assert s["total_vcs_passed"] == 42
        assert s["total_vcs_failed"] == 0
        assert s["total_telos_tests_passed"] == 2
        assert s["total_telos_tests_failed"] == 0
        assert s["horizontal_protocols"] == 2
        assert s["horizontal_ok"] == 0  # skipped via --skip-tlc
        assert s["protocols_with_trace_spec"] == 1

        zeta_rep = report_stdout["repos"][1]
        assert zeta_rep["vertical"]["verify"]["module_count"] == 2
        assert zeta_rep["vertical"]["verify"]["loops_proved"] == 3
        assert zeta_rep["vertical"]["verify"]["slice_bounds_proved"] == 7
        assert len(zeta_rep["horizontal"]["protocols"]) == 1
        assert zeta_rep["horizontal"]["protocols"][0]["name"] == "Alpha"
        assert zeta_rep["horizontal"]["protocols"][0]["has_trace_spec"] is True

        alpha_rep = report_stdout["repos"][0]
        assert alpha_rep["horizontal"]["protocols"][0]["name"] == "Beta"
        assert alpha_rep["horizontal"]["protocols"][0]["has_trace_spec"] is False

        # Failing vertical test must exit 1 and set all_ok=False
        fake_telos_fail = root / "fake_telos_fail.py"
        _make_fake_telos(fake_telos_fail, fail_verify=True, fail_test=True)
        proc_fail = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--repos",
                "repo_zeta",
                "--telos-bin",
                str(fake_telos_fail),
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_fail.returncode == 1, f"expected rc=1 on failure, got {proc_fail.returncode}"
        rep_fail = json.loads(proc_fail.stdout)
        _assert_schema(rep_fail)
        assert rep_fail["all_ok"] is False
        assert rep_fail["summary"]["total_vcs_failed"] == 2
        assert rep_fail["summary"]["total_telos_tests_failed"] == 1

        # Missing repo via --repos must exit 1 and set all_ok=False
        proc_missing = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--repos",
                "nonexistent_repo",
                "--skip-tlc",
                "--skip-vertical",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_missing.returncode == 1
        rep_missing = json.loads(proc_missing.stdout)
        _assert_schema(rep_missing)
        assert rep_missing["all_ok"] is False
        assert rep_missing["repos"][0]["error"]


def test_real_dendron_vertical_if_available(telos_bin: str | None) -> None:
    if not telos_bin or not Path(telos_bin).is_file():
        return
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_STACK),
            "--root",
            str(DENDRON_ROOT.parent),
            "--repos",
            DENDRON_ROOT.name,
            "--telos-bin",
            telos_bin,
            "--skip-tlc",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, f"real dendron check failed: {proc.stderr}\n{proc.stdout}"
    rep = json.loads(proc.stdout)
    _assert_schema(rep)
    assert rep["all_ok"] is True
    assert rep["summary"]["vertical_ok"] == 1
    assert rep["summary"]["total_vcs_passed"] > 0
    assert rep["summary"]["total_telos_tests_passed"] > 0


def _load_verify_stack_module():
    spec = importlib.util.spec_from_file_location("verify_stack_mod", VERIFY_STACK)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_security_and_edge_cases() -> None:
    mod = _load_verify_stack_module()

    with tempfile.TemporaryDirectory(prefix="verify_stack_sec_") as tmp:
        base = Path(tmp)
        root = base / "workspace_root"
        outside = base / "outside_secret"
        root.mkdir()
        (outside / "specs" / "tla").mkdir(parents=True)
        (outside / "specs" / "tla" / "Leak.tla").write_text("---- MODULE Leak ----\n====\n", encoding="utf-8")
        (outside / "specs" / "tla" / "Leak.cfg").write_text("SPECIFICATION Spec\n", encoding="utf-8")

        # 1. Nonexistent --root must return non-zero exit code (not vacuous all_ok=True)
        nonexistent_root = base / "does_not_exist"
        proc_bad_root = subprocess.run(
            [sys.executable, str(VERIFY_STACK), "--root", str(nonexistent_root), "--skip-tlc"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_bad_root.returncode != 0, "nonexistent --root must fail"
        assert "does not exist" in proc_bad_root.stderr

        # 2. --repos path traversal & separator rejection: ../escape, a/b, a\b
        for bad_repos in ("../escape", "a/b", "a\\b", "..", ".", " , "):
            proc_bad = subprocess.run(
                [sys.executable, str(VERIFY_STACK), "--root", str(root), "--repos", bad_repos, "--skip-tlc"],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            assert proc_bad.returncode != 0, f"expected rejection for --repos {bad_repos!r}"

        # 3. --repos with null byte rejected (tested in-process since execve forbids NUL in argv)
        err_buf = io.StringIO()
        try:
            with redirect_stderr(err_buf):
                mod.main(["--root", str(root), "--repos", "repo\x00evil", "--skip-tlc"])
            raise AssertionError("expected SystemExit for null byte in --repos")
        except SystemExit as exc:
            assert exc.code != 0, f"expected non-zero SystemExit, got {exc.code}"
        assert "null" in err_buf.getvalue().lower()

        # 4. Symlink escape out of --root (repo symlink) and out of repo (specs/tla file symlinks)
        escaped_repo_link = root / "escaped_repo"
        escaped_repo_link.symlink_to(outside, target_is_directory=True)

        good_repo = root / "good_repo"
        (good_repo / "specs" / "tla").mkdir(parents=True)
        (good_repo / "specs" / "tla" / "Safe.tla").write_text("---- MODULE Safe ----\n====\n", encoding="utf-8")
        (good_repo / "specs" / "tla" / "Safe.cfg").write_text("SPECIFICATION Spec\n", encoding="utf-8")
        # Symlinked spec/cfg pointing outside good_repo must be ignored
        (good_repo / "specs" / "tla" / "Escaped.tla").symlink_to(outside / "specs" / "tla" / "Leak.tla")
        (good_repo / "specs" / "tla" / "Escaped.cfg").symlink_to(outside / "specs" / "tla" / "Leak.cfg")

        # Auto-discovery must skip escaped_repo and ignore Escaped.tla/cfg inside good_repo
        proc_auto = subprocess.run(
            [sys.executable, str(VERIFY_STACK), "--root", str(root), "--skip-tlc", "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_auto.returncode == 0, f"auto-discovery failed: {proc_auto.stderr}"
        rep_auto = json.loads(proc_auto.stdout)
        _assert_schema(rep_auto)
        assert [r["name"] for r in rep_auto["repos"]] == ["good_repo"]
        protos = rep_auto["repos"][0]["horizontal"]["protocols"]
        assert [p["name"] for p in protos] == ["Safe"], f"escaped protocol leaked: {protos}"

        # Explicit --repos escaped_repo must fail with exit code 1 and all_ok=False
        proc_esc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--repos",
                "escaped_repo",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_esc.returncode == 1
        rep_esc = json.loads(proc_esc.stdout)
        assert rep_esc["all_ok"] is False
        assert "outside --root" in rep_esc["repos"][0]["error"]

        # 5. Human-readable (non-JSON) summary formatting
        proc_human = subprocess.run(
            [sys.executable, str(VERIFY_STACK), "--root", str(root), "--repos", "good_repo", "--skip-tlc"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_human.returncode == 0
        assert "Specular Stack Verification" in proc_human.stdout
        assert "[PASS] good_repo" in proc_human.stdout
        assert "horizontal [SKIPPED]: Safe (no-trace)" in proc_human.stdout
        assert "Summary:" in proc_human.stdout and "all_ok=True" in proc_human.stdout

        # 6. Resilient JSON parsing with leading non-JSON '{...}' logs + error string capping
        parsed_noisy = mod._parse_json_from_stdout(
            "[INFO] init {not: valid json}\n{\"ok\": true, \"vc_checks_passed\": 7}\ntrailing log\n"
        )
        assert parsed_noisy["ok"] is True and parsed_noisy["vc_checks_passed"] == 7

        noisy_repo = root / "noisy_repo"
        (noisy_repo / "telos").mkdir(parents=True)
        (noisy_repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        noisy_telos = base / "noisy_telos.py"
        noisy_telos.write_text(
            f"""#!{sys.executable}
import sys
if len(sys.argv) >= 3 and sys.argv[2] == "verify":
    sys.stderr.write("E" * 5000 + "\\n")
    sys.stdout.write("not json at all\\n")
    raise SystemExit(1)
sys.stderr.write("F" * 5000 + "\\n")
raise SystemExit(1)
""",
            encoding="utf-8",
        )
        noisy_telos.chmod(noisy_telos.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        proc_cap = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--repos",
                "noisy_repo",
                "--telos-bin",
                str(noisy_telos),
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_cap.returncode == 1
        rep_cap = json.loads(proc_cap.stdout)
        v_err = rep_cap["repos"][0]["vertical"]["verify"]["error"]
        t_err = rep_cap["repos"][0]["vertical"]["test"]["error"]
        assert 0 < len(v_err) <= 2000 and v_err.endswith("...")
        assert 0 < len(t_err) <= 2000 and t_err.endswith("...")


def test_with_explain_and_tcb() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_explain_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        outside = base / "outside"
        outside.mkdir()
        (outside / "secret.telos").write_text("; secret\n" * 50, encoding="utf-8")

        repo = root / "repo_exp"
        (repo / "telos" / "modules").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        # 7 + 5 = 12 exact telos LOC (escaped symlink MUST NOT be counted!)
        (repo / "telos" / "modules" / "m1.telos").write_text("line\n" * 7, encoding="utf-8")
        (repo / "telos" / "modules" / "m2.telos").write_text("line\n" * 5, encoding="utf-8")
        (repo / "telos" / "modules" / "escaped.telos").symlink_to(outside / "secret.telos")

        explain_payload = {
            "ok": True,
            "workspace_or_module": str(repo / "telos"),
            "error": "",
            "functions": [
                {
                    "module_name": "mod_kern",
                    "tier": "proven_kernel",
                    "fn_id": "fn:f1",
                    "fn_name": "f1",
                    "strength": "strong",
                    "tcb_assumptions": [
                        {"kind": "extern", "symbol": "ext:c1", "c_name": "c_contracted", "has_contract": True}
                    ],
                },
                {
                    "module_name": "mod_safe",
                    "tier": "verified_safe",
                    "fn_id": "fn:f2",
                    "fn_name": "f2",
                    "strength": "partial",
                    "tcb_assumptions": [
                        {"kind": "extern", "symbol": "ext:c1", "c_name": "c_contracted", "has_contract": True},
                        {"kind": "extern", "symbol": "ext:u2", "c_name": "z_ext", "has_contract": False},
                    ],
                },
                {
                    "module_name": "mod_safe",
                    "tier": "verified_safe",
                    "fn_id": "fn:f3",
                    "fn_name": "f3",
                    "strength": "unconstrained",
                    "tcb_assumptions": [
                        {"kind": "extern", "symbol": "ext:u1", "c_name": "a_ext", "has_contract": False},
                        {"kind": "extern", "symbol": "ext:u2", "c_name": "z_ext", "has_contract": False},
                    ],
                },
                {
                    "module_name": "mod_safe",
                    "tier": "verified_safe",
                    "fn_id": "fn:f4",
                    "fn_name": "f4",
                    "strength": "tautological",
                    "tcb_assumptions": [],
                },
                {
                    "module_name": "mod_safe",
                    "tier": "verified_safe",
                    "fn_id": "fn:f5",
                    "fn_name": "f5",
                    "strength": "vacuous",
                    "tcb_assumptions": [],
                },
            ],
        }
        fake_telos = base / "fake_telos_explain.py"
        _make_fake_telos(
            fake_telos,
            explain_json=explain_payload,
            module_reports={
                "mod_kern": {"ok": True, "tier": "proven_kernel", "protocol": ""},
                "mod_safe": {"ok": True, "tier": "verified_safe", "protocol": ""},
            },
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--with-explain",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, f"expected rc=0, got {proc.returncode}: {proc.stderr}\n{proc.stdout}"
        rep = json.loads(proc.stdout)
        _assert_schema(rep)
        assert rep["all_ok"] is True

        exp = rep["repos"][0]["explain"]
        assert exp["ok"] is True
        assert exp["telos_loc"] == 12, f"unexpected telos_loc: {exp['telos_loc']}"
        assert exp["functions"] == 5
        assert exp["strong"] == 1
        assert exp["partial"] == 1
        assert exp["unconstrained"] == 1
        assert exp["vacuous"] == 2  # tautological folded into vacuous
        assert exp["strong_pct"] == 20.0
        assert exp["tcb_contracted"] == 1
        assert exp["tcb_uncontracted"] == 2
        assert exp["uncontracted_extern_names"] == ["a_ext", "z_ext"]
        assert exp["proven_modules"] == ["mod_kern"]

        es = rep["explain_summary"]
        assert es["ok"] is True
        assert es["workspaces"] == 1
        assert es["telos_loc"] == 12
        assert es["functions"] == 5
        assert es["strong"] == 1
        assert es["partial"] == 1
        assert es["unconstrained"] == 1
        assert es["vacuous"] == 2
        assert es["strong_pct"] == 20.0
        assert es["tcb_contracted"] == 1
        assert es["tcb_uncontracted"] == 2
        assert es["tiers"]["proven_kernel"] == 1
        assert es["tiers"]["verified_safe"] == 1
        assert es["proven_modules"] == ["repo_exp/mod_kern"]

        # Failing explain must fail closed
        fake_telos_bad = base / "fake_telos_bad_explain.py"
        _make_fake_telos(fake_telos_bad, fail_explain=True)
        proc_bad = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos_bad),
                "--with-explain",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_bad.returncode == 1, f"expected rc=1 on explain failure, got {proc_bad.returncode}"
        rep_bad = json.loads(proc_bad.stdout)
        assert rep_bad["all_ok"] is False
        assert rep_bad["repos"][0]["explain"]["ok"] is False
        assert rep_bad["explain_summary"]["ok"] is False


def test_dual_solver_positive_and_negative(telos_bin: str | None) -> None:
    cvc5_cached = DENDRON_ROOT / "tools" / "specular" / "cache" / "cvc5"

    with tempfile.TemporaryDirectory(prefix="verify_stack_ds_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        repo = root / "mini_repo"
        (repo / "telos" / "modules").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workspace_name": "mini_ws",
                    "default_format": "sexpr",
                    "modules": [{"name": "mini_kernel", "path": "modules/mini_kernel.telos"}],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (repo / "telos" / "modules" / "mini_kernel.telos").write_text(
            """(module "mini_kernel"
  (ir_version 10)
  (tier proven_kernel)

  (fn "fn:mini_inc"
    (name "mini_inc")
    (export_c true)
    (vis public)
    (params (x i32))
    (ret i32)
    (effects)
    (requires (and (gte (var x) (i32 0)) (lt (var x) (i32 100))))
    (ensures (eq (var result) (add (var x) (i32 1))))
    (body
      (ret (add (var x) (i32 1)))))

  (test "test:mini_inc_basic"
    (target "fn:mini_inc")
    (args (i32 41))
    (expect (i32 42))))
""",
            encoding="utf-8",
        )

        # 1. Missing --cvc5-bin must fail closed
        fake_telos = base / "fake_telos_ds.py"
        _make_fake_telos(
            fake_telos,
            module_reports={"mini_kernel": {"ok": True, "tier": "proven_kernel", "protocol": ""}},
            emit_smt2_files={
                "mini_kernel__mini_inc__vc0.smt2": "(set-logic ALL)\n(assert false)\n(check-sat)\n"
            },
        )
        proc_missing = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--dual-solver",
                "--cvc5-bin",
                str(base / "no_such_cvc5"),
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_missing.returncode == 1, "missing cvc5 must fail closed"
        rep_missing = json.loads(proc_missing.stdout)
        assert rep_missing["all_ok"] is False
        assert rep_missing["dual_solver_summary"]["enabled"] is True
        assert rep_missing["dual_solver_summary"]["ok"] is False

        # 2. Poisoned cvc5 returning `sat` must fail closed
        poison_cvc5 = base / "poison_cvc5.py"
        poison_cvc5.write_text(
            f"""#!{sys.executable}
import sys
if "--version" in sys.argv:
    print("poison-cvc5 0.0.1")
    raise SystemExit(0)
print("sat")
raise SystemExit(0)
""",
            encoding="utf-8",
        )
        poison_cvc5.chmod(poison_cvc5.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        proc_poison = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--dual-solver",
                "--cvc5-bin",
                str(poison_cvc5),
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_poison.returncode == 1, "poisoned cvc5 must fail closed"
        rep_poison = json.loads(proc_poison.stdout)
        assert rep_poison["all_ok"] is False
        assert rep_poison["repos"][0]["dual_solver"]["ok"] is False
        assert rep_poison["dual_solver_summary"]["ok"] is False
        assert rep_poison["dual_solver_summary"]["disagreements_count"] >= 1

        # 3. 0 exported VCs for a proven_kernel module must fail closed
        fake_telos_empty = base / "fake_telos_empty_smt2.py"
        _make_fake_telos(
            fake_telos_empty,
            module_reports={"mini_kernel": {"ok": True, "tier": "proven_kernel", "protocol": ""}},
            emit_smt2_files={},
        )
        good_fake_cvc5 = base / "good_fake_cvc5.py"
        good_fake_cvc5.write_text(
            f"""#!{sys.executable}
import sys
if "--version" in sys.argv:
    print("fake-cvc5 1.0")
    raise SystemExit(0)
print("unsat")
raise SystemExit(0)
""",
            encoding="utf-8",
        )
        good_fake_cvc5.chmod(good_fake_cvc5.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        proc_zero = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos_empty),
                "--dual-solver",
                "--cvc5-bin",
                str(good_fake_cvc5),
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_zero.returncode == 1, "0 checked VCs for proven_kernel must fail closed"
        rep_zero = json.loads(proc_zero.stdout)
        assert rep_zero["all_ok"] is False
        assert rep_zero["repos"][0]["dual_solver"]["ok"] is False

        # 4. Positive end-to-end test with real telos + real cvc5 (if both present)
        if telos_bin and Path(telos_bin).is_file() and cvc5_cached.is_file() and os.access(cvc5_cached, os.X_OK):
            proc_real = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_STACK),
                    "--root",
                    str(root),
                    "--telos-bin",
                    telos_bin,
                    "--with-explain",
                    "--dual-solver",
                    "--cvc5-bin",
                    str(cvc5_cached),
                    "--skip-tlc",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            assert proc_real.returncode == 0, f"real dual-solver failed: {proc_real.stderr}\n{proc_real.stdout}"
            rep_real = json.loads(proc_real.stdout)
            _assert_schema(rep_real)
            assert rep_real["all_ok"] is True
            ds = rep_real["repos"][0]["dual_solver"]
            assert ds["enabled"] is True
            assert ds["ok"] is True
            assert ds["modules_checked"] == ["mini_kernel"]
            assert ds["checked"] > 0 and ds["unsat"] == ds["checked"]
            assert ds["disagreements"] == []
            dss = rep_real["dual_solver_summary"]
            assert dss["enabled"] is True
            assert dss["ok"] is True
            assert dss["modules_checked"] == ["mini_repo/mini_kernel"]
            assert dss["checked"] == ds["checked"]
            assert dss["unsat"] == ds["unsat"]
            assert dss["disagreements_count"] == 0


def test_cpp_loc_three_buckets() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_loc_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        outside = base / "outside"
        outside.mkdir()
        (outside / "secret.cpp").write_text("// secret\n" * 100, encoding="utf-8")

        repo = root / "loc_repo"
        (repo / "telos").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")

        # Bucket 3: runtime_trusted_loc (10 + 5 = 15)
        (repo / "src" / "core").mkdir(parents=True)
        (repo / "src" / "core" / "engine.cpp").write_text("// t\n" * 10, encoding="utf-8")
        (repo / "include" / "core").mkdir(parents=True)
        (repo / "include" / "core" / "engine.hpp").write_text("// h\n" * 5, encoding="utf-8")

        # Bucket 2: runtime_frontend_loc (8 + 7 = 15)
        (repo / "src" / "http_routes_api.cpp").write_text("// f\n" * 8, encoding="utf-8")
        (repo / "src" / "plugin").mkdir(parents=True)
        (repo / "src" / "plugin" / "db_plugin.cpp").write_text("// p\n" * 7, encoding="utf-8")

        # Bucket 1: offline_tooling_ui_loc (6 + 4 + 12 = 22)
        (repo / "src" / "cli_main.cpp").write_text("// c\n" * 6, encoding="utf-8")
        (repo / "examples").mkdir(parents=True)
        (repo / "examples" / "demo.cpp").write_text("// d\n" * 4, encoding="utf-8")
        (repo / "src" / "synth").mkdir(parents=True)
        (repo / "src" / "synth" / "synth_z3.cpp").write_text("// s\n" * 12, encoding="utf-8")

        # Excluded dirs + escaping symlink (MUST NOT be counted)
        for ex_dir in ("tests", "test", "build", "build_rel", "third_party", "vendor", ".git"):
            d = repo / ex_dir
            d.mkdir(parents=True)
            (d / "ignored.cpp").write_text("// ignored\n" * 99, encoding="utf-8")
        (repo / "src" / "escaped.cpp").symlink_to(outside / "secret.cpp")

        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--skip-vertical",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, f"expected rc=0: {proc.stderr}\n{proc.stdout}"
        rep = json.loads(proc.stdout)
        _assert_schema(rep)
        loc = rep["repos"][0]["cpp_loc"]
        assert loc["runtime_trusted_loc"] == 15, f"bad trusted: {loc}"
        assert loc["runtime_frontend_loc"] == 15, f"bad frontend: {loc}"
        assert loc["offline_tooling_ui_loc"] == 22, f"bad offline: {loc}"
        assert loc["total_cpp_loc"] == 52
        assert (
            loc["total_cpp_loc"]
            == loc["runtime_trusted_loc"]
            + loc["runtime_frontend_loc"]
            + loc["offline_tooling_ui_loc"]
        )
        cs = rep["cpp_loc_summary"]
        assert cs["runtime_trusted_loc"] == 15
        assert cs["runtime_frontend_loc"] == 15
        assert cs["offline_tooling_ui_loc"] == 22
        assert cs["total_cpp_loc"] == 52


def test_write_assurance_positive_and_negative() -> None:
    mod = _load_verify_stack_module()

    with tempfile.TemporaryDirectory(prefix="verify_stack_assure_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        repo = root / "repo_a"
        (repo / "telos" / "modules").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        (repo / "telos" / "modules" / "mod_a.telos").write_text(";; line\n" * 10, encoding="utf-8")
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "engine.cpp").write_text("// core\n" * 20, encoding="utf-8")

        fake_telos = base / "fake_telos.py"
        _make_fake_telos(fake_telos)

        assurance = base / "ASSURANCE.md"
        original_doc = (
            "# Header Prose\n\nKeep me before.\n\n"
            "<!-- BEGIN:AUTO_ASSURANCE -->\nOLD STALE TABLE\n<!-- END:AUTO_ASSURANCE -->\n\n"
            "## Footer Prose\nKeep me after.\n"
        )
        assurance.write_text(original_doc, encoding="utf-8")

        # 1. Positive write
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--with-explain",
                "--skip-tlc",
                "--write-assurance",
                str(assurance),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, f"expected rc=0: {proc.stderr}\n{proc.stdout}"
        updated = assurance.read_text(encoding="utf-8")
        assert "# Header Prose\n\nKeep me before.\n\n" in updated
        assert "\n\n## Footer Prose\nKeep me after.\n" in updated
        assert "OLD STALE TABLE" not in updated
        assert updated.count("<!-- BEGIN:AUTO_ASSURANCE -->") == 1
        assert updated.count("<!-- END:AUTO_ASSURANCE -->") == 1
        assert "`repo_a/telos`" in updated
        assert "Runtime Trusted LOC" in updated
        assert "| `repo_a` | 20 | 0 | 0 | 20 |" in updated

        # 2. Negative: missing --with-explain
        proc_no_exp = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--skip-tlc",
                "--write-assurance",
                str(assurance),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_no_exp.returncode != 0, "--write-assurance without --with-explain must fail"

        # 3. Negative: --skip-vertical combined with --write-assurance
        proc_skip_v = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--with-explain",
                "--skip-vertical",
                "--skip-tlc",
                "--write-assurance",
                str(assurance),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_skip_v.returncode != 0, "--write-assurance with --skip-vertical must fail"

        # 4. Negative: missing markers, duplicate markers, inverted markers
        bad_cases = {
            "missing.md": "# No markers here\n",
            "dup.md": (
                "<!-- BEGIN:AUTO_ASSURANCE -->\na\n<!-- BEGIN:AUTO_ASSURANCE -->\nb\n<!-- END:AUTO_ASSURANCE -->\n"
            ),
            "inverted.md": "<!-- END:AUTO_ASSURANCE -->\na\n<!-- BEGIN:AUTO_ASSURANCE -->\n",
        }
        for fname, content in bad_cases.items():
            target = base / fname
            target.write_text(content, encoding="utf-8")
            p_bad = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_STACK),
                    "--root",
                    str(root),
                    "--telos-bin",
                    str(fake_telos),
                    "--with-explain",
                    "--skip-tlc",
                    "--write-assurance",
                    str(target),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            assert p_bad.returncode != 0, f"expected rejection for {fname}"
            assert target.read_text(encoding="utf-8") == content, f"{fname} must remain untouched"

        # 5. Negative: symlink target rejected
        sym_target = base / "symlink_assurance.md"
        sym_target.symlink_to(assurance)
        p_sym = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--with-explain",
                "--skip-tlc",
                "--write-assurance",
                str(sym_target),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert p_sym.returncode != 0, "symlink --write-assurance target must be rejected"

        # 6. Negative: NUL byte in --write-assurance
        err_buf = io.StringIO()
        try:
            with redirect_stderr(err_buf):
                mod.main(
                    [
                        "--root",
                        str(root),
                        "--with-explain",
                        "--skip-tlc",
                        "--write-assurance",
                        str(assurance) + "\x00bad",
                    ]
                )
            raise AssertionError("expected SystemExit for NUL byte in --write-assurance")
        except SystemExit as exc:
            assert exc.code != 0


def test_unspecified_vs_verified_safe_tiers(telos_bin: str | None) -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_tiers_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        repo = root / "tier_repo"
        (repo / "telos" / "modules").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workspace_name": "tier_ws",
                    "default_format": "sexpr",
                    "modules": [
                        {"name": "mod_untiered", "path": "modules/mod_untiered.telos"},
                        {"name": "mod_vsafe", "path": "modules/mod_vsafe.telos"},
                    ],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (repo / "telos" / "modules" / "mod_untiered.telos").write_text(
            """(module "mod_untiered"
  (ir_version 10)
  (fn "fn:id0" (name "id0") (export_c true) (vis public)
    (params (x i32)) (ret i32) (effects)
    (body (ret (var x)))))
""",
            encoding="utf-8",
        )
        (repo / "telos" / "modules" / "mod_vsafe.telos").write_text(
            """(module "mod_vsafe"
  (ir_version 10)
  (tier verified_safe)
  (fn "fn:id1" (name "id1") (export_c true) (vis public)
    (params (x i32)) (ret i32) (effects)
    (body (ret (var x)))))
""",
            encoding="utf-8",
        )

        # 1. Fake telos omitting tier must default to "unspecified" (NOT "verified_safe")
        fake_telos = base / "fake_telos_notier.py"
        _make_fake_telos(
            fake_telos,
            module_reports={
                "mod_untiered": {"ok": True},
                "mod_vsafe": {"ok": True, "tier": "verified_safe"},
            },
            explain_json={
                "ok": True,
                "workspace_or_module": str(repo / "telos"),
                "error": "",
                "functions": [
                    {"module_name": "mod_untiered", "fn_id": "fn:id0", "fn_name": "id0", "strength": "unconstrained", "tcb_assumptions": []},
                    {"module_name": "mod_vsafe", "tier": "verified_safe", "fn_id": "fn:id1", "fn_name": "id1", "strength": "unconstrained", "tcb_assumptions": []},
                ],
            },
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--with-explain",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, f"failed: {proc.stderr}\n{proc.stdout}"
        rep = json.loads(proc.stdout)
        assert rep["repos"][0]["explain"]["module_tiers"] == {
            "mod_untiered": "unspecified",
            "mod_vsafe": "verified_safe",
        }
        assert rep["explain_summary"]["tiers"] == {"unspecified": 1, "verified_safe": 1}

        # 2. Real telos compiler emits "unspecified" for tier-0 and "verified_safe" for tier-1
        if telos_bin and Path(telos_bin).is_file():
            proc_real = subprocess.run(
                [
                    sys.executable,
                    str(VERIFY_STACK),
                    "--root",
                    str(root),
                    "--telos-bin",
                    telos_bin,
                    "--with-explain",
                    "--skip-tlc",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            assert proc_real.returncode == 0, f"real telos failed: {proc_real.stderr}\n{proc_real.stdout}"
            rep_real = json.loads(proc_real.stdout)
            assert rep_real["repos"][0]["vertical"]["verify"]["module_tiers"] == {
                "mod_untiered": "unspecified",
                "mod_vsafe": "verified_safe",
            }
            assert rep_real["repos"][0]["explain"]["module_tiers"] == {
                "mod_untiered": "unspecified",
                "mod_vsafe": "verified_safe",
            }
            assert rep_real["explain_summary"]["tiers"] == {"unspecified": 1, "verified_safe": 1}


def test_write_assurance_fail_closed_and_permissions() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_perm_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        repo = root / "repo_p"
        (repo / "telos" / "modules").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        (repo / "telos" / "modules" / "m.telos").write_text(";; line\n" * 4, encoding="utf-8")

        assurance = base / "ASSURANCE.md"
        original_doc = (
            "# Top\n<!-- BEGIN:AUTO_ASSURANCE -->\nSENTINEL_OLD\n<!-- END:AUTO_ASSURANCE -->\n# Bottom\n"
        )
        assurance.write_text(original_doc, encoding="utf-8")
        assurance.chmod(0o644)

        # 1. Refusal on all_ok=False (file unchanged, exit 1)
        fake_fail = base / "fake_fail.py"
        _make_fake_telos(fake_fail, fail_verify=True, fail_test=False)
        proc_fail = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_fail),
                "--with-explain",
                "--skip-tlc",
                "--write-assurance",
                str(assurance),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_fail.returncode == 1, "failing run with --write-assurance must exit 1"
        assert assurance.read_text(encoding="utf-8") == original_doc, "file must remain unchanged on all_ok=False"

        # 2. Permission preservation (0644 remains 0644 after atomic write)
        fake_ok = base / "fake_ok.py"
        _make_fake_telos(fake_ok)
        proc_ok = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_ok),
                "--with-explain",
                "--skip-tlc",
                "--write-assurance",
                str(assurance),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_ok.returncode == 0, f"expected rc=0: {proc_ok.stderr}\n{proc_ok.stdout}"
        mode_after = stat.S_IMODE(os.lstat(assurance).st_mode)
        assert mode_after == 0o644, f"expected mode 0o644 preserved, got {oct(mode_after)}"
        assert "SENTINEL_OLD" not in assurance.read_text(encoding="utf-8")


def test_dual_solver_all_and_proven_policy() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_dsall_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        repo = root / "pol_repo"
        (repo / "telos" / "modules").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        (repo / "telos" / "modules" / "pol.telos").write_text(";; line\n" * 6, encoding="utf-8")

        good_cvc5 = base / "good_cvc5.py"
        good_cvc5.write_text(
            f"#!{sys.executable}\nimport sys\nif '--version' in sys.argv: print('fake-cvc5 1.5'); raise SystemExit(0)\nprint('unsat')\n",
            encoding="utf-8",
        )
        good_cvc5.chmod(0o755)

        bad_cvc5 = base / "bad_cvc5.py"
        bad_cvc5.write_text(
            f"#!{sys.executable}\nimport sys\nif '--version' in sys.argv: print('bad-cvc5 1.5'); raise SystemExit(0)\nprint('sat')\n",
            encoding="utf-8",
        )
        bad_cvc5.chmod(0o755)

        # Fake telos that records how many times ws verify was invoked (verifies single-pass under --dual-solver-all)
        verify_counter = base / "verify_calls.txt"
        fake_telos = base / "fake_telos_pol.py"
        verify_json = json.dumps(
            {
                "ok": True,
                "vc_checks_passed": 5,
                "loops_proved": 0,
                "slice_bounds_proved": 0,
                "ordered_module_names": ["pol_mod", "util_mod"],
                "report": {"vc_checks_passed": 5, "vc_checks_failed": 0, "loops_proved": 0, "slice_bounds_proved": 0},
                "module_reports": {
                    "pol_mod": {"ok": True, "tier": "proven_policy", "protocol": ""},
                    "util_mod": {"ok": True, "tier": "unspecified", "protocol": ""},
                },
                "diagnostics": [],
            }
        )
        explain_json = json.dumps(
            {
                "ok": True,
                "workspace_or_module": str(repo / "telos"),
                "error": "",
                "functions": [
                    {"module_name": "pol_mod", "tier": "proven_policy", "fn_id": "fn:p", "fn_name": "p", "strength": "strong", "tcb_assumptions": []},
                    {"module_name": "util_mod", "tier": "unspecified", "fn_id": "fn:u", "fn_name": "u", "strength": "unconstrained", "tcb_assumptions": []},
                ],
            }
        )
        fake_telos.write_text(
            f"""#!{sys.executable}
import pathlib, sys
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "verify":
    with open({str(verify_counter)!r}, "a", encoding="utf-8") as fp:
        fp.write("verify\\n")
    if "--emit-smt2" in sys.argv:
        idx = sys.argv.index("--emit-smt2")
        out_dir = pathlib.Path(sys.argv[idx + 1])
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "pol_mod__p__vc0.smt2").write_text("(set-logic ALL)\\n(assert false)\\n(check-sat)\\n", encoding="utf-8")
        (out_dir / "util_mod__u__vc1.smt2").write_text("(set-logic ALL)\\n(assert false)\\n(check-sat)\\n", encoding="utf-8")
    print({verify_json!r})
    raise SystemExit(0)
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "test":
    print("PASS test:p\\nws test: 1/1 passed")
    raise SystemExit(0)
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "explain":
    print({explain_json!r})
    raise SystemExit(0)
raise SystemExit(2)
""",
            encoding="utf-8",
        )
        fake_telos.chmod(0o755)

        # 1. Default --dual-solver targets proven_policy module (1 module -> singular "1 module")
        assurance_proven = base / "ASSURANCE_PROVEN.md"
        assurance_proven.write_text(
            "<!-- BEGIN:AUTO_ASSURANCE -->\nold\n<!-- END:AUTO_ASSURANCE -->\n",
            encoding="utf-8",
        )
        proc_pol = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--with-explain",
                "--dual-solver",
                "--cvc5-bin",
                str(good_cvc5),
                "--skip-tlc",
                "--write-assurance",
                str(assurance_proven),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_pol.returncode == 0, f"proven_policy dual-solver failed: {proc_pol.stderr}\n{proc_pol.stdout}"
        rep_pol = json.loads(proc_pol.stdout)
        assert rep_pol["repos"][0]["dual_solver"]["modules_checked"] == ["pol_mod"]
        assert rep_pol["repos"][0]["dual_solver"]["checked"] == 1
        assert rep_pol["dual_solver_summary"]["mode"] == "proven"
        md_pol = assurance_proven.read_text(encoding="utf-8")
        assert "Dual-solver `cvc5` (`proven_*`)" in md_pol
        assert "(1 module)" in md_pol and "(1 modules)" not in md_pol

        # 2. --dual-solver-all checks ALL modules in a single ws verify pass + emits (`all`) header
        verify_counter.unlink(missing_ok=True)
        assurance_all = base / "ASSURANCE_ALL.md"
        assurance_all.write_text(
            "<!-- BEGIN:AUTO_ASSURANCE -->\nold\n<!-- END:AUTO_ASSURANCE -->\n",
            encoding="utf-8",
        )
        proc_all = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--with-explain",
                "--dual-solver-all",
                "--cvc5-bin",
                str(good_cvc5),
                "--skip-tlc",
                "--write-assurance",
                str(assurance_all),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_all.returncode == 0, f"dual-solver-all failed: {proc_all.stderr}\n{proc_all.stdout}"
        rep_all = json.loads(proc_all.stdout)
        assert rep_all["repos"][0]["dual_solver"]["modules_checked"] == ["pol_mod", "util_mod"]
        assert rep_all["repos"][0]["dual_solver"]["checked"] == 2
        assert rep_all["repos"][0]["dual_solver"]["unsat"] == 2
        assert rep_all["dual_solver_summary"]["mode"] == "all"
        assert len(verify_counter.read_text(encoding="utf-8").splitlines()) == 1, "expected single ws verify pass under --dual-solver-all"
        md_all = assurance_all.read_text(encoding="utf-8")
        assert "Dual-solver `cvc5` (`all`)" in md_all
        assert "(2 modules)" in md_all

        # 3. --dual-solver-all negative (poisoned cvc5 fails closed)
        proc_all_bad = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(fake_telos),
                "--dual-solver-all",
                "--cvc5-bin",
                str(bad_cvc5),
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_all_bad.returncode == 1
        rep_all_bad = json.loads(proc_all_bad.stdout)
        assert rep_all_bad["all_ok"] is False
        assert rep_all_bad["dual_solver_summary"]["ok"] is False
        assert rep_all_bad["dual_solver_summary"]["disagreements_count"] == 2

        # 4. --skip-vertical with --with-explain & --dual-solver sets summary ok=None (not True)
        proc_skip = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--with-explain",
                "--dual-solver",
                "--cvc5-bin",
                str(good_cvc5),
                "--skip-vertical",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_skip.returncode == 0
        rep_skip = json.loads(proc_skip.stdout)
        assert rep_skip["explain_summary"]["ok"] is None
        assert rep_skip["dual_solver_summary"]["ok"] is None


def test_cvc5_nul_rejection() -> None:
    mod = _load_verify_stack_module()
    with tempfile.TemporaryDirectory(prefix="verify_stack_nul_") as tmp:
        root = Path(tmp)
        err_buf = io.StringIO()
        try:
            with redirect_stderr(err_buf):
                mod.main(["--root", str(root), "--dual-solver", "--cvc5-bin", "/usr/bin/cvc5\x00evil", "--skip-tlc"])
            raise AssertionError("expected SystemExit for NUL in --cvc5-bin")
        except SystemExit as exc:
            assert exc.code != 0
        assert "null" in err_buf.getvalue().lower()

        # CVC5_BIN env var NUL-byte rejection (direct unit test since POSIX putenv forbids NUL)
        orig_get = mod.os.environ.get

        class _FakeEnv:
            def get(self, key: str, default=None):
                if key == "CVC5_BIN":
                    return "/tmp/cvc5\x00bad"
                return orig_get(key, default)

        orig_env = mod.os.environ
        try:
            mod.os.environ = _FakeEnv()  # type: ignore[assignment]
            bin_path, err_msg = mod._discover_cvc5_bin(None)
            assert bin_path is None
            assert err_msg is not None and "nul" in err_msg.lower()
        finally:
            mod.os.environ = orig_env


def test_cpp_loc_edge_cases() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_loc_edge_") as tmp:
        root = Path(tmp)
        repo = root / "edge_repo"
        (repo / "telos").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")
        (repo / "src").mkdir(parents=True)
        (repo / "third_party").mkdir(parents=True)

        # Excluded third_party file + internal symlink from src/ pointing into third_party/ (MUST NOT be counted)
        (repo / "third_party" / "vendored.cpp").write_text("// vendored\n" * 50, encoding="utf-8")
        (repo / "src" / "sneaky_link.cpp").symlink_to(repo / "third_party" / "vendored.cpp")

        # Broken symlink in src/ (MUST NOT crash or count)
        (repo / "src" / "broken_link.cpp").symlink_to(repo / "does_not_exist.cpp")

        # Symlink loop directory in src/ (MUST NOT crash or hang)
        (repo / "src" / "loop_dir").symlink_to(repo / "src")

        # Empty file (0 lines)
        (repo / "src" / "empty.cpp").write_bytes(b"")

        # File without trailing newline (1 line)
        (repo / "src" / "no_nl.cpp").write_bytes(b"int x = 1;")

        # Non-UTF-8 file (3 lines)
        (repo / "src" / "non_utf8.cpp").write_bytes(b"// \xff\xfe bad utf8\nint y = 2;\n// end\n")

        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--skip-vertical",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc.returncode == 0, f"cpp_loc edge cases failed: {proc.stderr}\n{proc.stdout}"
        rep = json.loads(proc.stdout)
        loc = rep["repos"][0]["cpp_loc"]
        # 0 (empty) + 1 (no_nl) + 3 (non_utf8) = 4 lines; third_party symlink & broken symlink excluded
        assert loc["runtime_trusted_loc"] == 4, f"unexpected loc: {loc}"
        assert loc["runtime_frontend_loc"] == 0
        assert loc["offline_tooling_ui_loc"] == 0
        assert loc["total_cpp_loc"] == 4


def test_out_symlink_and_non_utf8_subprocess() -> None:
    with tempfile.TemporaryDirectory(prefix="verify_stack_out_utf8_") as tmp:
        base = Path(tmp)
        root = base / "ws_root"
        repo = root / "utf8_repo"
        (repo / "telos").mkdir(parents=True)
        (repo / "telos" / "telos.workspace.json").write_text('{"modules":[]}\n', encoding="utf-8")

        # 1. --out symlink target must be rejected fail-closed
        real_out = base / "real_out.json"
        real_out.write_text('{"sentinel":true}\n', encoding="utf-8")
        sym_out = base / "sym_out.json"
        sym_out.symlink_to(real_out)
        proc_sym_out = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--skip-vertical",
                "--skip-tlc",
                "--out",
                str(sym_out),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_sym_out.returncode != 0, "--out symlink must be rejected"
        assert real_out.read_text(encoding="utf-8") == '{"sentinel":true}\n'

        # 2. Empty/whitespace --out must be rejected
        proc_empty_out = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--skip-vertical",
                "--skip-tlc",
                "--out",
                "   ",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_empty_out.returncode != 0, "whitespace --out must be rejected"

        # 3. Non-UTF-8 subprocess bytes on stdout/stderr must NOT crash (errors="replace")
        bad_utf8_telos = base / "bad_utf8_telos.py"
        bad_utf8_telos.write_text(
            f"""#!{sys.executable}
import sys
if len(sys.argv) >= 3 and sys.argv[2] == "verify":
    sys.stderr.buffer.write(b"warn: \\xff\\xfe invalid utf8\\n")
    sys.stdout.buffer.write(b"log \\x80\\x81\\n" + b'{{"ok":true,"vc_checks_passed":1,"ordered_module_names":["m"],"report":{{"vc_checks_passed":1,"vc_checks_failed":0}},"module_reports":{{"m":{{"ok":true,"tier":"unspecified"}}}}}}\\n')
    raise SystemExit(0)
if len(sys.argv) >= 3 and sys.argv[2] == "test":
    sys.stdout.buffer.write(b"PASS test:ok \\xff\\xfe\\nws test: 1/1 passed\\n")
    raise SystemExit(0)
if len(sys.argv) >= 3 and sys.argv[2] == "explain":
    sys.stderr.buffer.write(b"\\xff\\xfe\\n")
    sys.stdout.buffer.write(b'{{"ok":true,"functions":[{{"module_name":"m","tier":"unspecified","strength":"strong","tcb_assumptions":[]}}]}}\\n')
    raise SystemExit(0)
raise SystemExit(2)
""",
            encoding="utf-8",
        )
        bad_utf8_telos.chmod(0o755)
        proc_utf8 = subprocess.run(
            [
                sys.executable,
                str(VERIFY_STACK),
                "--root",
                str(root),
                "--telos-bin",
                str(bad_utf8_telos),
                "--with-explain",
                "--skip-tlc",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        assert proc_utf8.returncode == 0, f"non-UTF-8 subprocess output crashed runner: {proc_utf8.stderr}\n{proc_utf8.stdout}"
        rep_utf8 = json.loads(proc_utf8.stdout)
        assert rep_utf8["all_ok"] is True
        assert rep_utf8["explain_summary"]["strong"] == 1


def main() -> int:
    telos_bin = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else None
    test_discovery_inventory_and_fake_vertical()
    test_security_and_edge_cases()
    test_with_explain_and_tcb()
    test_dual_solver_positive_and_negative(telos_bin)
    test_cpp_loc_three_buckets()
    test_write_assurance_positive_and_negative()
    test_unspecified_vs_verified_safe_tiers(telos_bin)
    test_write_assurance_fail_closed_and_permissions()
    test_dual_solver_all_and_proven_policy()
    test_cvc5_nul_rejection()
    test_cpp_loc_edge_cases()
    test_out_symlink_and_non_utf8_subprocess()
    test_real_dendron_vertical_if_available(telos_bin)
    print("PASS test_verify_stack_cli")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
