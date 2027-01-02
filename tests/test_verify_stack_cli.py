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


def _make_fake_telos(path: Path, fail_verify: bool = False, fail_test: bool = False) -> None:
    verify_json = json.dumps(
        {
            "ok": not fail_verify,
            "vc_checks_passed": 42,
            "loops_proved": 3,
            "slice_bounds_proved": 7,
            "ordered_module_names": ["mod_a", "mod_b"],
            "report": {
                "vc_checks_passed": 42,
                "vc_checks_failed": 2 if fail_verify else 0,
                "loops_proved": 3,
                "slice_bounds_proved": 7,
            },
            "diagnostics": [{"msg": "boom"}] if fail_verify else [],
        }
    )
    verify_rc = 1 if fail_verify else 0
    test_lines = (
        "PASS test:one\nFAIL test:two\nws test: 1/2 passed\n"
        if fail_test
        else "PASS test:one\nPASS test:two\nws test: 2/2 passed\n"
    )
    test_rc = 1 if fail_test else 0

    script = f"""#!{sys.executable}
import sys
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "verify":
    print({verify_json!r})
    raise SystemExit({verify_rc})
if len(sys.argv) >= 3 and sys.argv[1] == "ws" and sys.argv[2] == "test":
    sys.stdout.write({test_lines!r})
    raise SystemExit({test_rc})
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
        )
        assert proc_cap.returncode == 1
        rep_cap = json.loads(proc_cap.stdout)
        v_err = rep_cap["repos"][0]["vertical"]["verify"]["error"]
        t_err = rep_cap["repos"][0]["vertical"]["test"]["error"]
        assert 0 < len(v_err) <= 2000 and v_err.endswith("...")
        assert 0 < len(t_err) <= 2000 and t_err.endswith("...")


def main() -> int:
    telos_bin = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else None
    test_discovery_inventory_and_fake_vertical()
    test_security_and_edge_cases()
    test_real_dendron_vertical_if_available(telos_bin)
    print("PASS test_verify_stack_cli")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
