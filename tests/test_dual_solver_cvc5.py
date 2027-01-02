#!/usr/bin/env python3
"""End-to-end tests for Telos --emit-smt2, manifest.json, and cvc5 dual-solver checking."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def _run(cmd: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _verify_and_cross_check(
    telos_bin: Path,
    dual_check: Path,
    cvc5_bin: Path,
    ws_dir: Path,
    smt_dir: Path,
    *,
    min_files: int,
    extra_telos_args: list[str] | None = None,
    filter_prefix: str | None = None,
) -> tuple[dict, dict]:
    cmd = [str(telos_bin), "ws", "verify", "--dir", str(ws_dir), "--emit-smt2", str(smt_dir), "--json"]
    if extra_telos_args:
        cmd.extend(extra_telos_args)
    r1 = _run(cmd)
    assert r1.returncode == 0, f"telos ws verify --emit-smt2 failed for {ws_dir}:\nstdout={r1.stdout}\nstderr={r1.stderr}"
    telos_rep = json.loads(r1.stdout)
    assert telos_rep.get("ok") is True, telos_rep

    manifest_path = smt_dir / "manifest.json"
    assert manifest_path.is_file(), f"missing manifest.json in {smt_dir}"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1 and manifest["digest_alg"] == "sha256", manifest

    all_smt = sorted(smt_dir.glob("*.smt2"))
    assert len(manifest["files"]) == len(all_smt), (len(manifest["files"]), len(all_smt))
    expected = [p for p in all_smt if not filter_prefix or p.name.startswith(filter_prefix)]
    assert len(expected) >= min_files, (
        f"expected >={min_files} .smt2 files (prefix={filter_prefix!r}) in {smt_dir}, got {len(expected)}"
    )

    check_cmd = [
        sys.executable,
        str(dual_check),
        "--smt2-dir",
        str(smt_dir),
        "--cvc5",
        str(cvc5_bin),
        "--workers",
        "4",
        "--timeout-ms",
        "5000",
        "--json",
    ]
    if filter_prefix:
        check_cmd.extend(["--filter-prefix", filter_prefix])
    r2 = _run(check_cmd)
    assert r2.returncode == 0, f"dual_solver_check failed for {ws_dir}:\nstdout={r2.stdout}\nstderr={r2.stderr}"
    rep = json.loads(r2.stdout)
    assert rep["ok"] is True, rep
    assert rep["solver"] == "cvc5", rep
    assert rep["solver_version"] and rep["solver_version"] != "unknown", rep
    assert rep["checked"] == len(expected), (rep, len(expected))
    assert rep["unsat"] == len(expected), (rep, len(expected))
    assert rep["disagreements"] == [], rep
    assert len(rep["smt2_bundle_sha256"]) == 64, rep
    if not filter_prefix:
        assert rep["smt2_bundle_sha256"] == manifest["smt2_bundle_sha256"], (rep, manifest)
    return telos_rep, rep


def _assert_dir_byte_parity(dir_a: Path, dir_b: Path) -> None:
    files_a = sorted(p.name for p in dir_a.iterdir() if p.is_file())
    files_b = sorted(p.name for p in dir_b.iterdir() if p.is_file())
    assert files_a == files_b, (len(files_a), len(files_b))
    for name in files_a:
        assert (dir_a / name).read_bytes() == (dir_b / name).read_bytes(), f"byte mismatch on {name}"


def _test_warm_cache_parity(
    telos_bin: Path,
    dual_check: Path,
    cvc5_bin: Path,
    ws_dir: Path,
    td: Path,
    tag: str,
    *,
    min_files: int,
    filter_prefix: str | None = None,
) -> None:
    # 1. Cold --no-cache emit
    dir_nocache = td / f"{tag}_nocache"
    _, rep_nc = _verify_and_cross_check(
        telos_bin, dual_check, cvc5_bin, ws_dir, dir_nocache,
        min_files=min_files, extra_telos_args=["--no-cache"], filter_prefix=filter_prefix,
    )
    # 2. Warm the workspace WAL cache
    r_warm = _run([str(telos_bin), "ws", "verify", "--dir", str(ws_dir), "--json"])
    assert r_warm.returncode == 0, r_warm.stderr
    # 3. Cached run must report proof_cache_hits > 0 AND emit byte-for-byte identical .smt2 + manifest.json
    dir_cached = td / f"{tag}_cached"
    telos_cached, rep_cached = _verify_and_cross_check(
        telos_bin, dual_check, cvc5_bin, ws_dir, dir_cached,
        min_files=min_files, filter_prefix=filter_prefix,
    )
    assert telos_cached.get("proof_cache_hits", 0) > 0, telos_cached
    assert rep_nc["checked"] == rep_cached["checked"], (rep_nc, rep_cached)
    assert rep_nc["smt2_bundle_sha256"] == rep_cached["smt2_bundle_sha256"], (rep_nc, rep_cached)
    _assert_dir_byte_parity(dir_nocache, dir_cached)


def main() -> int:
    dendron_root = Path(__file__).resolve().parents[1]
    dual_check = dendron_root / "tools" / "specular" / "dual_solver_check.py"
    cvc5_bin = dendron_root / "tools" / "specular" / "cache" / "cvc5"

    telos_arg = sys.argv[1] if len(sys.argv) > 1 else ""
    telos_bin = Path(telos_arg) if telos_arg else (dendron_root.parent / "project_telos" / "build" / "telos")

    if not cvc5_bin.is_file() or not os.access(cvc5_bin, os.X_OK):
        print(f"SKIP: cvc5 binary missing at {cvc5_bin}", file=sys.stderr)
        return 77
    if not telos_bin.is_file() or not os.access(telos_bin, os.X_OK):
        print(f"SKIP: telos binary missing at {telos_bin}", file=sys.stderr)
        return 77

    dev_root = dendron_root.parent
    rep_ws = dev_root / "irods_rule_engine_plugin_dendron" / "telos"
    db_ws = dev_root / "irods_database_plugin_morphekvg" / "telos"
    lithos_ws = dev_root / "project_lithos" / "telos"
    dendron_ws = dendron_root / "telos"

    with tempfile.TemporaryDirectory(prefix="dendron_dual_solver_test_") as td_str:
        td = Path(td_str)

        # 1. Real workspaces (with warm-cache parity in both sibling and standalone paths)
        ran_any_sibling = False

        if (rep_ws / "telos.workspace.json").is_file():
            ran_any_sibling = True
            _test_warm_cache_parity(telos_bin, dual_check, cvc5_bin, rep_ws, td, "irods_rep", min_files=100)

        if (db_ws / "telos.workspace.json").is_file():
            ran_any_sibling = True
            _verify_and_cross_check(telos_bin, dual_check, cvc5_bin, db_ws, td / "irods_db", min_files=50)

        if (lithos_ws / "telos.workspace.json").is_file():
            ran_any_sibling = True
            lithos_smt = td / "lithos"
            _verify_and_cross_check(
                telos_bin, dual_check, cvc5_bin, lithos_ws, lithos_smt,
                min_files=10, filter_prefix="lithos_lease__",
            )
            r_fed = _run([
                sys.executable, str(dual_check),
                "--smt2-dir", str(lithos_smt),
                "--cvc5", str(cvc5_bin),
                "--filter-prefix", "lithos_federation__",
                "--json",
            ])
            assert r_fed.returncode == 0, f"lithos_federation cvc5 failed: {r_fed.stdout} {r_fed.stderr}"
            rep_fed = json.loads(r_fed.stdout)
            assert rep_fed["ok"] is True and rep_fed["checked"] >= 10 and rep_fed["unsat"] == rep_fed["checked"], rep_fed

        if not ran_any_sibling:
            _test_warm_cache_parity(
                telos_bin, dual_check, cvc5_bin, dendron_ws, td, "dendron_standalone",
                min_files=20, filter_prefix="dendron_hash__",
            )

        # 2. Mini workspace for stale-file cleanup, telos test --emit-smt2, fn_ptr coercion export, and manifest tampering
        mini_ws = td / "mini_ws"
        (mini_ws / "modules").mkdir(parents=True)
        (mini_ws / "telos.workspace.json").write_text(
            json.dumps({
                "schema_version": 1,
                "workspace_name": "mini_ws",
                "default_format": "sexpr",
                "modules": [{"name": "mini", "path": "modules/mini.telos"}],
            }),
            encoding="utf-8",
        )
        (mini_ws / "modules" / "mini.telos").write_text(
            '(module "mini"\n'
            '  (ir_version 10)\n'
            '  (fn "fn:inc_pos" (name "inc_pos") (export_c false) (vis public)\n'
            '    (params (x i64)) (ret i64) (effects)\n'
            '    (requires (gte (var x) (i64 0)) (lte (var x) (i64 100)))\n'
            '    (ensures (gt (var result) (var x)))\n'
            '    (body (ret (add (var x) (i64 1)))))\n'
            '  (fn "fn:apply_cb" (name "apply_cb") (export_c false) (vis public)\n'
            '    (params (x i64)) (ret i64) (effects)\n'
            '    (requires (gte (var x) (i64 1)) (lte (var x) (i64 50)))\n'
            '    (ensures (gte (var result) (i64 2)))\n'
            '    (body\n'
            '      (let cb (fn_ptr (params (a i64)) (ret i64) (effects)\n'
            '                      (requires (gte (var a) (i64 1)) (lte (var a) (i64 50)))\n'
            '                      (ensures (gt (var result) (var a))))\n'
            '              (fn_addr "fn:inc_pos"))\n'
            '      (ret (call_indirect (var cb) (var x)))))\n'
            '  (test "inc_pos_ok" (target "fn:inc_pos") (args (i64 41)) (expect (i64 42)))\n'
            ')\n',
            encoding="utf-8",
        )

        # 2a. Stale .smt2 cleanup test
        stale_dir = td / "stale_emit"
        stale_dir.mkdir()
        stale_file = stale_dir / "stale_orphan.smt2"
        stale_file.write_text("(set-logic QF_BV)\n(assert true)\n(check-sat)\n", encoding="utf-8")
        _, rep_mini = _verify_and_cross_check(telos_bin, dual_check, cvc5_bin, mini_ws, stale_dir, min_files=3)
        assert not stale_file.exists(), "stale_orphan.smt2 was not removed by --emit-smt2"

        # Verify fn_ptr coercion VCs were exported (apply_cb coercion checks emit extra VCs)
        mini_manifest = json.loads((stale_dir / "manifest.json").read_text(encoding="utf-8"))
        assert any("apply_cb" in f for f in mini_manifest["files"]), mini_manifest["files"]

        # 2b. telos test --emit-smt2 works cleanly
        test_smt_dir = td / "test_emit"
        r_test = _run([str(telos_bin), "ws", "test", "--dir", str(mini_ws), "--emit-smt2", str(test_smt_dir)])
        assert r_test.returncode == 0, f"telos ws test --emit-smt2 failed:\nstdout={r_test.stdout}\nstderr={r_test.stderr}"
        assert (test_smt_dir / "manifest.json").is_file()
        r_test_chk = _run([sys.executable, str(dual_check), "--smt2-dir", str(test_smt_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_test_chk.returncode == 0, r_test_chk.stdout
        assert json.loads(r_test_chk.stdout)["ok"] is True

        # 2c. Manifest tampering: modified digest -> fail closed
        tamper_digest_dir = td / "tamper_digest"
        shutil.copytree(stale_dir, tamper_digest_dir)
        m_doc = json.loads((tamper_digest_dir / "manifest.json").read_text(encoding="utf-8"))
        bad_hex = ("0" if m_doc["smt2_bundle_sha256"][0] != "0" else "1") + m_doc["smt2_bundle_sha256"][1:]
        m_doc["smt2_bundle_sha256"] = bad_hex
        (tamper_digest_dir / "manifest.json").write_text(json.dumps(m_doc), encoding="utf-8")
        r_td = _run([sys.executable, str(dual_check), "--smt2-dir", str(tamper_digest_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_td.returncode != 0, "expected fail-closed on tampered manifest digest"
        assert json.loads(r_td.stdout)["ok"] is False

        # 2d. Manifest tampering: extra unreferenced .smt2 file -> fail closed
        tamper_extra_dir = td / "tamper_extra"
        shutil.copytree(stale_dir, tamper_extra_dir)
        (tamper_extra_dir / "zz_unreferenced.smt2").write_text(
            "(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(assert (not (= x x)))\n(check-sat)\n",
            encoding="utf-8",
        )
        r_te = _run([sys.executable, str(dual_check), "--smt2-dir", str(tamper_extra_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_te.returncode != 0, "expected fail-closed on extra unreferenced .smt2"
        assert json.loads(r_te.stdout)["ok"] is False

        # 3. Negative fail-closed tests for dual_solver_check.py
        valid_vc = "(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(assert (not (= x x)))\n(check-sat)\n"

        base_dir = td / "neg_base"
        base_dir.mkdir()
        (base_dir / "m__f__vc0.smt2").write_text(valid_vc, encoding="utf-8")
        r_ok = _run([sys.executable, str(dual_check), "--smt2-dir", str(base_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_ok.returncode == 0 and json.loads(r_ok.stdout)["ok"] is True, r_ok.stdout

        # 3a. Injected SAT poison file -> fail closed
        poison_dir = td / "neg_sat"
        poison_dir.mkdir()
        (poison_dir / "m__f__vc0.smt2").write_text(valid_vc, encoding="utf-8")
        (poison_dir / "zz_sat_poison.smt2").write_text(
            "(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(assert (= x #x00000001))\n(check-sat)\n",
            encoding="utf-8",
        )
        r_sat = _run([sys.executable, str(dual_check), "--smt2-dir", str(poison_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_sat.returncode != 0
        rep_sat = json.loads(r_sat.stdout)
        assert rep_sat["ok"] is False and rep_sat["checked"] == 2 and rep_sat["unsat"] == 1
        assert len(rep_sat["disagreements"]) == 1 and rep_sat["disagreements"][0]["status"] == "sat"

        # 3b. Multi-(check-sat) (unsat\nsat with rc=0) -> MUST fail closed (CRITICAL #1)
        multi_dir = td / "neg_multi"
        multi_dir.mkdir()
        (multi_dir / "multi.smt2").write_text(
            "(set-logic QF_BV)\n(assert false)\n(check-sat)\n(reset)\n(set-logic QF_BV)\n(assert true)\n(check-sat)\n",
            encoding="utf-8",
        )
        r_multi = _run([sys.executable, str(dual_check), "--smt2-dir", str(multi_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_multi.returncode != 0, f"multi-(check-sat) bypassed checker! stdout={r_multi.stdout}"
        rep_multi = json.loads(r_multi.stdout)
        assert rep_multi["ok"] is False and len(rep_multi["disagreements"]) == 1, rep_multi
        assert rep_multi["disagreements"][0]["status"] == "sat", rep_multi

        # 3c. NUL byte inside .smt2 -> fail closed
        nul_dir = td / "neg_nul"
        nul_dir.mkdir()
        (nul_dir / "has_nul.smt2").write_bytes(valid_vc.encode("utf-8") + b"\x00")
        r_nul = _run([sys.executable, str(dual_check), "--smt2-dir", str(nul_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_nul.returncode != 0
        rep_nul = json.loads(r_nul.stdout)
        assert rep_nul["ok"] is False
        assert any(d["status"] == "nul_byte" for d in rep_nul["disagreements"]), rep_nul

        # 3d. Non-UTF-8 byte inside .smt2 -> fail closed
        utf8_dir = td / "neg_utf8"
        utf8_dir.mkdir()
        (utf8_dir / "bad_utf8.smt2").write_bytes(b"; \xff\xfe\n" + valid_vc.encode("utf-8"))
        r_utf8 = _run([sys.executable, str(dual_check), "--smt2-dir", str(utf8_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_utf8.returncode != 0
        rep_utf8 = json.loads(r_utf8.stdout)
        assert rep_utf8["ok"] is False
        assert any(d["status"] == "invalid_utf8" for d in rep_utf8["disagreements"]), rep_utf8

        # 3e. Directory named fake.smt2 -> fail closed
        fakedir_dir = td / "neg_fakedir"
        fakedir_dir.mkdir()
        (fakedir_dir / "m__f__vc0.smt2").write_text(valid_vc, encoding="utf-8")
        (fakedir_dir / "fake.smt2").mkdir()
        r_fd = _run([sys.executable, str(dual_check), "--smt2-dir", str(fakedir_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_fd.returncode != 0
        rep_fd = json.loads(r_fd.stdout)
        assert rep_fd["ok"] is False
        assert any(d["file"] == "fake.smt2" and d["status"] == "not_regular_file" for d in rep_fd["disagreements"]), rep_fd

        # 3f. Empty directory -> fail closed
        empty_dir = td / "neg_empty"
        empty_dir.mkdir()
        r_empty = _run([sys.executable, str(dual_check), "--smt2-dir", str(empty_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_empty.returncode != 0
        rep_empty = json.loads(r_empty.stdout)
        assert rep_empty["ok"] is False and rep_empty["checked"] == 0

        # 3g. Nonexistent directory -> fail closed
        r_missing = _run([sys.executable, str(dual_check), "--smt2-dir", str(td / "does_not_exist"), "--cvc5", str(cvc5_bin), "--json"])
        assert r_missing.returncode != 0 and json.loads(r_missing.stdout)["ok"] is False

        # 3h. Escaping symlink -> fail closed
        outside = td / "outside.smt2"
        outside.write_text(valid_vc, encoding="utf-8")
        sym_dir = td / "neg_symlink"
        sym_dir.mkdir()
        (sym_dir / "m__f__vc0.smt2").write_text(valid_vc, encoding="utf-8")
        (sym_dir / "escape.smt2").symlink_to(outside)
        r_sym = _run([sys.executable, str(dual_check), "--smt2-dir", str(sym_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_sym.returncode != 0
        rep_sym = json.loads(r_sym.stdout)
        assert rep_sym["ok"] is False
        assert any(d["file"] == "escape.smt2" and d["status"] == "symlink_escape" for d in rep_sym["disagreements"]), rep_sym

        # 3i. Malformed SMT-LIB2 syntax error -> fail closed
        bad_dir = td / "neg_malformed"
        bad_dir.mkdir()
        (bad_dir / "bad.smt2").write_text("(set-logic QF_BV)\n(assert (not_a_real_op 1 2))\n(check-sat\n", encoding="utf-8")
        r_bad = _run([sys.executable, str(dual_check), "--smt2-dir", str(bad_dir), "--cvc5", str(cvc5_bin), "--json"])
        assert r_bad.returncode != 0
        rep_bad = json.loads(r_bad.stdout)
        assert rep_bad["ok"] is False and len(rep_bad["disagreements"]) == 1
        assert rep_bad["disagreements"][0]["status"] == "error", rep_bad

        # 3j. Invalid CLI args: --workers 0, --timeout-ms -1, missing --cvc5
        r_w0 = _run([sys.executable, str(dual_check), "--smt2-dir", str(base_dir), "--cvc5", str(cvc5_bin), "--workers", "0", "--json"])
        assert r_w0.returncode != 0 and json.loads(r_w0.stdout)["ok"] is False
        r_tm = _run([sys.executable, str(dual_check), "--smt2-dir", str(base_dir), "--cvc5", str(cvc5_bin), "--timeout-ms", "-1", "--json"])
        assert r_tm.returncode != 0 and json.loads(r_tm.stdout)["ok"] is False
        r_nc = _run([sys.executable, str(dual_check), "--smt2-dir", str(base_dir), "--cvc5", str(td / "no_such_cvc5"), "--json"])
        assert r_nc.returncode != 0 and json.loads(r_nc.stdout)["ok"] is False

    print("PASS test_dual_solver_cvc5")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
