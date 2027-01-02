#!/usr/bin/env python3
"""End-to-end tests for dendron-proofcert CLI and TelosMacros.cmake link-time attestation."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _write_ws(ws_dir: Path, ws_name: str, mod_name: str, mod_src: str) -> None:
    (ws_dir / "modules").mkdir(parents=True, exist_ok=True)
    (ws_dir / "telos.workspace.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "workspace_name": ws_name,
                "default_format": "sexpr",
                "modules": [{"name": mod_name, "path": f"modules/{mod_name}.telos"}],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (ws_dir / "modules" / f"{mod_name}.telos").write_text(mod_src, encoding="utf-8")


def main() -> int:
    dendron_root = Path(__file__).resolve().parents[1]
    dev_root = dendron_root.parent

    proofcert_bin = (
        Path(sys.argv[1])
        if len(sys.argv) > 1 and sys.argv[1]
        else (dendron_root / "build" / "dendron-proofcert")
    )
    telos_bin = (
        Path(sys.argv[2])
        if len(sys.argv) > 2 and sys.argv[2]
        else (dev_root / "project_telos" / "build" / "telos")
    )
    dendron_telos_archive_arg = sys.argv[3] if len(sys.argv) > 3 else ""
    dendron_telos_archive = (
        Path(dendron_telos_archive_arg)
        if dendron_telos_archive_arg
        else (dendron_root / "build" / "telos_out" / "dendron_telos" / "libdendron_telos.a")
    )
    build_dir = (
        Path(sys.argv[4])
        if len(sys.argv) > 4 and sys.argv[4]
        else (dendron_root / "build")
    )
    morphe_archive_arg = sys.argv[5] if len(sys.argv) > 5 else ""

    cvc5_bin = dendron_root / "tools" / "specular" / "cache" / "cvc5"
    dual_solver_script = dendron_root / "tools" / "specular" / "dual_solver_check.py"
    telos_macros = dev_root / "project_telos" / "cmake" / "TelosMacros.cmake"

    if not cvc5_bin.is_file() or not os.access(cvc5_bin, os.X_OK):
        print(f"SKIP: cvc5 binary missing at {cvc5_bin}", file=sys.stderr)
        return 77
    if not telos_bin.is_file() or not os.access(telos_bin, os.X_OK):
        print(f"SKIP: telos binary missing at {telos_bin}", file=sys.stderr)
        return 77
    if (len(sys.argv) > 3 and not dendron_telos_archive_arg) or not dendron_telos_archive.is_file():
        print(f"SKIP: compiled dendron_telos archive missing (DENDRON_USE_TELOS=OFF?): {dendron_telos_archive}", file=sys.stderr)
        return 77
    assert proofcert_bin.is_file() and os.access(proofcert_bin, os.X_OK), (
        f"missing dendron-proofcert binary at {proofcert_bin}"
    )
    assert telos_macros.is_file(), f"missing TelosMacros.cmake at {telos_macros}"

    dendron_ws = dendron_root / "telos"

    with tempfile.TemporaryDirectory(prefix="dendron_proofcert_cli_test_") as td_str:
        td = Path(td_str)

        # =====================================================================
        # 1. keygen: mode 0600 on priv.pem, pub.pem exists, symlink guard
        # =====================================================================
        priv_pem = td / "issuer.priv.pem"
        pub_pem = td / "issuer.pub.pem"
        r_kg = _run([
            str(proofcert_bin), "keygen",
            "--out-priv", str(priv_pem),
            "--out-pub", str(pub_pem),
            "--key-id", "dendron-test-key-1",
        ])
        assert r_kg.returncode == 0, f"keygen failed:\nstdout={r_kg.stdout}\nstderr={r_kg.stderr}"
        assert priv_pem.is_file() and pub_pem.is_file()
        priv_mode = stat.S_IMODE(os.lstat(priv_pem).st_mode)
        assert priv_mode == 0o600, f"expected 0600 on priv.pem, got {oct(priv_mode)}"
        assert "BEGIN PRIVATE KEY" in priv_pem.read_text(encoding="utf-8")
        assert "BEGIN PUBLIC KEY" in pub_pem.read_text(encoding="utf-8")

        # Symlink target must be rejected fail-closed by keygen
        sym_target = td / "sym_target.txt"
        sym_target.write_text("do-not-clobber", encoding="utf-8")
        sym_priv = td / "sym.priv.pem"
        sym_priv.symlink_to(sym_target)
        r_kg_sym = _run([
            str(proofcert_bin), "keygen",
            "--out-priv", str(sym_priv),
            "--out-pub", str(td / "sym.pub.pem"),
            "--key-id", "sym-key",
        ])
        assert r_kg_sym.returncode != 0, "keygen must refuse to overwrite symlink"
        assert sym_target.read_text(encoding="utf-8") == "do-not-clobber"

        # Generate a second keypair for wrong-key negative tests
        other_priv = td / "other.priv.pem"
        other_pub = td / "other.pub.pem"
        r_kg2 = _run([
            str(proofcert_bin), "keygen",
            "--out-priv", str(other_priv),
            "--out-pub", str(other_pub),
            "--key-id", "dendron-other-key",
        ])
        assert r_kg2.returncode == 0, r_kg2.stderr

        # =====================================================================
        # 2. issue on real @proven_kernel workspace (Morphe binary + JSON)
        # =====================================================================
        cert_morphe = td / "dendron_proofcert.proofcert"
        r_issue_m = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(dendron_ws),
            "--module", "dendron_proofcert",
            "--artifact", str(dendron_telos_archive),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--out", str(cert_morphe),
        ])
        assert r_issue_m.returncode == 0, (
            f"issue (morphe) failed:\nstdout={r_issue_m.stdout}\nstderr={r_issue_m.stderr}"
        )
        assert cert_morphe.is_file()
        # Morphe binary format must NOT start with '{'
        assert not cert_morphe.read_bytes().lstrip().startswith(b"{"), "expected Morphe binary encoding"

        cert_json = td / "dendron_proofcert.proofcert.json"
        issue_hdr = td / "issued_inline_manifest.h"
        r_issue_j = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(dendron_ws),
            "--module", "dendron_proofcert",
            "--artifact", str(dendron_telos_archive),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--format", "json",
            "--emit-manifest-header", str(issue_hdr),
            "--manifest-symbol", "InlineCert",
            "--out", str(cert_json),
        ])
        assert r_issue_j.returncode == 0, (
            f"issue (json) failed:\nstdout={r_issue_j.stdout}\nstderr={r_issue_j.stderr}"
        )
        assert cert_json.is_file()
        assert cert_json.read_bytes().lstrip().startswith(b"{"), "expected JSON encoding"
        assert issue_hdr.is_file() and "kInlineCertModuleName" in issue_hdr.read_text(encoding="utf-8")

        # =====================================================================
        # 3. verify --json PASS for both Morphe and JSON certs
        # =====================================================================
        for label, cert_file in [("morphe", cert_morphe), ("json", cert_json)]:
            r_ver = _run([
                str(proofcert_bin), "verify",
                "--artifact", str(dendron_telos_archive),
                "--cert", str(cert_file),
                "--pub-key", str(pub_pem),
                "--key-id", "dendron-test-key-1",
                "--min-tier", "proven_kernel",
                "--json",
            ])
            assert r_ver.returncode == 0, f"verify ({label}) failed: {r_ver.stdout} {r_ver.stderr}"
            vdoc = json.loads(r_ver.stdout)
            assert vdoc["ok"] is True, vdoc
            assert vdoc["module_or_bundle"] == "dendron_proofcert", vdoc
            assert vdoc["tier"] == "proven_kernel", vdoc
            assert len(vdoc["artifact_sha256"]) == 64, vdoc
            assert vdoc["error"] == "", vdoc

            # Also verify with --key-id omitted (single pinned --pub-key mode)
            r_ver_nokid = _run([
                str(proofcert_bin), "verify",
                "--artifact", str(dendron_telos_archive),
                "--cert", str(cert_file),
                "--pub-key", str(pub_pem),
                "--min-tier", "proven_kernel",
                "--json",
            ])
            assert r_ver_nokid.returncode == 0, r_ver_nokid.stdout
            assert json.loads(r_ver_nokid.stdout)["ok"] is True

        # =====================================================================
        # 4. inspect --json parses cleanly and matches expected fields
        # =====================================================================
        r_insp = _run([str(proofcert_bin), "inspect", "--cert", str(cert_morphe), "--json"])
        assert r_insp.returncode == 0, f"inspect --json failed: {r_insp.stderr}"
        idoc = json.loads(r_insp.stdout)
        assert idoc["schema"] == "dendron.proofcert@1", idoc
        assert idoc["tier"] == "proven_kernel", idoc
        assert idoc["module_or_bundle"] == "dendron_proofcert", idoc
        assert any(s.startswith("z3") for s in idoc["solvers"]), idoc["solvers"]
        assert any(s.startswith("cvc5") for s in idoc["solvers"]), idoc["solvers"]
        assert idoc["vcs_passed"] == 32 and idoc["vcs_failed"] == 0, idoc
        assert idoc["tcb_externs"]["uncontracted"] == 0, idoc
        assert idoc["strength"]["strong"] > 0, idoc
        assert idoc["strength"]["partial"] == 0, idoc
        assert idoc["strength"]["unconstrained"] == 0, idoc
        assert idoc["strength"]["vacuous"] == 0, idoc
        assert idoc["issuer_key_id"] == "dendron-test-key-1", idoc
        assert len(idoc["signature_ed25519"]) == 128, idoc

        # Cross-check module-scoped smt2_bundle_sha256 directly against dual_solver_check.py
        ref_smt2_dir = td / "ref_smt2"
        r_ref_v = _run([
            str(telos_bin), "ws", "verify",
            "--dir", str(dendron_ws),
            "--emit-smt2", str(ref_smt2_dir),
            "--json",
        ])
        assert r_ref_v.returncode == 0, r_ref_v.stderr
        r_ref_d = _run([
            sys.executable, str(dual_solver_script),
            "--smt2-dir", str(ref_smt2_dir),
            "--cvc5", str(cvc5_bin),
            "--filter-prefix", "dendron_proofcert__",
            "--json",
        ])
        assert r_ref_d.returncode == 0, r_ref_d.stderr
        ref_dual = json.loads(r_ref_d.stdout)
        assert ref_dual["checked"] == idoc["vcs_passed"] == 32, (ref_dual, idoc)
        assert ref_dual["smt2_bundle_sha256"] == idoc["smt2_bundle_sha256"], (ref_dual, idoc)

        r_insp_txt = _run([str(proofcert_bin), "inspect", "--cert", str(cert_morphe)])
        assert r_insp_txt.returncode == 0 and "proven_kernel" in r_insp_txt.stdout

        # --module <nonexistent> must fail closed and NOT create output cert
        out_nonexistent = td / "nonexistent_mod.proofcert"
        r_nonex = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(dendron_ws),
            "--module", "no_such_module_xyz",
            "--artifact", str(dendron_telos_archive),
            "--tier", "verified_safe",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--out", str(out_nonexistent),
        ])
        assert r_nonex.returncode != 0, "issue with nonexistent --module must fail closed"
        assert not out_nonexistent.exists()

        # =====================================================================
        # 5. Tamper 1 byte in a copy of libdendron_telos.a -> verify FAIL
        # =====================================================================
        tampered_archive = td / "libdendron_telos_tampered.a"
        raw_ar = bytearray(dendron_telos_archive.read_bytes())
        raw_ar[len(raw_ar) // 2] ^= 0x01
        tampered_archive.write_bytes(bytes(raw_ar))

        r_tamp = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(tampered_archive),
            "--cert", str(cert_morphe),
            "--pub-key", str(pub_pem),
            "--key-id", "dendron-test-key-1",
            "--min-tier", "proven_kernel",
            "--json",
        ])
        assert r_tamp.returncode != 0, "tampered artifact must fail verification"
        assert json.loads(r_tamp.stdout)["ok"] is False

        # =====================================================================
        # 6. Wrong --pub-key / wrong --key-id / --require-specular -> verify FAIL
        # =====================================================================
        r_bad_pub = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(dendron_telos_archive),
            "--cert", str(cert_morphe),
            "--pub-key", str(other_pub),
            "--min-tier", "proven_kernel",
            "--json",
        ])
        assert r_bad_pub.returncode != 0 and json.loads(r_bad_pub.stdout)["ok"] is False

        r_bad_kid = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(dendron_telos_archive),
            "--cert", str(cert_morphe),
            "--pub-key", str(pub_pem),
            "--key-id", "wrong-key-id",
            "--min-tier", "proven_kernel",
            "--json",
        ])
        assert r_bad_kid.returncode != 0 and json.loads(r_bad_kid.stdout)["ok"] is False

        r_req_spec = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(dendron_telos_archive),
            "--cert", str(cert_morphe),
            "--pub-key", str(pub_pem),
            "--key-id", "dendron-test-key-1",
            "--min-tier", "proven_kernel",
            "--require-specular",
            "--json",
        ])
        assert r_req_spec.returncode != 0 and json.loads(r_req_spec.stdout)["ok"] is False

        # Positive check: issuing with --specular-json passes --require-specular
        spec_json = td / "specular.json"
        spec_json.write_text(
            json.dumps({
                "protocol": "DendronProofCert",
                "loop_b_ok": True,
                "distinct_states": 42,
                "loop_a_ok": True,
                "trace_actions": "Init->Verify->Admit",
                "telos_replay_ok": True,
            }),
            encoding="utf-8",
        )
        cert_spec = td / "dendron_proofcert_spec.proofcert"
        r_issue_spec = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(dendron_ws),
            "--module", "dendron_proofcert",
            "--artifact", str(dendron_telos_archive),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--specular-json", str(spec_json),
            "--out", str(cert_spec),
        ])
        assert r_issue_spec.returncode == 0, f"issue with specular failed: {r_issue_spec.stderr}"
        r_ver_spec = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(dendron_telos_archive),
            "--cert", str(cert_spec),
            "--pub-key", str(pub_pem),
            "--key-id", "dendron-test-key-1",
            "--min-tier", "proven_kernel",
            "--require-specular",
            "--json",
        ])
        assert r_ver_spec.returncode == 0 and json.loads(r_ver_spec.stdout)["ok"] is True

        # Negative --specular-json tests: loop_b_ok=false and missing required field must fail closed
        spec_fail_b = td / "specular_loop_b_false.json"
        spec_fail_b.write_text(
            json.dumps({
                "protocol": "DendronProofCert",
                "loop_b_ok": False,
                "distinct_states": 42,
                "loop_a_ok": True,
                "trace_actions": "Init->Verify",
                "telos_replay_ok": True,
            }),
            encoding="utf-8",
        )
        out_spec_fail_b = td / "spec_fail_b.proofcert"
        r_spec_fb = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(dendron_ws),
            "--module", "dendron_proofcert",
            "--artifact", str(dendron_telos_archive),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--specular-json", str(spec_fail_b),
            "--out", str(out_spec_fail_b),
        ])
        assert r_spec_fb.returncode != 0, "issue with specular loop_b_ok=false must fail closed"
        assert not out_spec_fail_b.exists()

        spec_missing = td / "specular_missing.json"
        spec_missing.write_text(
            json.dumps({
                "protocol": "DendronProofCert",
                "loop_b_ok": True,
                "distinct_states": 42,
                "loop_a_ok": True,
            }),
            encoding="utf-8",
        )
        out_spec_missing = td / "spec_missing.proofcert"
        r_spec_ms = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(dendron_ws),
            "--module", "dendron_proofcert",
            "--artifact", str(dendron_telos_archive),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--specular-json", str(spec_missing),
            "--out", str(out_spec_missing),
        ])
        assert r_spec_ms.returncode != 0, "issue with incomplete specular JSON must fail closed"
        assert not out_spec_missing.exists()

        # Symlink rejection on --cert, --artifact, --pub-key in verify
        sym_cert = td / "sym.proofcert"
        sym_cert.symlink_to(cert_morphe)
        r_sym_cert = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(dendron_telos_archive),
            "--cert", str(sym_cert),
            "--pub-key", str(pub_pem),
            "--min-tier", "proven_kernel",
            "--json",
        ])
        assert r_sym_cert.returncode != 0 and json.loads(r_sym_cert.stdout)["ok"] is False

        sym_art = td / "sym.a"
        sym_art.symlink_to(dendron_telos_archive)
        r_sym_art = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(sym_art),
            "--cert", str(cert_morphe),
            "--pub-key", str(pub_pem),
            "--min-tier", "proven_kernel",
            "--json",
        ])
        assert r_sym_art.returncode != 0 and json.loads(r_sym_art.stdout)["ok"] is False

        sym_pub = td / "sym_pub.pem"
        sym_pub.symlink_to(pub_pem)
        r_sym_pub = _run([
            str(proofcert_bin), "verify",
            "--artifact", str(dendron_telos_archive),
            "--cert", str(cert_morphe),
            "--pub-key", str(sym_pub),
            "--min-tier", "proven_kernel",
            "--json",
        ])
        assert r_sym_pub.returncode != 0 and json.loads(r_sym_pub.stdout)["ok"] is False

        # =====================================================================
        # 7. Issuing proven_kernel on unconstrained fn OR uncontracted extern -> FAIL closed
        # =====================================================================
        dummy_artifact = td / "dummy.a"
        dummy_artifact.write_bytes(b"!<arch>\ndummy-archive-payload\n")

        # 7a. Unconstrained public function (even when module is @verified_safe so telos verify passes!)
        ws_unconstrained = td / "ws_unconstrained"
        _write_ws(
            ws_unconstrained,
            "ws_unconstrained",
            "weak_mod",
            '(module "weak_mod"\n'
            '  (ir_version 10)\n'
            '  (fn "fn:weak_add" (name "weak_add") (export_c true) (vis public)\n'
            '    (params (x i64)) (ret i64) (effects)\n'
            '    (requires (gte (var x) (i64 0)) (lte (var x) (i64 100)))\n'
            '    (body (ret (add (var x) (i64 1)))))\n'
            ')\n',
        )
        out_weak = td / "weak_mod.proofcert"
        r_weak = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(ws_unconstrained),
            "--module", "weak_mod",
            "--artifact", str(dummy_artifact),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--out", str(out_weak),
        ])
        assert r_weak.returncode != 0, f"expected fail-closed on unconstrained fn: {r_weak.stdout}"
        assert not out_weak.exists(), "output cert must NOT be created on failed issue"

        # 7b. Uncontracted extern dependency
        ws_uncontracted = td / "ws_uncontracted"
        _write_ws(
            ws_uncontracted,
            "ws_uncontracted",
            "tcb_mod",
            '(module "tcb_mod"\n'
            '  (ir_version 10)\n'
            '  (extern "ext:opaque_c" (c_name "opaque_c") (params (x i32)) (ret i32) (effects ffi))\n'
            '  (fn "fn:call_opaque" (name "call_opaque") (export_c true) (vis public)\n'
            '    (params (x i32)) (ret i32) (effects ffi)\n'
            '    (ensures (eq (var result) (i32 0)))\n'
            '    (body\n'
            '      (let _tmp i32 (call_extern "ext:opaque_c" (var x)))\n'
            '      (ret (i32 0))))\n'
            ')\n',
        )
        out_tcb = td / "tcb_mod.proofcert"
        r_tcb = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(ws_uncontracted),
            "--module", "tcb_mod",
            "--artifact", str(dummy_artifact),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--out", str(out_tcb),
        ])
        assert r_tcb.returncode != 0, f"expected fail-closed on uncontracted extern: {r_tcb.stdout}"
        assert not out_tcb.exists(), "output cert must NOT be created on uncontracted extern"

        # 7c. Escaping .telos symlink inside workspace -> FAIL closed in issue
        outside_telos = td / "outside_escape.telos"
        outside_telos.write_text(
            '(module "esc_mod"\n'
            '  (ir_version 10)\n'
            '  (tier proven_kernel)\n'
            '  (fn "fn:id1" (name "id1") (export_c true) (vis public)\n'
            '    (params (x i64)) (ret i64) (effects)\n'
            '    (ensures (eq (var result) (var x)))\n'
            '    (body (ret (var x))))\n'
            ')\n',
            encoding="utf-8",
        )
        ws_escape = td / "ws_escape"
        _write_ws(
            ws_escape,
            "ws_escape",
            "good_mod",
            '(module "good_mod"\n'
            '  (ir_version 10)\n'
            '  (tier proven_kernel)\n'
            '  (fn "fn:id1" (name "id1") (export_c true) (vis public)\n'
            '    (params (x i64)) (ret i64) (effects)\n'
            '    (ensures (eq (var result) (var x)))\n'
            '    (body (ret (var x))))\n'
            ')\n',
        )
        (ws_escape / "modules" / "escaped.telos").symlink_to(outside_telos)
        out_esc = td / "escaped.proofcert"
        r_esc = _run([
            str(proofcert_bin), "issue",
            "--workspace", str(ws_escape),
            "--module", "good_mod",
            "--artifact", str(dummy_artifact),
            "--tier", "proven_kernel",
            "--priv-key", str(priv_pem),
            "--key-id", "dendron-test-key-1",
            "--telos-bin", str(telos_bin),
            "--cvc5-bin", str(cvc5_bin),
            "--out", str(out_esc),
        ])
        assert r_esc.returncode != 0, "escaping .telos symlink inside workspace must fail closed"
        assert not out_esc.exists()

        # =====================================================================
        # 8. emit-manifest-header -> compile C++20 program & verify_embedded_manifest
        # =====================================================================
        hdr_dir = td / "gen_hdr"
        hdr_dir.mkdir()
        manifest_hdr = hdr_dir / "dendron_proofcert_manifest.h"
        r_emit = _run([
            str(proofcert_bin), "emit-manifest-header",
            "--cert", str(cert_morphe),
            "--artifact", str(dendron_telos_archive),
            "--pub-key", str(pub_pem),
            "--key-id", "dendron-test-key-1",
            "--min-tier", "proven_kernel",
            "--symbol", "DendronKernel",
            "--out", str(manifest_hdr),
        ])
        assert r_emit.returncode == 0, f"emit-manifest-header failed: {r_emit.stdout} {r_emit.stderr}"
        assert manifest_hdr.is_file()

        # Compile and run a real C++20 program linking libdendron_proofcert.a
        cxx = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
        assert cxx is not None, "no C++ compiler found in PATH"

        verify_cpp = td / "verify_manifest_app.cpp"
        verify_cpp.write_text(
            '#include "dendron/proofcert.hpp"\n'
            '#include "dendron_proofcert_manifest.h"\n'
            '#include <fstream>\n'
            '#include <iostream>\n'
            '#include <sstream>\n'
            '#include <string>\n'
            '#include <vector>\n'
            'int main(int argc, char** argv) {\n'
            '    if (argc < 2) return 2;\n'
            '    std::ifstream ifs(argv[1]);\n'
            '    std::ostringstream ss;\n'
            '    ss << ifs.rdbuf();\n'
            '    auto tk = dendron::proofcert::TrustedKey::from_pem("dendron-test-key-1", ss.str());\n'
            '    if (!tk) { std::cerr << "bad pubkey\\n"; return 3; }\n'
            '    namespace emb = dendron::proofcert::embedded;\n'
            '    dendron::proofcert::ManifestEntry entry;\n'
            '    entry.name = std::string(emb::kDendronKernelModuleName);\n'
            '    entry.cert_bytes = std::span<const uint8_t>(emb::kDendronKernelCertBytes, emb::kDendronKernelCertLen);\n'
            '    entry.expected_artifact_sha256 = std::string(emb::kDendronKernelArtifactSha256);\n'
            '    std::vector<dendron::proofcert::ManifestEntry> entries{entry};\n'
            '    std::vector<dendron::proofcert::TrustedKey> roots{*tk};\n'
            '    std::string err;\n'
            '    if (!dendron::proofcert::ProofCertLoader::verify_embedded_manifest(\n'
            '            entries, roots, dendron::proofcert::ProofTier::ProvenKernel, &err)) {\n'
            '        std::cerr << "verify_embedded_manifest failed: " << err << "\\n";\n'
            '        return 4;\n'
            '    }\n'
            '    if (emb::kDendronKernelTier != "proven_kernel") return 5;\n'
            '    std::cout << "EMBEDDED_MANIFEST_OK " << emb::kDendronKernelModuleName << "\\n";\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )

        morphe_inc = dev_root / "project_morphe" / "include"
        if not morphe_inc.is_dir():
            morphe_inc = dev_root / "lib" / "lite3-cpp" / "include"
        if morphe_archive_arg and Path(morphe_archive_arg).is_file():
            morphe_lib = Path(morphe_archive_arg)
        elif (build_dir / "lite3-cpp" / "libmorphe.a").is_file():
            morphe_lib = build_dir / "lite3-cpp" / "libmorphe.a"
        else:
            morphe_lib = build_dir / "lite3-cpp" / "liblite3-cpp.a"
        assert morphe_lib.is_file(), f"missing Morphe archive at {morphe_lib}"

        verify_exe = td / "verify_manifest_app"
        compile_cmd = [
            cxx, "-std=c++20", "-Wall", "-Wextra", "-fno-rtti",
            f"-I{dendron_root / 'include'}",
            f"-I{morphe_inc}",
            f"-I{hdr_dir}",
            str(verify_cpp),
            str(build_dir / "libdendron_proofcert.a"),
            str(dendron_telos_archive),
            str(morphe_lib),
        ]
        morphe_telos_a = build_dir / "lite3-cpp" / "telos_out" / "morphe_telos" / "libmorphe_telos.a"
        if morphe_telos_a.is_file():
            compile_cmd.append(str(morphe_telos_a))
        compile_cmd.extend(["-lcrypto", "-ldl", "-lpthread", "-o", str(verify_exe)])

        r_cc = _run(compile_cmd)
        assert r_cc.returncode == 0, f"compiling manifest verifier failed:\nstdout={r_cc.stdout}\nstderr={r_cc.stderr}"
        r_run_app = _run([str(verify_exe), str(pub_pem)])
        assert r_run_app.returncode == 0, f"manifest verifier app failed: {r_run_app.stdout} {r_run_app.stderr}"
        assert "EMBEDDED_MANIFEST_OK dendron_proofcert" in r_run_app.stdout

        # Invalid --symbol must be rejected fail-closed
        for bad_sym in ["123bad", "bad-sym", "bad.sym"]:
            r_badsym = _run([
                str(proofcert_bin), "emit-manifest-header",
                "--cert", str(cert_morphe),
                "--artifact", str(dendron_telos_archive),
                "--pub-key", str(pub_pem),
                "--min-tier", "proven_kernel",
                "--symbol", bad_sym,
                "--out", str(hdr_dir / "bad_sym.h"),
            ])
            assert r_badsym.returncode != 0, f"invalid --symbol {bad_sym!r} must be rejected"
            assert not (hdr_dir / "bad_sym.h").exists()

        # emit-manifest-header failure must delete any stale regular header at --out!
        r_emit_fail = _run([
            str(proofcert_bin), "emit-manifest-header",
            "--cert", str(cert_morphe),
            "--artifact", str(dendron_telos_archive),
            "--pub-key", str(other_pub),
            "--min-tier", "proven_kernel",
            "--symbol", "DendronKernel",
            "--out", str(manifest_hdr),
        ])
        assert r_emit_fail.returncode != 0, "emit-manifest-header with wrong pubkey must fail"
        assert not manifest_hdr.exists(), "stale manifest header must be deleted on verification failure"

        # Symlink at --out must NOT be unlinked on emit-manifest-header failure!
        sym_out_target = td / "keep_me.h"
        sym_out_target.write_text("// preserve\n", encoding="utf-8")
        sym_out_hdr = hdr_dir / "sym_out.h"
        sym_out_hdr.symlink_to(sym_out_target)
        r_emit_sym_fail = _run([
            str(proofcert_bin), "emit-manifest-header",
            "--cert", str(cert_morphe),
            "--artifact", str(dendron_telos_archive),
            "--pub-key", str(other_pub),
            "--min-tier", "proven_kernel",
            "--symbol", "DendronKernel",
            "--out", str(sym_out_hdr),
        ])
        assert r_emit_sym_fail.returncode != 0
        assert os.path.islink(sym_out_hdr), "symlink at --out must NOT be unlinked on failure"
        assert sym_out_target.read_text(encoding="utf-8") == "// preserve\n"

        # =====================================================================
        # 9. Real CMake TelosMacros.cmake link-time attestation integration test
        # =====================================================================
        cmake_bin = shutil.which("cmake")
        assert cmake_bin is not None, "cmake not found in PATH"

        mini_ws = td / "mini_kernel_ws"
        _write_ws(
            mini_ws,
            "mini_kernel",
            "mini_kernel",
            '(module "mini_kernel"\n'
            '  (ir_version 10)\n'
            '  (tier proven_kernel)\n'
            '  (fn "fn:mini_add_pos" (name "mini_add_pos") (export_c true) (vis public)\n'
            '    (params (a i64) (b i64)) (ret i64) (effects)\n'
            '    (requires (gte (var a) (i64 0)) (lte (var a) (i64 1000))\n'
            '              (gte (var b) (i64 0)) (lte (var b) (i64 1000)))\n'
            '    (ensures (eq (var result) (add (var a) (var b))))\n'
            '    (body (ret (add (var a) (var b)))))\n'
            ')\n',
        )

        cmake_proj = td / "cmake_proj"
        cmake_proj.mkdir()
        (cmake_proj / "main.cpp").write_text(
            '#include "mini_kernel.h"\n'
            '#include "mini_kernel_proofcert_manifest.h"\n'
            '#include <iostream>\n'
            'int main() {\n'
            '    namespace emb = dendron::proofcert::embedded;\n'
            '    if (emb::kmini_kernel_Tier != "proven_kernel") return 1;\n'
            '    if (emb::kmini_kernel_ModuleName != "mini_kernel") return 2;\n'
            '    if (emb::kmini_kernel_CertLen == 0) return 3;\n'
            '    if (emb::kmini_kernel_ArtifactSha256.size() != 64) return 4;\n'
            '    const int64_t sum = mini_add_pos(19, 23);\n'
            '    if (sum != 42) return 5;\n'
            '    std::cout << "CMAKE_ATTESTED_OK sum=" << sum\n'
            '              << " tier=" << emb::kmini_kernel_Tier << "\\n";\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        (cmake_proj / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.20)\n'
            'project(mini_kernel_attest_test LANGUAGES CXX)\n'
            'set(CMAKE_CXX_STANDARD 20)\n'
            'set(CMAKE_CXX_STANDARD_REQUIRED ON)\n'
            f'include("{telos_macros.as_posix()}")\n'
            'set(TEST_TRUST_ROOT "" CACHE FILEPATH "Trust root pubkey PEM")\n'
            'set(TEST_PROOF_TIER "proven_kernel" CACHE STRING "Proof tier")\n'
            'telos_add_library(mini_kernel\n'
            f'    WORKSPACE "{mini_ws.as_posix()}"\n'
            '    OPT O2\n'
            '    PROOF_TIER "${TEST_PROOF_TIER}"\n'
            f'    PROOF_KEY "{priv_pem.as_posix()}"\n'
            '    PROOF_KEY_ID "dendron-test-key-1"\n'
            '    PROOF_TRUST_ROOT "${TEST_TRUST_ROOT}"\n'
            '    PROOF_CERT_VERIFY\n'
            '    PROOF_MODULE mini_kernel\n'
            f'    PROOFCERT_BIN "{proofcert_bin.as_posix()}"\n'
            f'    TELOS_BIN "{telos_bin.as_posix()}"\n'
            f'    CVC5_BIN "{cvc5_bin.as_posix()}"\n'
            ')\n'
            'add_executable(mini_app main.cpp)\n'
            'target_link_libraries(mini_app PRIVATE mini_kernel)\n',
            encoding="utf-8",
        )

        # 9a. Happy path: matching trust root -> configure + build + run PASS
        cmake_build_ok = td / "cmake_build_ok"
        r_cfg_ok = _run([
            cmake_bin, "-S", str(cmake_proj), "-B", str(cmake_build_ok),
            f"-DTEST_TRUST_ROOT={pub_pem}",
        ])
        assert r_cfg_ok.returncode == 0, f"cmake configure (ok) failed:\n{r_cfg_ok.stdout}\n{r_cfg_ok.stderr}"
        r_bld_ok = _run([cmake_bin, "--build", str(cmake_build_ok)])
        assert r_bld_ok.returncode == 0, f"cmake build (ok) failed:\n{r_bld_ok.stdout}\n{r_bld_ok.stderr}"
        mini_app_ok = cmake_build_ok / "mini_app"
        assert mini_app_ok.is_file()
        r_mini = _run([str(mini_app_ok)])
        assert r_mini.returncode == 0, f"mini_app run failed: {r_mini.stdout} {r_mini.stderr}"
        assert "CMAKE_ATTESTED_OK sum=42 tier=proven_kernel" in r_mini.stdout

        # 9b. Mismatched trust root -> configure succeeds, cmake --build MUST FAIL!
        cmake_build_bad = td / "cmake_build_bad"
        r_cfg_bad = _run([
            cmake_bin, "-S", str(cmake_proj), "-B", str(cmake_build_bad),
            f"-DTEST_TRUST_ROOT={other_pub}",
        ])
        assert r_cfg_bad.returncode == 0, f"cmake configure (bad trust root) failed:\n{r_cfg_bad.stderr}"
        r_bld_bad = _run([cmake_bin, "--build", str(cmake_build_bad)])
        assert r_bld_bad.returncode != 0, (
            f"cmake build with mismatched trust root MUST fail!\nstdout={r_bld_bad.stdout}\nstderr={r_bld_bad.stderr}"
        )
        assert not (cmake_build_bad / "mini_app").exists(), (
            "mini_app must NOT be linked when ProofCert verification fails"
        )

        # 9c. Invalid PROOF_TIER -> cmake configure MUST fail closed!
        cmake_build_badtier = td / "cmake_build_badtier"
        r_cfg_tier = _run([
            cmake_bin, "-S", str(cmake_proj), "-B", str(cmake_build_badtier),
            f"-DTEST_TRUST_ROOT={pub_pem}",
            "-DTEST_PROOF_TIER=bogus_tier",
        ])
        assert r_cfg_tier.returncode != 0, "cmake configure with bogus PROOF_TIER must fail closed"

        # 9d. Standalone PROOF_TIER without PROOF_KEY/PROOF_TRUST_ROOT -> cmake configure MUST fail!
        cmake_proj_standalone = td / "cmake_proj_standalone"
        cmake_proj_standalone.mkdir()
        (cmake_proj_standalone / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.20)\n'
            'project(standalone_tier_test LANGUAGES CXX)\n'
            f'include("{telos_macros.as_posix()}")\n'
            'telos_add_library(mini_kernel\n'
            f'    WORKSPACE "{mini_ws.as_posix()}"\n'
            '    PROOF_TIER proven_kernel\n'
            f'    TELOS_BIN "{telos_bin.as_posix()}"\n'
            ')\n',
            encoding="utf-8",
        )
        r_cfg_standalone = _run([cmake_bin, "-S", str(cmake_proj_standalone), "-B", str(td / "cmake_build_standalone")])
        assert r_cfg_standalone.returncode != 0, "standalone PROOF_TIER without PROOF_KEY/PROOF_TRUST_ROOT must fail"

        # 9e. Verify-only mode (PROOF_CERT + PROOF_CERT_VERIFY without PROOF_KEY) -> PASS;
        #     and verify-only mode WITHOUT PROOF_CERT -> configure FAIL!
        cmake_proj_vo = td / "cmake_proj_verify_only"
        cmake_proj_vo.mkdir()
        shutil.copy2(cmake_proj / "main.cpp", cmake_proj_vo / "main.cpp")
        pre_out_dir = cmake_build_ok / "telos_out" / "mini_kernel"
        pre_cert = pre_out_dir / "libmini_kernel.a.proofcert"
        assert pre_cert.is_file()
        (cmake_proj_vo / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.20)\n'
            'project(verify_only_test LANGUAGES CXX)\n'
            'set(CMAKE_CXX_STANDARD 20)\n'
            'set(CMAKE_CXX_STANDARD_REQUIRED ON)\n'
            f'include("{telos_macros.as_posix()}")\n'
            'set(TEST_CERT "" CACHE FILEPATH "Pre-issued ProofCert")\n'
            'set(_cert_args "")\n'
            'if(TEST_CERT)\n'
            '    list(APPEND _cert_args PROOF_CERT "${TEST_CERT}")\n'
            'endif()\n'
            'telos_add_library(mini_kernel\n'
            f'    WORKSPACE "{mini_ws.as_posix()}"\n'
            f'    OUTPUT_DIR "{pre_out_dir.as_posix()}"\n'
            '    OPT O2\n'
            '    PROOF_TIER proven_kernel\n'
            f'    PROOF_TRUST_ROOT "{pub_pem.as_posix()}"\n'
            '    PROOF_CERT_VERIFY\n'
            '    ${_cert_args}\n'
            f'    PROOFCERT_BIN "{proofcert_bin.as_posix()}"\n'
            f'    TELOS_BIN "{telos_bin.as_posix()}"\n'
            ')\n'
            'add_executable(mini_app main.cpp)\n'
            'target_link_libraries(mini_app PRIVATE mini_kernel)\n',
            encoding="utf-8",
        )
        # Missing PROOF_CERT in verify-only mode must fail at configure time
        r_cfg_vo_miss = _run([cmake_bin, "-S", str(cmake_proj_vo), "-B", str(td / "cmake_build_vo_miss")])
        assert r_cfg_vo_miss.returncode != 0, "verify-only mode without PROOF_CERT must fail at configure time"

        # With pre-issued PROOF_CERT: configure + build + run PASS
        cmake_build_vo = td / "cmake_build_vo_ok"
        r_cfg_vo = _run([
            cmake_bin, "-S", str(cmake_proj_vo), "-B", str(cmake_build_vo),
            f"-DTEST_CERT={pre_cert}",
        ])
        assert r_cfg_vo.returncode == 0, f"verify-only configure failed:\n{r_cfg_vo.stderr}"
        r_bld_vo = _run([cmake_bin, "--build", str(cmake_build_vo)])
        assert r_bld_vo.returncode == 0, f"verify-only build failed:\n{r_bld_vo.stdout}\n{r_bld_vo.stderr}"
        r_run_vo = _run([str(cmake_build_vo / "mini_app")])
        assert r_run_vo.returncode == 0 and "CMAKE_ATTESTED_OK sum=42 tier=proven_kernel" in r_run_vo.stdout

        # 9f. Hyphenated CMake target (`mini-kernel`) -> clean non-`__` identifier (`kmini_kernel_ModuleName`)
        cmake_proj_hyph = td / "cmake_proj_hyph"
        cmake_proj_hyph.mkdir()
        (cmake_proj_hyph / "main.cpp").write_text(
            '#include "mini-kernel.h"\n'
            '#include "mini-kernel_proofcert_manifest.h"\n'
            '#include <iostream>\n'
            'int main() {\n'
            '    namespace emb = dendron::proofcert::embedded;\n'
            '    if (emb::kmini_kernel_Tier != "proven_kernel") return 1;\n'
            '    if (emb::kmini_kernel_ModuleName != "mini_kernel") return 2;\n'
            '    if (mini_add_pos(20, 22) != 42) return 3;\n'
            '    std::cout << "HYPHEN_OK\\n";\n'
            '    return 0;\n'
            '}\n',
            encoding="utf-8",
        )
        (cmake_proj_hyph / "CMakeLists.txt").write_text(
            'cmake_minimum_required(VERSION 3.20)\n'
            'project(hyph_test LANGUAGES CXX)\n'
            'set(CMAKE_CXX_STANDARD 20)\n'
            'set(CMAKE_CXX_STANDARD_REQUIRED ON)\n'
            f'include("{telos_macros.as_posix()}")\n'
            'telos_add_library(mini-kernel\n'
            f'    WORKSPACE "{mini_ws.as_posix()}"\n'
            '    OPT O2\n'
            '    PROOF_TIER proven_kernel\n'
            f'    PROOF_KEY "{priv_pem.as_posix()}"\n'
            '    PROOF_KEY_ID "dendron-test-key-1"\n'
            f'    PROOF_TRUST_ROOT "{pub_pem.as_posix()}"\n'
            '    PROOF_CERT_VERIFY\n'
            '    PROOF_MODULE mini_kernel\n'
            f'    PROOFCERT_BIN "{proofcert_bin.as_posix()}"\n'
            f'    TELOS_BIN "{telos_bin.as_posix()}"\n'
            f'    CVC5_BIN "{cvc5_bin.as_posix()}"\n'
            ')\n'
            'add_executable(hyph_app main.cpp)\n'
            'target_link_libraries(hyph_app PRIVATE mini-kernel)\n',
            encoding="utf-8",
        )
        cmake_build_hyph = td / "cmake_build_hyph"
        r_cfg_h = _run([cmake_bin, "-S", str(cmake_proj_hyph), "-B", str(cmake_build_hyph)])
        assert r_cfg_h.returncode == 0, f"hyphenated configure failed:\n{r_cfg_h.stderr}"
        r_bld_h = _run([cmake_bin, "--build", str(cmake_build_hyph)])
        assert r_bld_h.returncode == 0, f"hyphenated build failed:\n{r_bld_h.stdout}\n{r_bld_h.stderr}"
        hyph_hdr = cmake_build_hyph / "telos_out" / "mini-kernel" / "mini-kernel_proofcert_manifest.h"
        assert "__" not in hyph_hdr.read_text(encoding="utf-8"), "generated header must not contain reserved '__' identifiers"
        r_run_h = _run([str(cmake_build_hyph / "hyph_app")])
        assert r_run_h.returncode == 0 and "HYPHEN_OK" in r_run_h.stdout

    print("PASS test_proofcert_cli")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
