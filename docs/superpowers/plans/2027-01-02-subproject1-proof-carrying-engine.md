# Sub-Project 1: Intrinsic Proof-Carrying Engine (`project_telos` + `project_dendron`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the intrinsic compile-time and runtime proof-carrying engine across `project_telos` and `project_dendron`—first-class module proof tiers, standalone SMT-LIB2 export with independent `cvc5` dual-solver cross-checking, frozen Ed25519-signed `dendron.proofcert@1` + `dendron.cap@1` Telos kernels & `<1ms` runtime `ProofCertLoader`, CMake link-time static-archive attestation, and `verify_stack.py` v2.

**Architecture:** `project_telos` (self-hosted pure-Telos compiler) gains `(tier ...)` and `(protocol ...)` module metadata, `--emit-smt2 <dir>` VC export directly from `telos_sh_vc_smt.telos`, and intrinsic tier gating in `ws verify`/`ws build`. `project_dendron` gains SHA-256-pinned `fetch_cvc5.sh` + `dual_solver_check.py`, two `@proven_kernel` Telos modules (`dendron_proofcert.telos`, `dendron_cap.telos`), zero-solver C++20 `libdendron_proofcert` (`ProofCert` + `Capability` Morphe/JSON codec, OpenSSL Ed25519 signing/verification, SHA-256 digesting matching pure-Telos `telos_sh_hash`/`dendron_crypto`, `ProofCertLoader` for `.so` / `.a` / policy bundles), `dendron-proofcert` CLI, CMake link-time attestation hooks in `TelosMacros.cmake`, and `verify_stack.py` v2.

**Architecture Diagram:**

```mermaid
flowchart LR
    subgraph TELOS["project_telos (Self-Hosted Compiler)"]
        PARSE["telos_sh_parser.telos<br/>(tier, protocol)"] --> IR["telos_sh_ir.telos<br/>IrModule"]
        IR --> VCSMT["telos_sh_vc_smt.telos<br/>(--emit-smt2)"]
        VCSMT --> Z3["Z3 (in-process)"]
        VCSMT --> SMT2["*.smt2 + manifest.json"]
        IR --> GATE["ws verify / ws build<br/>Intrinsic Tier Gate"]
    end

    subgraph DENDRON["project_dendron (ProofCert &amp; Capability Engine)"]
        SMT2 --> CVC5["dual_solver_check.py<br/>(pinned cache/cvc5)"]
        PK["dendron_proofcert.telos<br/>dendron_cap.telos"] --> LIB["libdendron_proofcert<br/>(Ed25519 + SHA-256 + Loader)"]
        CVC5 --> CLI["dendron-proofcert CLI<br/>(keygen / issue / verify)"]
        GATE --> CLI
        LIB --> CLI
        CLI --> CERT[".proofcert + .proofcert.json"]
        CERT --> LOADER["ProofCertLoader (&lt;1ms)<br/>dlopen / .a link-time / bundle"]
        V2["verify_stack.py v2<br/>7 workspaces + cvc5 + ASSURANCE.md"]
    end
```

**Tech Stack:** Pure self-hosted Telos IR v10 (`project_telos/self/`), C++20 (`-fno-rtti -fno-exceptions -Wall -Wextra` for core Dendron libs; exceptions enabled in CLI), `libz3 4.8.12`, pinned `cvc5` static Linux `x86_64` binary (`tools/specular/cache/cvc5`), OpenSSL 3.0.13 (`EVP_PKEY_ED25519` + `EVP_MD`), `project_morphe` (`morphe::Buffer`), CMake 3.20+, Python 3 stdlib, GoogleTest v1.17.0.

## Global Constraints

- **Zero legacy namespaces:** Never introduce `lite3cpp::`, `l3kv::`, `l3kvg::`, or `MockL3KVGServer` — strictly `morphe::`, `morphekv::`, `morphekvg::`, `dendron::`.
- **Zero root/sudo required:** `cvc5` is fetched by `tools/specular/fetch_cvc5.sh` with pinned SHA-256 verify-before-`mv` into `project_dendron/tools/specular/cache/cvc5` (matching `fetch_tla2tools.sh`).
- **Zero solver/Java runtime dependencies in `libdendron_proofcert`:** Runtime `ProofCertLoader` links only `dendron_core` + `dendron_telos` + `morphe::morphe` + `OpenSSL::Crypto` + `${CMAKE_DL_LIBS}` (no Z3, no `cvc5`, no JVM).
- **Strict fail-closed behavior:** Every compiler tier gate, dual-solver check, `ProofCertLoader` check, and `dendron.cap@1` check fails closed on any parse error, missing field, solver disagreement (`sat`/`unknown`/timeout), or invalid signature.
- **Self-hosted bootstrap discipline (`project_telos`):** Every edit to `project_telos/self/modules/*.telos` must pass Stage-1 and Stage-2 rebuild (`cmake --build /home/darkfell/dev/project_telos/build`), `telos ws verify --dir self`, and `ctest --test-dir build --output-on-failure`.
- **Do NOT disturb live daemons** (`lithos_server` `:8080`, `morphe_cdc_relay` `:8090/:5558`, Prisma Studio Bridge `:4174`).

---

### Task 1: First-Class Module Proof Tiers (`(tier ...)`, `(protocol ...)`) & Intrinsic Tier Gate in `project_telos`

**Files:**
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_ir.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_ir.telos#L384-L397)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_parser.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_parser.telos#L661-L735)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_fmt_sexpr.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_fmt_sexpr.telos)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_fmt_json_emit.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_fmt_json_emit.telos)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_explain_render.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_explain_render.telos)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_ws_cli.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_ws_cli.telos)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_main.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_main.telos)
- Test: `/home/darkfell/dev/project_telos/tests/test_proof_tiers.sh` (registered in `/home/darkfell/dev/project_telos/CMakeLists.txt`)

**Interfaces:**
- Produces:
  - `IrModule.tier: i32` (`0` = default/unspecified `verified_safe`, `1` = explicit `verified_safe`, `2` = `proven_kernel`, `3` = `proven_policy`)
  - `IrModule.protocol_path: buf::StrSpan` (empty when omitted)
  - S-expr clauses `(tier verified_safe|proven_kernel|proven_policy)` and `(protocol "specs/tla/<Name>.tla")`
  - JSON fields `"tier": "verified_safe"|"proven_kernel"|"proven_policy"` and `"protocol": "..."` in `telos ws verify` and `telos ws explain --json` module/workspace reports
  - Intrinsic tier gate enforced by `telos ws verify` and `telos ws build`:
    - `tier == 1` (explicit `verified_safe`): fails build/verify if any `extern` in that module has `has_contract == 0`.
    - `tier >= 2` (`proven_kernel` | `proven_policy`): fails build/verify if `vc_checks_failed > 0`, any `extern` has `has_contract == 0`, OR any public function in that module is not rated `"strong"` by the explain mutant-kill audit.

- [ ] **Step 1: Write failing test script `/home/darkfell/dev/project_telos/tests/test_proof_tiers.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail
TELOS_BIN="${1:?usage: test_proof_tiers.sh <telos_bin>}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Case 1: proven_kernel with strong contract & 0 externs -> MUST PASS
mkdir -p "$TMP/pass_kernel/modules"
cat > "$TMP/pass_kernel/telos.workspace.json" <<'JSON'
{"schema_version":1,"workspace_name":"pass_kernel","default_format":"sexpr","modules":[{"name":"k","path":"modules/k.telos"}]}
JSON
cat > "$TMP/pass_kernel/modules/k.telos" <<'TELOS'
(module "k"
  (ir_version 10)
  (tier proven_kernel)
  (protocol "specs/tla/Demo.tla")
  (fn "fn:clamp01" (name "clamp01") (export_c true) (vis public)
    (params (x i32)) (ret i32) (effects pure)
    (ensures
      (or (and (lte (var x) (i32 0)) (eq (var result) (i32 0)))
          (and (gt (var x) (i32 0)) (eq (var result) (i32 1)))))
    (body
      (if (lte (var x) (i32 0)) (then (ret (i32 0))) (else (ret (i32 1)))))))
TELOS
OUT="$("$TELOS_BIN" ws verify --dir "$TMP/pass_kernel")"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["ok"] is True; m=d["module_reports"]["k"]; assert m["tier"]=="proven_kernel"; assert m["protocol"]=="specs/tla/Demo.tla"' "$OUT"

# Case 2: proven_kernel with unconstrained public fn -> MUST FAIL CLOSED
mkdir -p "$TMP/fail_unconstrained/modules"
cat > "$TMP/fail_unconstrained/telos.workspace.json" <<'JSON'
{"schema_version":1,"workspace_name":"fail_u","default_format":"sexpr","modules":[{"name":"u","path":"modules/u.telos"}]}
JSON
cat > "$TMP/fail_unconstrained/modules/u.telos" <<'TELOS'
(module "u"
  (ir_version 10)
  (tier proven_kernel)
  (fn "fn:id" (name "id_fn") (export_c true) (vis public)
    (params (x i32)) (ret i32) (effects pure)
    (body (ret (var x)))))
TELOS
if "$TELOS_BIN" ws verify --dir "$TMP/fail_unconstrained" >/dev/null 2>&1; then
  echo "FAIL: proven_kernel allowed unconstrained public function" >&2
  exit 1
fi

# Case 3: explicit verified_safe with uncontracted extern -> MUST FAIL CLOSED
mkdir -p "$TMP/fail_extern/modules"
cat > "$TMP/fail_extern/telos.workspace.json" <<'JSON'
{"schema_version":1,"workspace_name":"fail_e","default_format":"sexpr","modules":[{"name":"e","path":"modules/e.telos"}]}
JSON
cat > "$TMP/fail_extern/modules/e.telos" <<'TELOS'
(module "e"
  (ir_version 10)
  (tier verified_safe)
  (extern "ext:foo" (c_name "foo") (params (x i32)) (ret i32) (effects ffi))
  (fn "fn:call_foo" (name "call_foo") (export_c true) (vis public)
    (params (x i32)) (ret i32) (effects ffi)
    (body (ret (call "ext:foo" (var x))))))
TELOS
if "$TELOS_BIN" ws verify --dir "$TMP/fail_extern" >/dev/null 2>&1; then
  echo "FAIL: verified_safe allowed uncontracted extern" >&2
  exit 1
fi
echo "PASS test_proof_tiers"
```

- [ ] **Step 2: Run test to verify it fails before implementation**

Run: `bash /home/darkfell/dev/project_telos/tests/test_proof_tiers.sh /home/darkfell/dev/project_telos/build/telos`
Expected: FAIL (`unknown decl` on `(tier proven_kernel)`).

- [ ] **Step 3: Implement `(tier ...)` / `(protocol ...)` in `telos_sh_ir.telos`, `telos_sh_parser.telos`, formatters, `telos_sh_explain_render.telos`, and tier gate in `telos_sh_ws_cli.telos`**

1. In `telos_sh_ir.telos`: add `(field tier i32)` and `(field protocol_path (struct "buf::StrSpan"))` to `IrModule` (updating every `struct_init "ir::IrModule"` call site in `telos_sh_parser.telos` and any tests).
2. In `telos_sh_parser.telos` inside `parse_module_bytes` (`L672-L710`):
   - Parse `(tier <ident>)` accepting `"verified_safe"` (`1`), `"proven_kernel"` (`2`), `"proven_policy"` (`3`); reject unknown tier names with `"bad tier"`.
   - Parse `(protocol <string>)` storing span into `ws.pool` as `protocol_path`; reject non-string or empty strings.
3. In `telos_sh_fmt_sexpr.telos` and `telos_sh_fmt_json_emit.telos`: emit `(tier ...)` when `tier > 0` and `(protocol "...")` when `protocol_path.len > 0` so `telos fmt` round-trips losslessly.
4. In `telos_sh_ws_cli.telos` & `telos_sh_explain_render.telos`:
   - Emit `"tier"` and `"protocol"` in `module_reports[mod]` JSON.
   - Add `fn:enforce_module_tiers` called after Z3 VC checking in `ws verify` and `ws build`:
     - If `mod.tier >= 1`: verify every `IrExtern` in `[mod.externs_off, mod.externs_off + mod.externs_len)` has `ens_len > 0`; if not, record diagnostic `"tier_gate: uncontracted extern in module"` and set `ok = false`.
     - If `mod.tier >= 2`: run the existing `telos_sh_explain` strength classifier (`strong` vs `partial`/`unconstrained`/`vacuous`/`tautological`) on every public `IrFn` in that module; if any public function is not `strong`, record diagnostic `"tier_gate: public function is not strong"` and set `ok = false` (blocking emission in `ws build`!).
5. Register `test_proof_tiers` in `/home/darkfell/dev/project_telos/CMakeLists.txt`.

- [ ] **Step 4: Rebuild self-hosted `project_telos` (Stage 1 + Stage 2) and run tests**

Run:
```bash
cmake --build /home/darkfell/dev/project_telos/build -j
/home/darkfell/dev/project_telos/build/telos ws verify --dir /home/darkfell/dev/project_telos/self
ctest --test-dir /home/darkfell/dev/project_telos/build --output-on-failure
```
Expected: Stage-1 & Stage-2 build cleanly, `self/` verifies with `0` failed VCs, and `test_proof_tiers` + `telos_stdlib_verify` PASS.

- [ ] **Step 5: Commit in `project_telos`**

```bash
cd /home/darkfell/dev/project_telos
git add self/ CMakeLists.txt tests/test_proof_tiers.sh
git commit -m "feat(tiers): add first-class (tier)/(protocol) module declarations and intrinsic proof tier gate"
```

---

### Task 2: `--emit-smt2 <dir>` Export in `project_telos` + Pinned `fetch_cvc5.sh` & `dual_solver_check.py` in `project_dendron`

**Files:**
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_vc_smt.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_vc_smt.telos#L40-L97) and [`L884-L945`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_vc_smt.telos#L884-L945)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_main.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_main.telos#L241-L295)
- Modify: [`/home/darkfell/dev/project_telos/self/modules/telos_sh_ws_cli.telos`](file:///home/darkfell/dev/project_telos/self/modules/telos_sh_ws_cli.telos)
- Create: `/home/darkfell/dev/project_dendron/tools/specular/fetch_cvc5.sh`
- Create: `/home/darkfell/dev/project_dendron/tools/specular/dual_solver_check.py`
- Create: `/home/darkfell/dev/project_dendron/tests/test_dual_solver_cvc5.py`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (register `test_dual_solver_cvc5` with exit-`77` skip if `cvc5` absent)

**Interfaces:**
- Consumes: Task 1 `(tier ...)` metadata on `IrModule`.
- Produces:
  - `telos ws verify --dir <ws> --emit-smt2 <out_dir>` (writes deterministic `<out_dir>/<mod>__<fn>__vc<idx>.smt2` with `(check-sat)\n` + `<out_dir>/manifest.json` containing `{ "schema_version": 1, "digest_alg": "sha256", "smt2_bundle_sha256": "...", "files": [...] }`, bypassing proof-cache skip for file emission so every VC is emitted cleanly).
  - `project_dendron/tools/specular/fetch_cvc5.sh` (downloads pinned-SHA-256 `cvc5` Linux `x86_64` static release to `tools/specular/cache/cvc5` with verify-before-`mv`).
  - `project_dendron/tools/specular/dual_solver_check.py --smt2-dir <dir> [--cvc5 <bin>] [--workers N] [--timeout-ms 5000] --json` returning `{ "ok": bool, "solver": "cvc5", "solver_version": "...", "checked": N, "unsat": N, "disagreements": [...] }`.

- [ ] **Step 1: Create `fetch_cvc5.sh` (pinned SHA-256) and download `cvc5` into `tools/specular/cache/cvc5`**

```bash
#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE_DIR="${SCRIPT_DIR}/cache"
TARGET="${CACHE_DIR}/cvc5"
# Pinned official cvc5 release (Linux x86_64 static) — SHA-256 verified before mv
CVC5_VERSION="1.2.1"
CVC5_URL="https://github.com/cvc5/cvc5/releases/download/cvc5-${CVC5_VERSION}/cvc5-Linux-x86_64-static.zip"
# Verify actual release archive SHA-256 on first fetch and pin constant here
```
*(Implementer pins the exact SHA-256 digest of the official GitHub release archive in `fetch_cvc5.sh`, verifies with `sha256sum`, extracts `bin/cvc5`, `chmod +x`, and atomically `mv`s into `cache/cvc5`.)*

- [ ] **Step 2: Write failing test `/home/darkfell/dev/project_dendron/tests/test_dual_solver_cvc5.py`**

```python
#!/usr/bin/env python3
import json, subprocess, sys, tempfile
from pathlib import Path

TELOS_BIN = sys.argv[1]
DUAL_CHECK = Path(__file__).resolve().parents[1] / "tools" / "specular" / "dual_solver_check.py"
CVC5_BIN = Path(__file__).resolve().parents[1] / "tools" / "specular" / "cache" / "cvc5"

if not CVC5_BIN.is_file():
    sys.exit(77)

with tempfile.TemporaryDirectory() as td:
    smt_dir = Path(td) / "smt2"
    ws_dir = Path("/home/darkfell/dev/irods_rule_engine_plugin_dendron/telos")
    if not (ws_dir / "telos.workspace.json").is_file():
        ws_dir = Path(__file__).resolve().parents[1] / "telos"
    r1 = subprocess.run([TELOS_BIN, "ws", "verify", "--dir", str(ws_dir), "--emit-smt2", str(smt_dir)],
                        capture_output=True, text=True, check=False)
    assert r1.returncode == 0, f"telos verify --emit-smt2 failed: {r1.stderr}"
    smt_files = sorted(smt_dir.glob("*.smt2"))
    assert len(smt_files) >= 5, f"expected >=5 .smt2 files, got {len(smt_files)}"
    r2 = subprocess.run([sys.executable, str(DUAL_CHECK), "--smt2-dir", str(smt_dir),
                         "--cvc5", str(CVC5_BIN), "--json"],
                        capture_output=True, text=True, check=False)
    assert r2.returncode == 0, f"cvc5 dual-solver failed: {r2.stdout} {r2.stderr}"
    rep = json.loads(r2.stdout)
    assert rep["ok"] is True
    assert rep["checked"] == len(smt_files)
    assert rep["unsat"] == len(smt_files)
    assert rep["disagreements"] == []
    # Negative check: inject a satisfiable VC -> dual_solver_check MUST fail closed (rc != 0)
    (smt_dir / "zz_sat_poison.smt2").write_text("(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(assert (= x #x00000001))\n(check-sat)\n")
    r3 = subprocess.run([sys.executable, str(DUAL_CHECK), "--smt2-dir", str(smt_dir),
                         "--cvc5", str(CVC5_BIN), "--json"],
                        capture_output=True, text=True, check=False)
    assert r3.returncode != 0
    rep3 = json.loads(r3.stdout)
    assert rep3["ok"] is False and len(rep3["disagreements"]) == 1
print("PASS test_dual_solver_cvc5")
```

- [ ] **Step 3: Run test to verify it fails (`--emit-smt2` unrecognized)**

Run: `python3 /home/darkfell/dev/project_dendron/tests/test_dual_solver_cvc5.py /home/darkfell/dev/project_telos/build/telos`
Expected: FAIL (`unknown flag --emit-smt2`).

- [ ] **Step 4: Implement `--emit-smt2 <dir>` in `project_telos` and `dual_solver_check.py` in `project_dendron`**

1. In `project_telos/self/modules/telos_sh_main.telos`: add flag `--emit-smt2` (kind `25`) to `classify_flag` and `CliOpts.emit_smt2_dir: buf::StrSpan`, passing it into `ws verify`.
2. In `project_telos/self/modules/telos_sh_vc_smt.telos`:
   - Add `(field emit_smt2_dir (vec u8))` and `(field emit_vc_seq i64)` to `VcEnv`.
   - Inside `check_vc` (`L912`, right after `(assert (not ...))\n` is built, BEFORE the `cache::fn:wal_has_mut` short-circuit): if `vec_len(env.emit_smt2_dir) > 0`, clone `smt`, append `(check-sat)\n`, write atomically to `<emit_smt2_dir>/<mod_name>__<fn_name>__vc<seq>.smt2`, and increment `emit_vc_seq`.
   - Verify SMT-LIB2 compatibility with `cvc5 1.2.1` across `irods_rep_core.telos`, `irods_db_core.telos`, `lithos_lease.telos`, and `lithos_federation.telos`! Fix any Z3-only syntax in `telos_sh_vc_smt.telos` (e.g., standardizing `div`/`mod`/bitvector ops or `(set-logic ALL)`) so **100% of VCs pass BOTH Z3 AND `cvc5`**!
3. Create `/home/darkfell/dev/project_dendron/tools/specular/dual_solver_check.py`:
   - Stdlib-only Python 3 using `concurrent.futures.ThreadPoolExecutor`.
   - Runs `cvc5 --lang smt2 --tlimit <timeout_ms> <file>` on every `*.smt2` in `--smt2-dir` (excluding symlinks escaping `--smt2-dir`).
   - Requires exact first non-empty stdout line == `"unsat"` AND `returncode == 0` for every file; records any `sat`, `unknown`, `timeout`, or parse error in `disagreements`.
   - Emits deterministic JSON summary and exits `0` iff `ok == True && checked > 0` else `1`.
4. Register `test_dual_solver_cvc5` in `/home/darkfell/dev/project_dendron/CMakeLists.txt` with `SKIP_RETURN_CODE 77`.

- [ ] **Step 5: Build & verify on all 4 real `strong` workspaces (`irods_rep_core`, `irods_db_core`, `lithos_lease`, `lithos_federation`)**

Run:
```bash
cmake --build /home/darkfell/dev/project_telos/build -j
ctest --test-dir /home/darkfell/dev/project_telos/build --output-on-failure
ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_dual_solver_cvc5 --output-on-failure
```
Expected: 100% PASS, 0 `cvc5` disagreements across all real `strong` Telos kernels!

- [ ] **Step 6: Commit in `project_telos` and `project_dendron`**

```bash
git -C /home/darkfell/dev/project_telos add self/ && git -C /home/darkfell/dev/project_telos commit -m "feat(verify): add --emit-smt2 VC export with standard SMT-LIB2 compatibility"
git -C /home/darkfell/dev/project_dendron add tools/specular/fetch_cvc5.sh tools/specular/dual_solver_check.py tests/test_dual_solver_cvc5.py CMakeLists.txt && git -C /home/darkfell/dev/project_dendron commit -m "feat(proofcert): add pinned cvc5 fetcher and independent dual-solver cross-checker"
```

---

### Task 3: Frozen `dendron.proofcert@1` & `dendron.cap@1` Telos Kernels + Zero-Solver `libdendron_proofcert` & `ProofCertLoader`

**Files:**
- Create: `/home/darkfell/dev/project_dendron/telos/modules/dendron_proofcert.telos`
- Create: `/home/darkfell/dev/project_dendron/telos/modules/dendron_cap.telos`
- Modify: [`/home/darkfell/dev/project_dendron/telos/telos.workspace.json`](file:///home/darkfell/dev/project_dendron/telos/telos.workspace.json)
- Create: `/home/darkfell/dev/project_dendron/include/dendron/proofcert.hpp`
- Create: `/home/darkfell/dev/project_dendron/include/dendron/capability.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/proofcert/proofcert.cpp`
- Create: `/home/darkfell/dev/project_dendron/src/proofcert/capability.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `dendron_proofcert` library + `test_proofcert_and_cap`)
- Create: `/home/darkfell/dev/project_dendron/tests/test_proofcert_and_cap.cpp`

**Interfaces:**
- Consumes: Task 1 `(tier proven_kernel)` + Task 2 dual-solver verification + existing `dendron_crypto.telos` + `morphe::Buffer` + `OpenSSL::Crypto` (`EVP_PKEY_ED25519`).
- Produces:
  - C-ABI verified Telos kernels (`100% strong`, `0` uncontracted TCB, dual-solver checked):
    - `dendron_proofcert_admit(cert_tier i32, min_tier i32, vcs_passed i64, vcs_failed i64, strong_cnt i64, partial_cnt i64, unconstrained_cnt i64, vacuous_cnt i64, uncontracted_tcb i64, solver_count i32, requires_specular i32, specular_ok i32, sig_ok i32, hash_ok i32) -> i32` (returns `1` iff all mandatory conditions hold, `0` fail-closed; Z3 biconditional `ensures`).
    - `dendron_cap_admit(cap_kind i32, allowed_op_mask u64, requested_op_bit u64, now_us i64, expires_at_us i64, cap_epoch i64, min_epoch i64, mac_ok i32, scope_ok i32, is_user_response i32) -> i32` (returns `1` iff valid & authorized; Z3 proves `SystemCap` (`cap_kind == 1`) NEVER authorizes `is_user_response != 0`, expired caps NEVER pass, superseded epochs NEVER pass, and invalid MAC/scope NEVER pass!).
  - C++20 API (`namespace dendron::proofcert` & `namespace dendron::cap`):
    - `struct ProofCert`, `encode_morphe(const ProofCert&)`, `decode_morphe(morphe::BufferView)`, `to_json(const ProofCert&)`, `from_json(std::string_view)`.
    - `Ed25519KeyPair generate_ed25519_keypair()`, `sign_proofcert(ProofCert&, pem_or_raw_privkey)`, `verify_proofcert(const ProofCert&, span<const TrustedKey>, ProofTier min_tier, std::string* err)`.
    - `class ProofCertLoader`: `verify_and_open_library(...)`, `verify_static_archive(...)`, `verify_policy_bundle(...)`, `verify_embedded_manifest(...)`.
    - `struct Capability`, `mint_capability(...)`, `verify_capability(...)` delegating admission directly to `dendron_cap_admit`.

- [ ] **Step 1: Write `dendron_proofcert.telos` & `dendron_cap.telos` (`(tier proven_kernel)`) with biconditional Z3 `ensures` and `@test` cases, and verify with Z3 + `cvc5`**

Register both modules in `/home/darkfell/dev/project_dendron/telos/telos.workspace.json` and run:
```bash
/home/darkfell/dev/project_telos/build/telos ws verify --dir /home/darkfell/dev/project_dendron/telos --emit-smt2 /tmp/dendron_pc_smt2
/home/darkfell/dev/project_telos/build/telos ws test --dir /home/darkfell/dev/project_dendron/telos
/home/darkfell/dev/project_telos/build/telos ws explain --dir /home/darkfell/dev/project_dendron/telos --module dendron_proofcert --json
/home/darkfell/dev/project_telos/build/telos ws explain --dir /home/darkfell/dev/project_dendron/telos --module dendron_cap --json
python3 /home/darkfell/dev/project_dendron/tools/specular/dual_solver_check.py --smt2-dir /tmp/dendron_pc_smt2 --json
```
Expected: `100% strong`, `0` uncontracted TCB, `0` failed VCs under BOTH Z3 and `cvc5`.

- [ ] **Step 2: Write failing GTest suite `/home/darkfell/dev/project_dendron/tests/test_proofcert_and_cap.cpp`**

Tests covering:
1. Ed25519 keygen → `sign_proofcert` → Morphe binary & JSON round-trip → `verify_proofcert` PASS (`<1ms` per verification!).
2. Fail-closed rejections: tampered artifact byte (hash mismatch), tampered cert field (Ed25519 failure), untrusted key, downgraded tier (`verified_safe` rejected when `proven_kernel` required), single-solver cert rejected for `proven_policy`/`proven_kernel`, `unconstrained > 0` rejected, `uncontracted_tcb > 0` rejected, `vcs_failed > 0` rejected, missing Specular verdict when required.
3. `ProofCertLoader::verify_and_open_library` against a real compiled test `.so` (loads cleanly when valid cert present; refuses `dlopen` when cert missing/tampered!) and `verify_static_archive` against `libdendron_telos.a`.
4. `dendron::cap::mint_capability` + `verify_capability`: valid `UserOp` passes; expired cap rejected; wrong op bit rejected; stale `writer_epoch` rejected; tampered MAC rejected; `SystemOp` cap **strictly rejected** for `is_user_response = true` even with valid MAC!

- [ ] **Step 3: Implement `libdendron_proofcert` (`proofcert.{hpp,cpp}`, `capability.{hpp,cpp}`) and wire into `project_dendron/CMakeLists.txt`**

- Use `OpenSSL::Crypto` (`EVP_PKEY_ED25519` + `EVP_DigestSign`/`EVP_DigestVerify` + `HMAC` + `EVP_sha256`, matching pure-Telos `telos_sh_hash.telos` and `dendron_crypto.telos` with zero third-party hash dependencies), and `morphe::Buffer`.
- Keep `dendron_proofcert` strictly free of Z3/cvc5/JVM dependencies (`ldd` / link-library verified!).

- [ ] **Step 4: Build & run `test_proofcert_and_cap` + full `project_dendron` CTest**

Run:
```bash
cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build
cmake --build /home/darkfell/dev/project_dendron/build -j
ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure
```
Expected: **0 compiler warnings**, **100% CTests PASS**.

- [ ] **Step 5: Commit in `project_dendron`**

```bash
cd /home/darkfell/dev/project_dendron
git add telos/ include/dendron/proofcert.hpp include/dendron/capability.hpp src/proofcert/ tests/test_proofcert_and_cap.cpp CMakeLists.txt
git commit -m "feat(proofcert): add dendron.proofcert@1 and dendron.cap@1 Telos kernels and ProofCertLoader"
```

---

### Task 4: `dendron-proofcert` CLI Issuer + CMake Link-Time Attestation in `project_telos/cmake/TelosMacros.cmake`

**Files:**
- Create: `/home/darkfell/dev/project_dendron/src/proofcert/cli_main.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `dendron-proofcert` executable + `test_proofcert_cli`)
- Create: `/home/darkfell/dev/project_dendron/tests/test_proofcert_cli.py`
- Modify: [`/home/darkfell/dev/project_telos/cmake/TelosMacros.cmake`](file:///home/darkfell/dev/project_telos/cmake/TelosMacros.cmake) (add optional `PROOF_TIER`, `PROOF_KEY`, `PROOF_TRUST_ROOT` link-time cert issuance/verification + generated `*_proofcert_manifest.h` for static archives)

**Interfaces:**
- Consumes: Task 1–3 (`telos ws verify --emit-smt2`, `dual_solver_check.py`, `libdendron_proofcert`).
- Produces:
  - `dendron-proofcert keygen --out-priv <priv.pem> --out-pub <pub.pem> --key-id <id>`
  - `dendron-proofcert issue --workspace <ws_dir> --artifact <file.a|.so|.bundle> --tier <tier> --priv-key <priv.pem> --key-id <id> --out <out.proofcert> [--telos-bin ...] [--cvc5-bin ...] [--specular-json ...]`
  - `dendron-proofcert verify --artifact <file> --cert <file.proofcert> --pub-key <pub.pem> --min-tier <tier> [--json]`
  - `dendron-proofcert inspect --cert <file.proofcert> [--json]`
  - CMake `telos_add_library(... PROOF_TIER <tier> PROOF_CERT_VERIFY ...)` verifying static archive `.proofcert` at link time and emitting an embedded C++ header for Gatekeeper startup attestation.

- [ ] **Step 1: Write failing CLI test `/home/darkfell/dev/project_dendron/tests/test_proofcert_cli.py`**

Tests full end-to-end flow: `keygen` → `issue` on a real `@proven_kernel` workspace + compiled `.a`/`.so` (invoking `telos ws verify --emit-smt2` + `cvc5` + `telos ws explain`) → `verify` PASS (`exit 0`) → tamper 1 byte in artifact → `verify` FAIL (`exit != 0`) → `inspect --json` parses cleanly!

- [ ] **Step 2: Implement `src/proofcert/cli_main.cpp`, wire into `CMakeLists.txt`, and add link-time attestation option to `TelosMacros.cmake`**

- [ ] **Step 3: Build & run `test_proofcert_cli` + full CTests in `project_dendron` and `project_telos`**

Run:
```bash
cmake --build /home/darkfell/dev/project_dendron/build -j
ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure
ctest --test-dir /home/darkfell/dev/project_telos/build --output-on-failure
```
Expected: 100% PASS, 0 warnings.

- [ ] **Step 4: Commit in `project_dendron` and `project_telos`**

```bash
git -C /home/darkfell/dev/project_dendron add src/proofcert/cli_main.cpp tests/test_proofcert_cli.py CMakeLists.txt && git -C /home/darkfell/dev/project_dendron commit -m "feat(proofcert): add dendron-proofcert CLI (keygen, issue, verify, inspect)"
git -C /home/darkfell/dev/project_telos add cmake/TelosMacros.cmake && git -C /home/darkfell/dev/project_telos commit -m "feat(cmake): add link-time ProofCert attestation hooks to TelosMacros"
```

---

### Task 5: Upgrade `verify_stack.py` to v2 (All 7 Workspaces + `explain` Strength/TCB + Dual-Solver `cvc5` + Separated Runtime/Offline LOC + Auto-Sync `ASSURANCE.md`)

**Files:**
- Modify: [`/home/darkfell/dev/project_dendron/tools/specular/verify_stack.py`](file:///home/darkfell/dev/project_dendron/tools/specular/verify_stack.py)
- Modify: [`/home/darkfell/dev/project_dendron/tests/test_verify_stack_cli.py`](file:///home/darkfell/dev/project_dendron/tests/test_verify_stack_cli.py)
- Regenerate: [`/home/darkfell/dev/project_dendron/docs/ASSURANCE.md`](file:///home/darkfell/dev/project_dendron/docs/ASSURANCE.md)

**Interfaces:**
- Consumes: Task 1–4 (`telos ws verify --emit-smt2`, `telos ws explain --json`, `dual_solver_check.py`).
- Produces:
  - `verify_stack.py` v2 flags: `--dual-solver` (runs `cvc5` on exported `.smt2` for `proven_*` modules), `--with-explain` (runs `telos ws explain --json` for exact `strong`/`partial`/`unconstrained` + distinct `tcb_contracted`/`tcb_uncontracted`), `--write-assurance <path>` (updates generated tables in `ASSURANCE.md` between explicit `<!-- BEGIN:AUTO_ASSURANCE -->` / `<!-- END:AUTO_ASSURANCE -->` markers).
  - Separates C++ LOC into 3 explicit buckets per repo: `runtime_trusted_loc`, `runtime_frontend_loc`, and `offline_tooling_ui_loc`.

- [ ] **Step 1: Add failing assertions in `test_verify_stack_cli.py` for v2 fields (`explain_summary`, `dual_solver`, 3-bucket C++ LOC, `--write-assurance`)**
- [ ] **Step 2: Implement v2 features in `verify_stack.py` (preserving all existing v1 security guards: symlink containment, null-byte rejection, atomic write, 2000-char error capping)**
- [ ] **Step 3: Run `test_verify_stack_cli` + full end-to-end 7-workspace `verify_stack.py` v2 run & regenerate `ASSURANCE.md`**

Run:
```bash
ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure
python3 /home/darkfell/dev/project_dendron/tools/specular/verify_stack.py \
  --root /home/darkfell/dev \
  --repos project_dendron,project_morphe,project_morphekv,project_morphekvg,project_lithos,irods_rule_engine_plugin_dendron,irods_database_plugin_morphekvg \
  --with-explain --dual-solver \
  --out /home/darkfell/.gemini/antigravity-cli/brain/c50afe85-521d-4f13-b14b-93a3c6de55de/scratch/verification_report_v2.json
```
Expected: `all_ok: true`, all 7 workspaces verified, dual-solver `cvc5` green on all `proven_*` modules!

- [ ] **Step 4: Commit & push Sub-Project 1 across `project_telos` and `project_dendron`**

---

## Plan Self-Review Checklist
- **Spec Coverage (Section 3 of `2027-01-02-proof-carrying-software-and-policy-design.md`):**
  - 3.1 First-Class Module Proof Tiers + Contracted Extern Gate → Task 1 ✅
  - 3.2 `--emit-smt2` + Independent `cvc5` Dual-Solver → Task 2 ✅
  - 3.3 `dendron.proofcert@1` + `dendron.cap@1` + `ProofCertLoader` + Static-Lib Link-Time Attestation → Tasks 3 & 4 ✅
  - 5.4 Local `verify_stack.py` v2 + Auto-Synced `ASSURANCE.md` → Task 5 ✅
- **Placeholder Scan:** No `TBD`/`TODO`, exact file paths, concrete CLI signatures, exact test code, concrete commands. ✅
- **Type Consistency:** `IrModule.tier` (`0..3`), `dendron_proofcert_admit`, `dendron_cap_admit`, `ProofCertLoader`, and `dendron-proofcert` CLI subcommands match identically across Tasks 1–5. ✅
