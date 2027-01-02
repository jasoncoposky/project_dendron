# Design Specification: Unified Proof-Carrying Software & Computer-Actionable Policy System

**Date:** 2027-01-02  
**Status:** Validated Design (Ready for Implementation Planning)  
**Canonical Assurance Baseline:** [`docs/ASSURANCE.md`](../../ASSURANCE.md)  
**Scope:** `project_telos`, `project_dendron`, `project_morphe`, `project_morphekv`, `project_morphekvg`, `project_lithos`, `irods_rule_engine_plugin_dendron`, `irods_database_plugin_morphekvg`, `project_prisma`

---

## 1. Goal & End-to-End Theorem

Build a unified system that implements **both software and computer-actionable policy where both are mathematically proven by construction**, and where proof verification is an **intrinsic property of the compiler, artifact format, and runtime loader**—never an optional external step.

### Target Theorem (`T`)
> For every request, data is read, written, or deleted **only if** the active proven policy allows it, and every mandatory obligation executes before the effect or response completes.

Today, we prove `T₁` (decision correctness over all inputs) on the policy AST. Closing `T₁ ⇒ T` requires five explicit premises, each closed mathematically or structurally in this design:

| Premise | Meaning | Closure Mechanism in This Design |
|---|---|---|
| **P1 — Complete Mediation** | No code path touches data without passing the PEP decision | **Structural object-capability gate (`dendron.cap@1`):** raw vault/metastore I/O is private; public I/O requires an unforgeable capability minted *only* by the unified PEP (or scoped `SystemCap` for background workers), backed by `PepEnforcement.tla` and secondary Insight CPG checks |
| **P2 — Faithful Input Extraction** | Request fields handed to the PEP match the real request | **`@proven_kernel` `.telos` extraction (`lithos_pep_extract`)** with `100% strong` dual-solver contracts |
| **P3 — Faithful Obligation Enforcement** | Executed obligations & lenses match the decision's schedule | **`@proven_kernel` `.telos` obligation dispatcher (`lithos_pep_obligations`)** failing closed before capability minting / response projection |
| **P4 — Memory Isolation** | Unverified protocol parsers cannot overwrite proven decisions or steal vault/KMS keys | **Process split (`lithos_frontend` ↔ `lithos_gatekeeper`)** using Morphe binary Unix-socket/mTLS IPC; duplicated `#ifndef USE_TELOS` C++ fallbacks moved to `legacy-cpp` branches |
| **P5 — Toolchain & Proof Soundness** | A single solver or VCGen encoding bug cannot produce a false proof | **Independent dual-solver SMT-LIB2 cross-check (`Z3` + `cvc5`)**, mutant-kill contract auditing, and Ed25519-signed **`dendron.proofcert@1`** verified at `<1ms` runtime load time |

**Explicitly Outside the Proof (Documented in `ASSURANCE.md`):** CPU/OS kernel correctness, Ed25519/SHA-256 cryptographic assumptions, human mapping of legal statutes (e.g., HIPAA §164.312) to formal policy predicates (mitigated by an auditable traceability table), and upstream `irodsAgent`'s shared C++ process model (mitigated by out-of-process capability-gated `morphekvg_server` / `lithos_gatekeeper`).

---

## 2. Architecture Overview

```mermaid
flowchart TB
    subgraph AUTHOR["1. Compile-Time Proof-Carrying Pipeline (Telos + Dendron + Prisma)"]
        SRC["Telos Software (.telos)<br/>&amp; Dendron Policy AST"] --> TIER["Intrinsic Tier Gate<br/>proven_policy | proven_kernel | verified_safe"]
        TIER --> VCG["Telos VCGen (--emit-smt2)"]
        VCG --> Z3["Z3 SMT"]
        VCG --> CVC5["cvc5 SMT (Independent)"]
        TIER --> MUT["Mutant-Kill Audit (telos ws explain)"]
        TIER --> SPEC["Specular Dual-Loop<br/>(Loop B TLC + Loop A Trace + Telos Replay)"]
        Z3 & CVC5 & MUT & SPEC --> CERT["dendron.proofcert@1<br/>(SHA-256 + Ed25519 Signed)"]
    end

    subgraph RUNTIME["2. Runtime Enforcement & Isolation (Lithos Flagship)"]
        subgraph FE_PROC["Untrusted Front-End (lithos_frontend)<br/>HTTP / S3 / FUSE / iRODS / UI — ZERO Vault/KMS Keys"]
            FE["Protocol Parsers &amp; Request Normalization"]
        end
        subgraph GK_PROC["Minimal Proof-Carrying Gatekeeper (lithos_gatekeeper)<br/>Holds ONLY Vault, KMS &amp; MorpheKV Credentials"]
            LOADER["ProofCertLoader (&lt;1ms Ed25519 + Tier Gate)"]
            EXT["lithos_pep_extract (@proven_kernel)"]
            PEP["Unified RBAC + PEP (@proven_policy)"]
            OBL["lithos_pep_obligations (@proven_kernel)"]
            CAP["dendron.cap@1 Minter"]
            VAULT["Capability-Sealed Storage Gate<br/>(Private raw IVault/MetaStore)"]
            LOADER -.->|"refuses uncertified"| PEP
            EXT --> PEP --> OBL --> CAP --> VAULT
        end
        FE -->|"Unix Socket / mTLS<br/>Morphe Binary Frame"| EXT
        VAULT -->|"Redacted / Projected Bytes"| FE
    end

    CERT --> LOADER
```

---

## 3. Section 1 — Intrinsic Proof-Carrying Engine (`project_telos` + `project_dendron`)

### 3.1 First-Class Module Proof Tiers (`project_telos`)
Add an optional `(tier <kind>)` module declaration to Telos IR (`ir_version 10` and `ir_version 7` compatibility) and `telos.workspace.json`, defaulting to `verified_safe` when omitted:

| Tier | Intended Modules | Mandatory Compiler Emission Requirements (Fail-Closed) |
|---|---|---|
| `proven_policy` | Lowered policy bundles (`PepTelosPolicyLowerer`, `irods_rep_core`, HIPAA/governance policies) | 1. `telos ws verify`: `0` failed VCs<br>2. `telos ws explain`: `100%` of public functions rated `strong` (`0` `unconstrained`, `partial`, `vacuous`, `tautological`)<br>3. `tcb_uncontracted == 0`<br>4. **Dual-solver pass:** every exported SMT-LIB2 VC returns `unsat` under **both** Z3 and `cvc5` |
| `proven_kernel` | Security, auth, crypto, extraction, obligation, capability, lease, federation, LWW/sync, and wire-boundary kernels | All 4 `proven_policy` requirements **PLUS**: if `(protocol "<spec>.tla")` is declared, Specular Loop B TLC + Loop A trace validation (100% action coverage) + Telos IR v7 replay must pass |
| `verified_safe` | Storage structures (B+Tree, Merkle), codecs, general utilities | 1. `telos ws verify`: `0` failed VCs (memory, slice bounds, overflow guards, loop termination)<br>2. Every `(extern ...)` declaration carries an explicit `(ensures ...)` boundary contract (`tcb_uncontracted == 0`) |

**Contracted `extern` Syntax (`project_telos`):**
Support explicit `(requires ...)` and `(ensures ...)` clauses on `(extern ...)` declarations. `telos ws explain` classifies externs with explicit non-trivial `ensures` as `has_contract: true` (`tcb_contracted`), and `telos ws build` rejects uncontracted externs whenever `tier` is declared (or `--strict-tcb` is set).

### 3.2 Independent Dual-Solver Verification (`--emit-smt2` + `cvc5`)
- Extend `telos ws verify` with:
  - `--emit-smt2 <dir>`: writes one deterministic, self-contained `.smt2` file per verification condition (`<module>__<fn>__vc<idx>.smt2`) containing standard SMT-LIB2 assertions + `(check-sat)`.
  - `--cross-check-solver <path>` (auto-discovering `cvc5` on `PATH` when `--dual-solver` is enabled): executes `cvc5 --lang smt2 --tlimit <ms>` on every emitted `.smt2` file for `proven_policy` and `proven_kernel` modules.
- **Fail-Closed Rule:** Any VC where Z3 returns `unsat` and `cvc5` returns `sat`, `unknown`, timeout, or non-zero exit fails the entire build with an explicit diagnostic naming the exact `.smt2` file.

### 3.3 Canonical `dendron.proofcert@1` Format & `ProofCertLoader` (`project_dendron`)
Define frozen dialect **`dendron.proofcert@1`** encoded as deterministic Morphe binary (`.proofcert`) with lossless JSON projection (`.proofcert.json`):

```json
{
  "schema": "dendron.proofcert@1",
  "tier": "proven_kernel",
  "module_or_bundle": "lithos_federation",
  "artifact_sha256": "<64-hex>",
  "ast_sha256": "<64-hex>",
  "smt2_bundle_sha256": "<64-hex>",
  "solvers": ["z3-4.8.12", "cvc5-1.x"],
  "vcs_passed": 168,
  "vcs_failed": 0,
  "strength": { "strong": 8, "partial": 0, "unconstrained": 0, "vacuous": 0 },
  "tcb_externs": { "contracted": 0, "uncontracted": 0 },
  "specular": {
    "protocol": "ZoneFederation",
    "loop_b_ok": true,
    "distinct_states": 301876,
    "loop_a_ok": true,
    "trace_actions": "8/8",
    "telos_replay_ok": true
  },
  "issuer_key_id": "<key-id>",
  "issued_at_us": 1798850000000000,
  "signature_ed25519": "<128-hex>"
}
```

**`ProofCertLoader` (`libdendron_proofcert` — zero Z3/cvc5/Java runtime dependencies):**
- Exposes `verify_and_open_library(so_path, cert_path, trust_roots, min_tier)` and `verify_policy_bundle(bundle_bytes, cert_bytes, trust_roots, min_tier)`.
- Verification sequence (`<1ms`, strictly fail-closed):
  1. Parse `dendron.proofcert@1` (bounds-checked Telos decoder).
  2. Verify Ed25519 signature over canonical SHA-256 digest of all fields except `signature_ed25519` against pinned trust roots.
  3. Recompute `SHA-256(artifact_bytes)` and require exact constant-time equality with `artifact_sha256`.
  4. Enforce tier policy: `cert.tier >= min_tier`, `vcs_failed == 0`, `vcs_passed > 0`, `tcb_externs.uncontracted == 0`; for `proven_policy` / `proven_kernel`, require `solvers` contains `>= 2` distinct solvers (`z3` + `cvc5`) and `strength.partial == 0 && strength.unconstrained == 0 && strength.vacuous == 0`.
  5. Only after steps 1–4 pass does the loader invoke `dlopen` or swap the active policy pointer.
- **Static Libraries (`libmorphe_telos.a`, `libconveyor`, etc.):** CMake `TelosMacros` verifies each static library's `.proofcert` signature and archive `SHA-256` hash at **link time** before linking downstream targets, and embeds the verified `ProofCert` manifest into the final binary so `lithos_gatekeeper` attests its entire linked library tree at startup.

---

## 4. Section 2 — Capability-Sealed Complete Mediation & Process Isolation (`P1`–`P4`)

### 4.1 Unforgeable Capabilities (`dendron.cap@1`)
Define frozen capability record **`dendron.cap@1`** (minted and verified by `@proven_kernel` Telos code in `lithos_jwt_cap.telos` + `dendron_crypto.telos`):
- Fields: `cap_kind` (`UserOp` | `SystemOp`), `zone`, `repo`, `branch`, `target_path_or_chunk_hex`, `allowed_op_mask` (Read / Write / Delete / Replicate / VerifyFixity / SweepLease), `writer_epoch`, `policy_digest`, `obligations_mask`, `issued_at_us`, `expires_at_us`, `jti`, and `mac_or_sig` (HMAC-SHA256 / Ed25519 over canonical encoding).
- **Scoped `SystemCap` Invariants:** Background workers (`Reconciler`, `Assimilator`, `WanTransfer`, `PosixSyncWatcher`) receive narrowly scoped `SystemOp` capabilities that are mathematically barred (in Telos `ensures`) from setting `UserReadResponse`, lowering `policy_rank`, shortening `worm_until_us`, or deleting unexpired/WORM-protected chunks.

### 4.2 Structural Complete Mediation (`P1`) in `project_lithos`
Eliminate the current split between `authorize_request(...)` (RBAC in `http_routes_storage.cpp`) and `PepEngine::evaluate_pre*` (`protocol_heads.cpp`, `http_routes_federation.cpp`) and close all 76 unmediated vault call sites:
1. **Single Decision Choke Point:** Unify RBAC + Policy evaluation inside `PepEngine::authorize_and_mint(...)`. Every user request (HTTP, S3, FUSE, iRODS, Federation) obtains a `dendron.cap@1` through this single gate.
2. **Private Raw Storage Backend:** Wrap `IVaultStorageBackend` and privileged `MetaStore` mutations inside `CapabilityVaultGate`:
   - Raw `read_chunk` / `write_chunk` / `delete_chunk` become `private` (accessible *only* via `friend class CapabilityVaultGate`).
   - Public `CapabilityVaultGate::read_chunk(cap, ...)`, `write_chunk(cap, ...)`, `delete_chunk(cap, ...)` verify `cap` via the `@proven_kernel` verifier (signature, expiry, op bit, target match, epoch) before touching disk or KV.
   - Bypass is now a **compile-time error** (C++ access control) + verified at runtime by cryptographic capability check.
3. **Secondary Regression Guard + Protocol Model:**
   - Project Insight call-graph check ensures zero unauthorized `friend` declarations or direct raw backend constructions.
   - **`specs/tla/PepEnforcement.tla` + `PepEnforcementTrace.tla`** (Loop B + Loop A across S3/FUSE/HTTP/iRODS) verifies: `DecideBeforeEffect`, `ObligationsBeforeResponse`, `FailClosedOnReloadOrError`, and `NoUserEffectUnderSystemCap`.

### 4.3 Telos Input Extraction (`P2`) & Obligation Dispatch (`P3`)
- **`lithos_pep_extract.telos` (`@proven_kernel`):** Decodes normalized request frames into canonical `PolicyContext` fields (principal, zone, groups CSV, op bit, resource path, WORM/assurance/AVU attributes) with `100% strong` Z3 contracts proving deterministic normalization and fail-closed rejection on malformed/oversized inputs.
- **`lithos_pep_obligations.telos` (`@proven_kernel`):** Maps the proven policy decision's 32-bit `obligations_mask` and response `lens_id` into an exact ordered dispatch sequence. Any failed mandatory obligation (`msi_emit_audit`, `msi_encrypt_chunk`, `soft_delete_trash`, lens projection error) aborts the request **before** capability minting or response emission.

### 4.4 Process Isolation (`P4`): `lithos_frontend` ↔ `lithos_gatekeeper`
Split `lithos_server` into two cleanly separated binaries communicating over a minimal Morphe-binary Unix domain socket (or local mTLS) IPC:
- **`lithos_gatekeeper` (Minimal Trusted Process):**
  - Holds the **only** filesystem permissions / credentials for vault storage, KMS keys, and MorpheKV write access.
  - Loads policy sets and runtime kernels exclusively through `ProofCertLoader`.
  - Runs `lithos_pep_extract` → unified RBAC+PEP → `lithos_pep_obligations` → `dendron.cap@1` minting → `CapabilityVaultGate` → response redaction (`lite3.lens@1`).
  - Contains **zero** HTTP/HTML/UI/XML/CLI/S3/FUSE parsing code.
- **`lithos_frontend` (Untrusted Protocol Process):**
  - Serves HTTP, S3, FUSE, iRODS port-1247, and Web UI (`http_ui.cpp`).
  - Runs with **zero** direct vault, KMS, or MorpheKV write credentials.
  - Forwards normalized Morphe-binary control requests to `lithos_gatekeeper` over a local Unix domain socket / mTLS channel, and streams bulk S3/FUSE/iRODS object payloads through **`libconveyor`** (our 100% pure-Telos zero-copy async buffer) so isolation preserves full streaming throughput without extra payload copies.
- **iRODS Plugin Boundary:** `irods_rule_engine_plugin_dendron` enforces `ProofCertLoader` + Telos extraction/decision inside `irodsAgent`; when paired with `irods_database_plugin_morphekvg`, out-of-process data isolation is enforced at the `morphekvg_server` / `lithos_gatekeeper` capability boundary.

---

## 5. Section 3 — Flagship Stack Convergence, `legacy-cpp` Hygiene & Prisma Workbench

### 5.1 Targeted `@proven_kernel` Promotions & Contracted Externs
Promote security/integrity/wire-boundary Telos modules to `@proven_kernel` (`100% strong`, dual-solver `Z3` + `cvc5`):
- **`project_dendron`**: `dendron_crypto`, `dendron_bundle_verify`, `dendron_vm`, `dendron_validator`, `dendron_bc_verify`, plus new `dendron_proofcert` and `dendron_cap`.
- **`project_lithos`**: `lithos_sigv4`, `lithos_jwt_cap`, `lithos_rbac`, `lithos_irods_wire`, `lithos_lease`, `lithos_federation`, plus new `lithos_pep_extract` and `lithos_pep_obligations`.
- **`project_morphe` / `project_morphekv` / `project_morphekvg`**: `morphe` header/node bounds codecs, `morphekv_sync` / `morphekv_wal` / `morphekv_mesh` decoders, and `morphekvg` batch/RPC decoders.
- **Contract All 13 Distinct `extern` Calls:** Add explicit Z3 boundary `(ensures ...)` contracts to all 8 MorpheKV externs (POSIX I/O + `xxHash` + recovery callback contract) and all 5 Lithos externs (`BLAKE3`, `Snappy` ×2, `Zstd` ×2), driving `tcb_uncontracted` to **`0`** across all 7 workspaces.
- **Close Remaining Protocol Model Gap:** Add `project_morphekvg/specs/tla/MorphekvgBatchRpc.tla` + `MorphekvgBatchRpcTrace.tla` (modeling `MutationBatch` atomicity, `CasRaw` node-cache invalidation, and `pthread_atfork` `RemoteClient` socket isolation) and raise TLC bounds to 3 nodes/zones with symmetry reduction where tractable.

### 5.2 `legacy-cpp` Branch Hygiene
- Cut a `legacy-cpp` branch at current `HEAD` in `project_morphe`, `project_dendron`, and `project_lithos` (preserving pure-C++ fallback history).
- Remove all `#ifndef USE_TELOS` duplicated C++ fallback code from `main` (36 files across those 3 repos; `project_morphekv` and `project_morphekvg` already have `0`).
- Report runtime TCB honestly in `ASSURANCE.md` across three distinct buckets: **Trusted Gatekeeper LOC**, **Untrusted Frontend LOC**, and **Offline Verifier/CLI/UI LOC**.

### 5.3 Prisma Studio ProofCert Workbench & HIPAA Traceability
- Extend `project_prisma` Studio (`studio-bridge.mjs` + `workspace-audit-panel.js` + `studio.js`) to display:
  - Module tier (`proven_policy` / `proven_kernel` / `verified_safe`),
  - Dual-solver (`Z3` + `cvc5`) verification status,
  - Contracted TCB extern list (`0` uncontracted),
  - Horizontal Specular TLA+/TLC + Loop A trace + Telos replay status,
  - Ed25519-signed `ProofCert v1` inspection and publish/activate gating (refusing activation of uncertified bundles).
- Maintain `project_lithos/docs/hipaa_traceability.md` mapping each HIPAA §164.312 technical safeguard directly to its policy rule, Z3 theorem, and signed `ProofCert` digest.

### 5.4 Intrinsic Error Handling & Local Verification
- **Zero-bypass fail-closed behavior:** Every compiler tier gate, dual-solver check, `ProofCertLoader` load check, capability check, obligation dispatch, and Gatekeeper IPC boundary fails closed on any error, timeout, or mismatch.
- **Unified Local Verification (`verify_stack.py` v2):** Scans all 7 Telos workspaces + all TLA+ protocols (Loop B + Loop A + Telos replay) + dual-solver `cvc5` status + `ProofCert` verification + separated runtime TCB LOC, and regenerates the measured tables in `ASSURANCE.md` directly on any local workstation.

---

## 6. Sub-Project Decomposition (Execution Order)

Because this spans 8 repositories, implementation decomposes cleanly into **4 sequential sub-projects**, each producing independently verifiable, shippable increments:

1. **Sub-Project 1 — Proof-Carrying Engine (`project_telos` + `project_dendron`):**
   - Telos `(tier ...)` + contracted `(extern ...)` + `--emit-smt2` + `cvc5` dual-solver cross-check.
   - `dendron.proofcert@1` + `dendron.cap@1` + `ProofCertLoader` (`<1ms` Ed25519 + SHA-256 + tier gate) + `verify_stack.py` v2.
2. **Sub-Project 2 — `legacy-cpp` Hygiene, Critical `@proven_kernel` Promotions & Missing Model (`project_morphe`, `project_morphekv`, `project_morphekvg`, `project_dendron`):**
   - Cut `legacy-cpp` branches & strip duplicated `#ifndef USE_TELOS` fallbacks from `main`.
   - Contract all 13 `extern`s (`tcb_uncontracted = 0`), upgrade critical crypto/vm/wire/codec modules to `proven_kernel` (`100% strong`, dual-solver).
   - Add `MorphekvgBatchRpc.tla` + Loop A trace + Telos replay in `project_morphekvg`.
3. **Sub-Project 3 — Capability-Sealed Complete Mediation & Gatekeeper Split (`project_lithos` + iRODS plugins):**
   - Port `lithos_pep_extract` (`P2`) and `lithos_pep_obligations` (`P3`) to `@proven_kernel`; upgrade `lithos_sigv4`/`lithos_jwt_cap`/`lithos_rbac`/`lithos_irods_wire`.
   - Unify RBAC + PEP into `CapabilityVaultGate` (`P1`, compile-time sealed private raw backend + scoped `SystemCap` + `PepEnforcement.tla` + Insight CPG guard).
   - Split `lithos_server` into `lithos_frontend` ↔ `lithos_gatekeeper` (`P4`, enforcing `ProofCertLoader` on all loaded policies/kernels); wire `ProofCertLoader` into `irods_rule_engine_plugin_dendron`; publish `hipaa_traceability.md`.
4. **Sub-Project 4 — Prisma Studio ProofCert Workbench (`project_prisma`):**
   - Surface module tiers, dual-solver (`Z3` + `cvc5`) badges, contracted TCB views, Specular verdicts, and signed `ProofCert` inspection/activation gating in Prisma Studio.
