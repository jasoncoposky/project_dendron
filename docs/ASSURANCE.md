# Assurance Case: What Is Proven, What Is Trusted

This document is the single source of truth for verification claims across the Dendron stack
(`project_telos`, `project_dendron`, `project_morphe`, `project_morphekv`, `project_morphekvg`,
`project_lithos`, `irods_rule_engine_plugin_dendron`, `irods_database_plugin_morphekvg`, `project_prisma`).
Repository READMEs summarize their own numbers and link here. If a README and this document disagree,
this document wins.

## 1. Vocabulary (read this first)

"Verified" means different things at different layers. We use these terms precisely:

| Term | Meaning | What it does *not* mean |
|---|---|---|
| **Safety-verified (all Telos modules)** | Z3 proved the Telos function free of out-of-bounds slice access, unguarded integer overflow, and non-termination (`decreases`). Every Telos function in the stack meets this bar (including untiered legacy `unspecified` modules). | It does **not** mean the function computes the right answer. A function that returns the wrong in-bounds value is still safety-verified. |
| **Functionally verified (`strong`)** | The function carries `ensures` postconditions that `telos ws explain` rates `strong` (tightly characterizing the return value or rejecting wrong implementations under mutation audit). | Correctness is relative to the written contract. A wrong contract proves the wrong thing. |
| **Intrinsic proof tier (`verified_safe` / `proven_kernel` / `proven_policy`)** | First-class Telos module tier enforced by the compiler: `(tier verified_safe)` (`tier=1`) requires 0 uncontracted transitive C FFI externs; `(tier proven_kernel)` (`tier=2`) and `(tier proven_policy)` (`tier=3`) additionally require every exported function to be `strong` (0 `partial`/`unconstrained`/`vacuous`). Untiered legacy modules report `unspecified` (`tier=0`) and are safety-verified without the compiler extern/strength gates. | Only applies to modules explicitly declaring a tier, not untiered `unspecified` modules or the surrounding C++ host. |
| **Dual-solver verified (`cvc5`)** | Exported SMT-LIB2 VCs (`telos ws verify --emit-smt2`) were independently re-checked `unsat` by `cvc5 1.5.0` (`tools/specular/dual_solver_check.py`) with canonical SHA-256 manifest verification. | Currently gates `proven_*` modules by default (`--dual-solver`); does not verify the Telos VC generator or LLVM backend. |
| **`partial` / `unconstrained`** | `partial`: some postconditions, not fully characterizing. `unconstrained`: no functional postcondition (safety only). | — |
| **Model-checked** | TLC exhaustively explored every interleaving of a hand-written TLA+ model within stated bounds (e.g. 2 nodes, 2 in-flight messages). | Not a proof for unbounded node counts, and not a proof about the C++ implementation itself. |
| **Trace-validated (Loop A)** | NDJSON traces emitted by the real implementation during tests were accepted by the TLA+ model, with 100% action coverage. | Only covers executions the tests actually ran. |
| **Policy-proven** | Z3 proved a property of a policy AST over *all* inputs (e.g. WORM deletes require High assurance). | Proves the policy decision, not the C++ code that gathers inputs and enforces the decision. |

## 2. What is proven

<!-- BEGIN:AUTO_ASSURANCE -->
**Measured:** 2027-01-02 (auto-generated at `2027-01-02T07:25:22Z` by `tools/specular/verify_stack.py` — 7 repos, 7 Telos workspaces, 5 TLA+ protocols, dual-solver `cvc5 1.5.0 [git 2a078f0 on branch HEAD]`, `all_ok=true`).

### 2.1 Vertical (Z3 SMT + Dual-Solver `cvc5`), per workspace

| Workspace | Telos LOC | Functions | `strong` | `partial` | `unconstrained` | VCs (0 failed) | Dual-solver `cvc5` (`proven_*`) | External calls (uncontracted, distinct) |
|---|---:|---:|---:|---:|---:|---:|---|---|
| `irods_database_plugin_morphekvg/telos` | 285 | 5 | 5 | 0 | 0 | 94 | — (0 `proven_*`) | 0 |
| `irods_rule_engine_plugin_dendron/telos` | 406 | 5 | 5 | 0 | 0 | 166 | — (0 `proven_*`) | 0 |
| `project_dendron/telos` | 3,373 | 50 | 3 | 3 | 44 | 1,416 | 58/58 unsat (`dendron_cap`, `dendron_proofcert`) | 0 |
| `project_lithos/telos` | 2,829 | 64 | 15 | 12 | 37 | 1,056 | — (0 `proven_*`) | 5 (`lithos_ffi_blake3_hash`, `lithos_ffi_snappy_compress`, `lithos_ffi_snappy_uncompress`, `lithos_ffi_zstd_compress`, `lithos_ffi_zstd_decompress`) |
| `project_morphe/telos` | 6,007 | 78 | 3 | 7 | 68 | 3,390 | — (0 `proven_*`) | 0 |
| `project_morphekv/telos` | 6,235 | 128 | 12 | 10 | 106 | 2,172 | — (0 `proven_*`) | 8 (`XXH3_64bits`, `cb`, `close`, `fdatasync`, `ftruncate`, `lseek`, `read`, `write`) |
| `project_morphekvg/telos` | 2,228 | 97 | 15 | 20 | 62 | 297 | — (0 `proven_*`) | 0 |
| **Total** | **21,363** | **427** | **58 (13.6%)** | **52** | **317** | **8,591** | **58/58 unsat** (2 modules) | **13** |

Every Telos function is safety-verified. **58/427 (13.6%)** carry `strong` functional contracts (`vacuous`/`tautological`: 0). Module tiers: `proven_kernel`: 2, `unspecified`: 70. Declared `proven_*` modules: `project_dendron/dendron_cap`, `project_dendron/dendron_proofcert`.

### 2.2 Horizontal (TLA+/TLC, Specular dual-loop)

| Protocol | Repo | Verdict | Distinct states | States generated | Depth | Loop A trace spec |
|---|---|---|---:|---:|---:|---|
| `ZoneFederation` | `project_lithos` | `PASS` | 301,876 | 2,946,132 | 23 | Yes (`*Trace.tla`) |
| `MorphekvSyncWal` | `project_morphekv` | `PASS` | 77,206 | 1,276,544 | 17 | Yes (`*Trace.tla`) |
| `CatalogConcurrency` | `irods_database_plugin_morphekvg` | `PASS` | 900 | 4,268 | 17 | Yes (`*Trace.tla`) |
| `PolicyRuntime` | `irods_rule_engine_plugin_dendron` | `PASS` | 601 | 4,472 | 17 | Yes (`*Trace.tla`) |
| `LeaseManager` | `project_lithos` | `PASS` | 103 | 489 | 9 | Yes (`*Trace.tla`) |

Each model-checked protocol's test suite also lowers a TLC counterexample from a deliberately buggy model into an executable Telos `@test` and shows it fails on the buggy kernel and passes on the real one.

### 2.3 C++ Codebase Accounting (3-Bucket LOC)

| Repo | Runtime Trusted LOC | Runtime Frontend LOC | Offline / Tooling / UI LOC | Total C++ LOC |
|---|---:|---:|---:|---:|
| `irods_database_plugin_morphekvg` | 13,973 | 6,047 | 1,230 | 21,250 |
| `irods_rule_engine_plugin_dendron` | 9,963 | 1,933 | 2,606 | 14,502 |
| `project_dendron` | 25,301 | 0 | 18,317 | 43,618 |
| `project_lithos` | 39,703 | 18,903 | 11,799 | 70,405 |
| `project_morphe` | 8,110 | 0 | 1,798 | 9,908 |
| `project_morphekv` | 4,393 | 300 | 567 | 5,260 |
| `project_morphekvg` | 9,015 | 3,193 | 856 | 13,064 |
| **Total** | **110,458** | **30,376** | **37,173** | **178,007** |

Deterministic 3-bucket classifier (`tools/specular/verify_stack.py`, excluding `tests/`, `build*/`, `third_party/`, `vendor/`, `.git/`, and symlinks): **Runtime Trusted** = core runtime, storage/KV, codec, PEP engine, ProofCert loader, crypto, capability/lease/federation glue; **Runtime Frontend** = HTTP/S3/FUSE/iRODS/RPC/wire/plugin adapters & server entrypoints; **Offline / Tooling / UI** = CLI tools, synthesizers, TLA+ modelcheck runner, web UI, benchmarks, and examples.
<!-- END:AUTO_ASSURANCE -->

### 2.4 Policies

Policy ASTs (HIPAA, RBAC, WORM, redaction lenses, GenQuery predicates) are proven over all inputs by
`dendron_smt_z3` / `PepFormalVerifier` on the same AST that is compiled and executed. No hand-translated
proof copy exists for the decision logic. See
[`project_lithos/docs/formal_policy_proofs.md`](https://github.com/jasoncoposky/project_lithos/blob/main/docs/formal_policy_proofs.md).

## 3. What is trusted (not proven)

| Trusted component | Size / scope | Current mitigation |
|---|---|---|
| **Hand-written C++** (see Section 2.3 3-bucket LOC breakdown separating **Runtime Trusted**, **Runtime Frontend**, and **Offline / Tooling / UI**) | Measured automatically in Section 2.3 above across all 7 stack repositories | Unit/integration tests, Loop A trace validation on tested paths, Ed25519 `dendron.proofcert@1` + `ProofCertLoader` fail-closed artifact attestation (and link-time `TelosMacros.cmake` hooks), code review. **No project-owned fuzz targets yet.** Sanitizer builds exist as options but are not gated in CI. |
| External C libraries | Uncontracted Telos FFI externs listed in Section 2.1 (13 distinct across 2 workspaces with `unspecified` tier-0 modules) plus OpenSSL, ZeroMQ, Z3 | Modules declaring `(tier verified_safe)`, `(tier proven_kernel)`, or `(tier proven_policy)` (`tier >= 1`) are compiler-gated to 0 uncontracted externs; untiered legacy `unspecified` (`tier=0`) modules still trust upstream C libraries |
| Toolchain | `telos` VC generator, LLVM, Z3, `cvc5 1.5.0`, TLC | `proven_*` modules are independently cross-checked by two SMT solvers (Z3 + `cvc5 1.5.0`) over content-addressed `.smt2` bundles; compiler/LLVM lowering remains trusted |
| TLA+ models | Hand-written per protocol | Loop A trace validation (tested paths only); models are bounded |
| Trace emitters | C++ code mapping implementation state to TLA+ variables | Code review only |
| Policy-to-regulation mapping | Whether the formal HIPAA policy captures the legal requirement | Human review |

## 4. Known gaps

1. Most Telos functions (369/427 = 86.4%) are `partial` or `unconstrained` (safety-verified without `strong` functional contracts), and 70/72 modules remain untiered (`unspecified`, `tier=0`) rather than explicitly promoted to `verified_safe` / `proven_kernel` / `proven_policy`; only `dendron_proofcert` and `dendron_cap` currently declare `(tier proven_kernel)`.
2. Hand-written C++ (including Runtime Trusted core and Runtime Frontend protocol adapters measured in Section 2.3) remains outside the formal proof boundary, including the code that gathers inputs and enforces proven policy decisions.
3. No project-owned fuzz targets; sanitizers are not yet gated in CI.
4. Dual-solver `cvc5` re-checking currently gates `proven_*` modules by default (`--dual-solver`); untiered `unspecified` and `verified_safe` modules are not yet universally dual-checked in default runs (opt-in via `--dual-solver-all`).
5. `ProofCertLoader` and `dendron.proofcert@1` / `dendron.cap@1` are implemented and tested in `project_dendron`, but runtime enforcement across `project_lithos` / `project_morphekvg` / iRODS plugins is planned for subsequent sub-projects.
6. `project_morphekvg`'s own `RemoteClient` fork-safety and `MutationBatch` protocol have no TLA+ model.
7. TLC results are for bounded instances only.

## 5. Claims we do and do not make

**We do claim:** policy decisions are proven correct against their formal definitions over all inputs;
core distributed protocol kernels are functionally verified and model-checked within stated bounds;
`proven_kernel` admission kernels (`dendron_proofcert`, `dendron_cap`) are functionally verified by
both Z3 and `cvc5 1.5.0` with 0 uncontracted TCB; and all Telos code is memory/bounds-safe.

**We do not claim:** that the whole stack is formally verified; that C++ components are proven; that
model-checked protocols are correct for unbounded cluster sizes; that the compiler or LLVM backend
is verified; or that a proven policy is a correct reading of the regulation it encodes.

## 6. Reproducing these numbers

```bash
python3 project_dendron/tools/specular/verify_stack.py \
  --root <dev> \
  --repos project_dendron,project_morphe,project_morphekv,project_morphekvg,project_lithos,irods_rule_engine_plugin_dendron,irods_database_plugin_morphekvg \
  --with-explain --dual-solver \
  --write-assurance project_dendron/docs/ASSURANCE.md \
  --out verification_report_v2.json
```
