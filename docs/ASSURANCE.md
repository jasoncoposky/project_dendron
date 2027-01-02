# Assurance Case: What Is Proven, What Is Trusted

This document is the single source of truth for verification claims across the Dendron stack
(`project_telos`, `project_dendron`, `project_morphe`, `project_morphekv`, `project_morphekvg`,
`project_lithos`, `irods_rule_engine_plugin_dendron`, `irods_database_plugin_morphekvg`, `project_prisma`).
Repository READMEs summarize their own numbers and link here. If a README and this document disagree,
this document wins.

**Measured:** 2027-01-02 (`telos ws verify`, `telos ws explain --json`, `tools/specular/verify_stack.py`, `wc -l`).

## 1. Vocabulary (read this first)

"Verified" means different things at different layers. We use these terms precisely:

| Term | Meaning | What it does *not* mean |
|---|---|---|
| **Safety-verified** | Z3 proved the Telos function free of out-of-bounds slice access, unguarded integer overflow, and non-termination (`decreases`). Every Telos function in the stack meets this bar. | It does **not** mean the function computes the right answer. A function that returns the wrong in-bounds value is still safety-verified. |
| **Functionally verified (`strong`)** | The function carries `ensures` postconditions that `telos ws explain` rates `strong` (mutation testing shows the contract rejects wrong implementations). | Correctness is relative to the written contract. A wrong contract proves the wrong thing. |
| **`partial` / `unconstrained`** | `partial`: some postconditions, not fully characterizing. `unconstrained`: no functional postcondition (safety only). | — |
| **Model-checked** | TLC exhaustively explored every interleaving of a hand-written TLA+ model within stated bounds (e.g. 2 nodes, 2 in-flight messages). | Not a proof for unbounded node counts, and not a proof about the C++ implementation itself. |
| **Trace-validated (Loop A)** | NDJSON traces emitted by the real implementation during tests were accepted by the TLA+ model, with 100% action coverage. | Only covers executions the tests actually ran. |
| **Policy-proven** | Z3 proved a property of a policy AST over *all* inputs (e.g. WORM deletes require High assurance). | Proves the policy decision, not the C++ code that gathers inputs and enforces the decision. |

## 2. What is proven

### 2.1 Vertical (Z3 SMT), per workspace

| Workspace | Telos LOC | Functions | `strong` | `partial` | `unconstrained` | VCs (0 failed) | External calls (uncontracted, distinct) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `project_dendron/telos` | 2,991 | 48 | 1 | 3 | 44 | 1,358 | 0 |
| `project_morphe/telos` | 6,007 | 78 | 3 | 7 | 68 | 3,390 | 0 |
| `project_morphekv/telos` | 6,235 | 128 | 12 | 10 | 106 | 2,172 | 8 (`read`, `write`, `lseek`, `fdatasync`, `ftruncate`, `close`, `XXH3_64bits`, 1 callback) |
| `project_morphekvg/telos` | 2,228 | 97 | 15 | 20 | 62 | 297 | 0 |
| `project_lithos/telos` | 2,829 | 64 | 15 | 12 | 37 | 1,056 | 5 (BLAKE3, Snappy ×2, Zstd ×2) |
| `irods_rule_engine_plugin_dendron/telos` | 406 | 5 | 5 | 0 | 0 | 169 | 0 |
| `irods_database_plugin_morphekvg/telos` | 285 | 5 | 5 | 0 | 0 | 94 | 0 |
| **Total** | **20,981** | **425** | **56 (13%)** | **52** | **317** | **~8,500** | **13** |

Every Telos function is safety-verified. **13% are functionally verified.** Functionally verified
kernels are concentrated where decisions are made: policy, leases, zone federation, LWW/HLC sync,
ticket accounting, hot-reload gating.

### 2.2 Policies

Policy ASTs (HIPAA, RBAC, WORM, redaction lenses, GenQuery predicates) are proven over all inputs by
`dendron_smt_z3` / `PepFormalVerifier` on the same AST that is compiled and executed. No hand-translated
proof copy exists for the decision logic. See
[`project_lithos/docs/formal_policy_proofs.md`](https://github.com/jasoncoposky/project_lithos/blob/main/docs/formal_policy_proofs.md).

### 2.3 Horizontal (TLA+/TLC, Specular dual-loop)

| Protocol | Repo | Distinct states | Bounds | Loop A trace coverage |
|---|---|---:|---|---|
| `ZoneFederation` | `project_lithos` | 301,876 | 2 zones, 4-commit DAG, ≤2 in-flight | 8/8 actions |
| `MorphekvSyncWal` | `project_morphekv` | 77,206 | 2 nodes, 1 key, wall ≤2, ≤2 in-flight | 7/7 actions |
| `CatalogConcurrency` | `irods_database_plugin_morphekvg` | 900 | bounded clients/tickets | 7/7 actions |
| `PolicyRuntime` | `irods_rule_engine_plugin_dendron` | 601 | bounded workers/levels | 10/10 actions |
| `LeaseManager` | `project_lithos` | 103 | bounded holders/epochs | 8/8 actions |

Each protocol's test suite also lowers a TLC counterexample from a deliberately buggy model into an
executable Telos `@test` and shows it fails on the buggy kernel and passes on the real one.

## 3. What is trusted (not proven)

| Trusted component | Size / scope | Current mitigation |
|---|---|---|
| **Hand-written C++** (parsing, networking, HTTP/ZMQ/S3/POSIX/iRODS wire handling, locking, KV plumbing, enforcement of policy decisions, non-Telos fallback paths) | **~148k LOC** in `src/` + `include/`: Lithos 55.5k, Dendron 35.7k, iRODS plugins 32.4k, MorpheKVG 11.6k, Morphe 8.1k, MorpheKV 4.7k | Unit/integration tests, Loop A trace validation on tested paths, code review. **No fuzzing in our own repos yet.** Sanitizer builds exist as options but are not gated in CI. |
| External C libraries | 13 uncontracted call sites (table above) plus OpenSSL, ZeroMQ, Z3 | None beyond upstream testing |
| Toolchain | `telos` VC generator, LLVM, Z3, TLC | Single solver; proofs are not independently re-checked |
| TLA+ models | Hand-written per protocol | Loop A trace validation (tested paths only); models are bounded |
| Trace emitters | C++ code mapping implementation state to TLA+ variables | Code review only |
| Policy-to-regulation mapping | Whether the formal HIPAA policy captures the legal requirement | Human review |

## 4. Known gaps

1. 87% of Telos functions are safety-verified but not functionally verified.
2. ~148k LOC of C++ is outside the proof boundary, including the code that enforces proven policy decisions.
3. No project-owned fuzz targets; sanitizers not gated in CI.
4. No second solver or proof re-checking.
5. `project_morphekvg`'s own `RemoteClient` fork-safety and `MutationBatch` protocol have no TLA+ model.
6. TLC results are for bounded instances only.

## 5. Claims we do and do not make

**We do claim:** policy decisions are proven correct against their formal definitions over all inputs;
core distributed protocol kernels are functionally verified and model-checked within stated bounds;
all Telos code is memory/bounds-safe.

**We do not claim:** that the whole stack is formally verified; that C++ components are proven; that
model-checked protocols are correct for unbounded cluster sizes; that the toolchain is verified; or that a
proven policy is a correct reading of the regulation it encodes.

## 6. Reproducing these numbers

```bash
python3 project_dendron/tools/specular/verify_stack.py --root <dev> --out verification_report.json
project_telos/build/telos ws explain --dir <repo>/telos --json    # strength tiers + external calls
```
