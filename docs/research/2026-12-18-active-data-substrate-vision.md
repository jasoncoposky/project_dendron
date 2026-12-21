# The `lite3-cpp` + `project_dendron` Active-Data Substrate

**Date**: 2026-12-18 *(Updated 2026-12-21)*  
**Scope**: Cross-ecosystem research & architectural roadmap across `lite3-cpp`, `L3KV`, `l3kvg`, `project_dendron`, `project_lithos`, `project_insight`, and `agentic_blackboard`.

---

## 1. Core Thesis: Code-as-Data Meets Zero-Copy Binary State

Across our C++20 stack, we now have three tightly aligned, zero-copy primitives:

1. **`lite3-cpp` (Data Plane)** — A self-describing, B-tree-indexed binary object format (`lite3cpp::Buffer` / `BufferView`) supporting O(log N) pre-hashed field lookup (`HashedKey`), zero-copy `Buffer::from_view(...)` over mmap/network/storage pages, and lossless JSON projection (`lite3_json`).
2. **`project_dendron` (Compute & Schema Plane)** — A zero-dependency (`-fno-rtti -fno-exceptions`) flat-arena AST library with:
   - 24-byte fast-path tagged-union `Value` (`std::string_view`/`BytesView` pointing directly into `lite3cpp::Buffer`s with **0 heap allocations**),
   - Runtime-registered composable **Dialects** (`SchemaRegistry` / `Schema` + 64-bit `schema_fingerprint` + live JSON schema export),
   - **3-tier validation** (structural/safety budgets → gradual static typing → domain validator hooks),
   - **Pass pipeline** (`ConstantFold`, `NormalizeInSets`, `BindLocals`, `CSE` hoisting, lowering passes), and
   - **Computed-goto `BytecodeVM`** (8-byte instructions, constant/local superinstructions, inverted `for_each`, **4.8M PEP evals/s**, **10.8M GenQuery rows/s**, **0 hot-path allocations**).
3. **`l3kvg` (Persistence & Graph Plane)** — Native bifurcated in-memory graph + Zstd-compressed KV store persisting `lite3cpp::Buffer`s directly with scoped `PropertyIndex` secondary indexes.

```mermaid
flowchart TB
    subgraph Data["lite3-cpp (Zero-Copy Binary Data Plane)"]
        BUF["lite3cpp::Buffer / BufferView<br/>(Storage, Wire, MMap, JSON)"]
    end

    subgraph Compute["project_dendron (Schema-Validated Compute Plane)"]
        SCH["SchemaRegistry / Fingerprint<br/>(Single Source of Truth)"]
        IR["AstModule (Flat Arena)<br/>24B Node / 24B Value"]
        PASS["PassManager<br/>(Validate / Fold / CSE / Pushdown / Lower)"]
        VM["BytecodeVM<br/>(8B Inst, 0-Alloc, 4.8M–10.8M ops/s)"]
    end

    subgraph Targets["Multi-Target Backends & Consumers"]
        LITHOS["project_lithos<br/>(PEP Policies + GenQuery)"]
        INSIGHT["project_insight<br/>(Z3 SMT / Formal Verification)"]
        L3KVG["l3kvg<br/>(Shard Pushdown & Lenses)"]
        SWARM["AI Agent Swarms<br/>(Safe Synthesized ASTs)"]
    end

    BUF <-->|"Zero-copy decode/encode & runtime views"| IR
    SCH --> IR --> PASS --> VM
    PASS --> INSIGHT
    VM --> LITHOS
    VM --> L3KVG
    SCH -->|"Constrained grammar"| SWARM
    SWARM --> IR
```

### Why This Differs from Conventional C++ Objects
- A **C++ object** binds fixed-offset state to opaque compiled machine code. Changing behavior requires recompiling/relinking; inspecting or proving what a method will do before running it is impossible; shipping behavior across nodes is unsafe.
- Combining **`lite3-cpp` + `dendron`** turns **both state and behavior into schema-validated, zero-copy binary data** sharing one wire format, one memory model, and one sandboxed execution substrate.

---

## 2. Five Research Directions

### Direction 1: Formal Policy Verification (Lithos × Insight × Z3)
Because `project_lithos` PEP policies (`lithos.pep@2`) and `project_insight` SMT conditions (`insight.smt@1`) now share the exact same `dendron` `core.logic` / `core.cmp` / `core.arith` IR:
- **Pre-deployment proofs**: Lower a `DendronPolicyBundle` into Z3 via `project_insight`'s lowering pass to mathematically prove security properties before activation:
  - *"Can any request without `High` assurance delete or bypass a WORM-locked branch?"* (`UNSAT` = proven impossible; `SAT` = concrete counterexample request!)
  - *"Are any rules in this policy set dead/shadowed or mutually contradictory?"*
  - *"Does Policy v2 strictly permit a subset of Policy v1 (monotonic tightening)?"*
- **Outcome**: AWS Cedar-grade formal policy verification running natively in C++20 at **4.8M evals/s** on `lite3-cpp`.

### Direction 2: Zero-Copy "Active Objects" (`lite3-cpp` State + `dendron` Methods & Invariants)
- Define domain entities (`Principal`, `Vault`, `Inode`, `Branch`, `PolicySet`, `Task`) via a unified schema specifying both:
  1. **Data shape & field constraints** validated directly on `lite3cpp::Buffer` (zero deserialization).
  2. **Attached `dendron` computed properties, invariants, and state-transition guards** (e.g., `Branch.can_transition(old_buf, new_buf)`).
- A `lite3cpp::Buffer` read from `l3kv` or received over ZeroMQ **is** the live object—no `deserialize() → C++ struct → call method → serialize()` overhead.

### Direction 3: Mobile Compute & Storage-Layer Pushdown (`l3kvg` & Federated Zones)
- **Shard pushdown in `l3kvg`**: Ship a validated, `schema_fingerprint`-checked `dendron` filter/projection/aggregation `lite3cpp::Buffer` directly to `l3kvg` storage shards, executing `BytecodeVM` directly over `l3kv` `BufferView`s at **10M+ records/sec** and returning only matched projections.
- **Edge & Federated execution**: Ship signed `dendron` policies/transforms across federated Lithos zones or to clients (`ClientPolicyEngine` / `libconveyor`), or attach self-carrying governance/retention ASTs directly to data envelopes.

### Direction 4: Zero-Copy Data Lenses & Schema Migrations (`lite3.lens`: `BufferView` → `lite3cpp::Buffer`) — *Immediate Low-Hanging Fruit*
A compact `lite3.lens@1` dialect in `dendron` for sandboxed, schema-validated **buffer-to-buffer transformations**:
- **Policy-driven redaction & masking**: Strip or mask sensitive fields from a `lite3cpp::Buffer` API/iRODS response based on principal clearance/role before transmitting over the wire.
- **Projection & reshaping**: Extract or rename sub-objects/fields from a wide `l3kv` record into a slim response buffer without instantiating intermediate C++ structs or JSON DOMs.
- **Lazy schema evolution (v1 → v2)**: Express record migrations (rename field, backfill default, compute derived field, drop deprecated field) as validated `dendron` ASTs executed lazily on read in `l3kv` / `MetaStore` or in batch compaction.
- **Why it is low-hanging fruit**:
  - `dendron_codec_lite3` and `BytecodeVM` already exist and link `lite3-cpp`.
  - Requires only a small dialect (`lite3.lens@1`: `get`, `has`, `set`, `copy`, `drop`, `mask`, `rename`, `for_each_field`) operating on `(const lite3cpp::BufferView* in, lite3cpp::Buffer* out)` in `HostContext`.
  - Delivers immediate value in `project_lithos` (API redaction, AVU projection, zero-downtime `MetaStore` schema migrations) and `l3kvg` (query result shaping).

### Direction 5: Agent-Safe Executable Synthesis (AI Swarms)
- Instead of autonomous agents emitting untrusted Python/Lua/C++ scripts, agents consume `dendron::export_schema_json()` as a constrained grammar and emit **schema-validated `dendron` ASTs**.
- Every synthesized rule, query, lens, or analysis pass is statically type-checked, cycle/depth-bounded, step-limited, optionally Z3-verified, and auditable as a content-addressed `lite3cpp::Buffer` on `agentic_blackboard`.

---

## 3. Rollout Progress & Exploration Order

| Priority | Direction | Status | Delivered Artifacts & Verified Benchmarks |
|---|---|---|---|
| **1** | **#4 Zero-Copy Data Lenses (`lite3.lens@1`)** | **Delivered** | `dendron_lens_lite3` (`project_dendron`), PEP response redaction (`lithos.pep.apply_lens`, `PepResponseLensRegistry`, `/fed/ref` redaction in `project_lithos`), server-side `Query::with_lens*` / `Engine::transform_blob` / `TRANSFORM` opcode (`l3kvg`), and `CpgLens` (`project_insight`). |
| **2** | **#1 Formal Policy Verification (PEP → Z3)** | **Delivered** | Optional `dendron_smt_z3` (`project_dendron`) shared by both `project_insight` (`SMTPathVerifier`) and `project_lithos` (`PepFormalVerifier`: safety invariants, mandatory redaction proofs, dead/shadowed/halt-unreachable detection, monotonic tightening, policy equivalence, `POST /admin/policy-sets/verify`, `--monotonic`/`--strict` activation gates, live BytecodeVM counterexample replay). |
| **3** | **#3 `l3kvg` Storage-Shard Pushdown** | **Delivered** | Zero-copy `L3KV::Engine::visit_shard_prefix_views`, `CompiledShardPredicate` (0 hot-path allocs), parallel 8-shard `Engine::pushdown_scan` & `Engine::pushdown_aggregate` (**11.86–12.38 M rec/s**, **15.3x speedup** vs naive scan), bounded AST cache, lossless partial-agg federated merge, `Query::with_predicate*`, `RemoteL3KVClient::pushdown_remote`, and wire `PUSHDOWN` opcode (`l3kvg`). |
| **4** | **#2 Active Objects (`lite3-cpp` + `dendron`)** | **Delivered** | `dendron_active_lite3` (`lite3.active@1`, compile-time mixins & property inlining, 0-alloc `validate`/`eval_property`/`can_transition`, `create_object`, `invoke_method`, `migrate`, `ActiveTypeRegistry`, `ActiveEnvelope`) + optional Z3 `dendron_active_z3` (`ActiveTypeVerifier`) in `project_dendron`; `Engine::put_active`/`invoke_active_method`, striped-lock strict prefix enforcement, `ShardPushdown` computed-property bridge, `ACTIVE_CALL` wire opcode, & `RemoteL3KVClient::active_call_remote` in `l3kvg`; built-in `lithos.Branch@1`/`lithos.Replica@1` (zero on-disk break + exact Z3 proofs), BLAKE3-sealed `MetaStore` `active_type:*` persistence, `/admin/types` HTTP API with Z3 publish gate, & `lithos-cli type` in `project_lithos`. Spec: [2026-12-20-active-objects-design.md](../superpowers/specs/2026-12-20-active-objects-design.md). |
| **5** | **#5 Agent-Safe Executable Synthesis** | **Delivered** | `dendron_synth` (`SynthesisRegistry`, type-stratified Draft-2020-12 JSON Schema export, Levenshtein `RepairDiagnostic` feedback, `SynthesisPipeline`, `IBundleSealer` / `HmacSha256Sealer` / `Sha256IntegritySealer`, signed `ExecutableBundle` lifecycle `PROPOSED → VERIFIED → APPROVED → REVOKED` with separation-of-duties approval, built-in profiles `dendron.predicate.v1` / `dendron.lens.v1` / `dendron.active_type.v1`), optional `dendron_synth_z3` (`make_predicate_z3_hook`, `make_lens_z3_hook`, `make_active_type_z3_hook`, `attach_builtin_z3_verifiers`), and standalone `dendron-synth` CLI & `--stdio` MCP server (7 subcommands, 7 MCP tools, `dendron://` resources) in `project_dendron`; `SynthBridge` (`register_l3kvg_synth_profiles` for `l3kvg.predicate.v1` / `l3kvg.lens.v1` / `l3kvg.active_type.v1`, `compile_verified_predicate_bundle`, `Engine::transform_blob_bundle`, `Engine::register_active_type_bundle`, fail-closed `APPROVED`-only enforcement) in `l3kvg`; `LithosBlake3BundleSealer`, `register_lithos_synth_profiles` (`lithos.pep.v2`, `lithos.lens.v1`, `lithos.active_type.v1`) with Z3 formal verification gates, `/admin/synth/*` HTTP API (`profiles`, `schema/:profile`, `verify`, `dry-run`, `approve`, `revoke`, `ingest`), & `lithos-cli synth` in `project_lithos`. Spec: [2026-12-20-agent-safe-synthesis-design.md](../superpowers/specs/2026-12-20-agent-safe-synthesis-design.md). |

*Roadmap status: **5 of 5 directions delivered.***
