<p align="center">
  <img src="project_dendron_banner.jpeg" alt="Project Dendron Banner" width="100%" />
</p>

# project_dendron

**A standalone, zero-dependency C++20 active-data compute & synthesis substrate.**

`project_dendron` combines a schema-validated flat-arena Abstract Syntax Tree (AST) Intermediate Representation (IR), a 3-tier static validator, an optimization pass pipeline, a zero-allocation computed-goto Bytecode Virtual Machine (`BytecodeVM`), zero-copy `lite3-cpp` data lenses and Active Objects, optional Z3 formal verification, and an agent-safe executable synthesis plane (`dendron_synth` + standalone `dendron-synth` Command-Line Interface (CLI) / Model Context Protocol (MCP) `--stdio` server).

---

## Background & Intent

Modern storage engines, Policy Enforcement Points (PEPs), query engines, and autonomous Artificial Intelligence (AI) agent harnesses repeatedly hit the same architectural wall: **how do you run dynamic, inspectable, mobile logic directly over binary data without sacrificing safety or speed?**

Traditional options force an uncomfortable trade-off:
- **Hard-coded C++** gives maximum throughput, but binds behavior to compiled machine code. Changing a policy, query filter, redaction rule, or state-machine invariant requires recompiling and redeploying; inspecting or mathematically proving what the logic will do before running it is impossible; shipping behavior safely across storage shards or federated nodes is a non-starter.
- **Embedded scripting languages (Lua, Python, JavaScript (JS), WebAssembly (Wasm) blobs)** add flexibility, but bring Garbage Collection (GC) pauses, heap allocations, opaque side effects, serialization/deserialization copies across Foreign Function Interface (FFI) boundaries, and weak static analyzability—and letting a Large Language Model (LLM) emit arbitrary scripts creates an immediate sandbox and governance liability.

### Core Thesis: Code-as-Data Meets Zero-Copy Binary State

`project_dendron` takes a different approach: **turn executable behavior into schema-validated, statically typed, flat-arena binary data sharing the exact same memory and wire model (`lite3-cpp`) as the state it operates on.**

Every Dendron program—whether a policy rule, a storage-shard predicate, a buffer-to-buffer data lens, an Active Object invariant/method, or an LLM-synthesized artifact—moves through one unified pipeline:

1. **Schema-First Dialects**: Hosts compose standard `core.*` dialects with domain-specific ops (`lite3.lens@1`, `lite3.active@1`, `lithos.pep@2`, `insight.smt@1`, etc.) frozen into an immutable `Schema` with a deterministic 64-bit `schema_fingerprint`.
2. **3-Tier Static Validation**: Structural & resource-budget checks (acyclic, bounded nodes/depth) → gradual static type checking → pluggable domain validators—catching bad programs before they ever reach execution.
3. **Zero-Copy, Zero-Alloc Execution**: Compiled into 8-byte instructions on a computed-goto `BytecodeVM` using a 16-slot stack `EvalFrame` and borrowed `std::string_view` / `BytesView` values pointing directly into `lite3cpp::BufferView`s (**0 hot-path heap allocations**, **4.8M–12M+ evals/s**).
4. **Optional Mathematical Proofs (Z3)**: Lower expressions, policies, lenses, and Active Object methods/migrations into Z3 Satisfiability Modulo Theories (SMT) constraints to prove invariants across *all possible inputs* before deployment—returning concrete counterexample witnesses on violation and failing closed to `Unknown` on unmodeled ops.
5. **Agent-Safe Executable Synthesis**: Export type-stratified Draft-2020-12 JavaScript Object Notation (JSON) Schema directly from any `SynthesisProfile` for LLM constrained decoding, emit edit-distance `RepairDiagnostic`s + Z3 witnesses for 1–2 turn self-repair, dry-run inside strict `ExecLimits`, and seal verified artifacts into tamper-evident Lite3 `ExecutableBundle`s with tiered governance and enforced separation of duties.

### Guiding Principles
- **Standalone First**: `project_dendron` has zero runtime dependencies on daemons, brokers, or external crypto libraries. Downstream systems (`l3kvg`, `project_lithos`, `project_insight`, `agentic_blackboard`, or any standalone LLM/MCP harness) consume it as an equal, self-contained substrate.
- **Maximum Flexibility with a Strong Eye to Performance**: Dynamic user-defined dialects, `ActiveType`s, and `SynthesisProfile`s compile down to flat-arena IR, pre-hashed Lite3 lookups, and O(1) dense-opcode `BytecodeVM` dispatch.
- **Fail Closed Everywhere**: Unmodeled Z3 ops downgrade to `Unknown` (never falsely `Proven`); production bundle ingestion requires `APPROVED` status, keyed cryptographic seals, exact profile/fingerprint match, and pinned `ExecLimits`; self-approval (`approver_id == author_id`) is structurally blocked.

### What Is Z3—and Why Does It Matter Here?

**[Z3](https://github.com/Z3Prover/z3)** is Microsoft Research's open-source **Satisfiability Modulo Theories (SMT) theorem prover**. Instead of executing a program on one concrete input at a time, an SMT solver translates program logic into mathematical formulas over booleans, integers, real numbers, strings, regular expressions, and algebraic constraints, and asks a fundamental question: *"Does there exist **any** input anywhere in the universe that breaks this property?"*

- **Testing proves the presence of bugs; Z3 proves their absence.** Unit tests and dry-run vectors check the handful of cases a human or agent thought to write. Z3 exhaustively reasons over *all possible combinations* of fields, roles, clearance levels, paths, and state transitions before a single byte executes in production:
  - **`UNSAT` (Unsatisfiable → `Proven`)** — Z3 mathematically proved that *no input can violate the invariant* (e.g., no principal with low assurance can ever delete a Write-Once-Read-Many (WORM)-locked branch; a redaction lens can never leak `ssn`; an Active Object method can never corrupt its invariants).
  - **`SAT` (Satisfiable → `Counterexample`)** — Z3 found a loophole and extracts a **concrete witness** (the exact failing input/context JSON). In `dendron_synth_z3`, that witness is returned directly inside `RepairDiagnostic::witness_json`, giving an AI agent an exact failing case so it can self-repair in the next turn instead of guessing.
  - **`Unknown` (Fail-Closed)** — If a program hits the solver timeout or uses an unmodeled construct (e.g., a loop, a nullable write, or a conflicting dynamic type), Dendron *never* fakes a proof: it reports `Unknown`, and strict/governance profiles reject activation automatically.
- **Why Dendron + Z3 work together uniquely well**: General-purpose languages (C++, Python, Lua) are notoriously difficult to verify automatically because of pointers, aliasing, hidden mutable globals, and arbitrary Input/Output (I/O). Because Dendron programs are compact, statically typed, schema-constrained ASTs, **one single IR** simultaneously compiles to zero-allocation `BytecodeVM` instructions (millions of evaluations per second) *and* lowers cleanly to Z3 across every layer:
  - **`dendron_smt_z3`**: policy safety proofs, dead/shadowed/unreachable rule detection, and monotonic policy tightening.
  - **`dendron_active_z3`**: Active Object satisfiability, inductive method invariant preservation, transition safety, and `v1 → v2` migration soundness.
  - **`dendron_synth_z3`**: automated formal verification gates and counterexample-guided repair loops for AI-synthesized predicates, lenses, policies, and Active Objects.
- **Always optional**: Z3 runs strictly at compile/publish/verify time—never on the hot execution path—and is an optional build dependency (`-DDENDRON_ENABLE_Z3=OFF` builds the core IR, `BytecodeVM`, lenses, Active Objects, and `dendron_synth` cleanly without `libz3`).

---

## Architecture & Targets

```mermaid
flowchart TB
    subgraph Core["Zero-Dependency Core (-fno-rtti -fno-exceptions)"]
        DC["dendron_core<br/>Flat-Arena IR · Schema · 3-Tier Validator · PassManager · ExecutionEngine"]
        DD["dendron_dialects<br/>core.{literal,logic,cmp,arith,control} · Computed-Goto BytecodeVM"]
        DC --> DD
    end

    subgraph DataPlane["Zero-Copy Lite3 Substrate"]
        CODEC["dendron_codec_lite3<br/>Binary Lite3 & JSON Codecs · export_schema_json()"]
        LENS["dendron_lens_lite3<br/>lite3.lens@1 · CompiledLens (BufferView → Buffer)"]
        ACT["dendron_active_lite3<br/>lite3.active@1 · ActiveType · ActiveTypeRegistry · ActiveEnvelope"]
        SYN["dendron_synth<br/>SynthesisProfile · Draft-2020-12 JSON Schema · RepairDiagnostics<br/>SHA-256/HMAC · ExecutableBundle v1 · SynthesisPipeline"]
        DC --> CODEC --> LENS --> ACT --> SYN
        DD --> LENS
    end

    subgraph Formal["Optional Z3 Formal Verification (DENDRON_ENABLE_Z3=ON)"]
        SMTZ["dendron_smt_z3<br/>core.* + DialectExprLowerer → Z3"]
        ACTZ["dendron_active_z3<br/>ActiveTypeVerifier (SAT · Preservation · Migration)"]
        SYNZ["dendron_synth_z3<br/>FormalVerifierHooks + Concrete JSON Witnesses"]
        DD --> SMTZ --> ACTZ --> SYNZ
        ACT --> ACTZ
        SYN --> SYNZ
    end

    CLI["dendron-synth (DENDRON_BUILD_CLI=ON)<br/>7 CLI Subcommands + --stdio MCP JSON-RPC 2.0 Server"]
    SYN --> CLI
    SYNZ -.-> CLI
```

| CMake Target | Dependencies | Flags | Responsibility |
|---|---|---|---|
| `dendron_core` | None (C++20 Standard Template Library (STL)) | `-fno-rtti -fno-exceptions` | Flat-arena IR (`AstModule`, `AstBuilder`, `NodeView`), `Value`/`Type`, `SchemaRegistry`/`Schema`, 3-tier `Validator`, `PassManager`, `ExecutionEngine` |
| `dendron_dialects` | `dendron_core` | `-fno-rtti -fno-exceptions` | Standard composable dialects (`core.literal`, `core.logic`, `core.cmp`, `core.arith`, `core.control`), handlers, and computed-goto `BytecodeVM` |
| `dendron_native` *(optional)* | `dendron_dialects`, `libdl`, `Threads` | `-fno-rtti` | Built when `DENDRON_BUILD_NATIVE=ON`; lowers validated Dendron ASTs (`core.*` + G2-contracted host-call `fn_ptr` bridge + `DialectTelosLowerer` hook) into Z3-verified Telos IR v10 (`"strength":"strong"`, `tcb_uncontracted_count == 0`) with `verify_telos_ir` / `explain_telos_ir` audit APIs, compiled via `telos build --emit-shared` (`-O3`) into content-addressed `.so` binaries loaded via `dlopen`, plus lock-free `AsyncNativeHandle` with `BytecodeVM` fallback |
| `dendron_codec_lite3` | `dendron_core`, `lite3-cpp` | `-fno-rtti` | Direct binary `lite3cpp::Buffer` & JSON (`lite3_json`) AST/schema codecs with exception-free `Result<T>` boundary |
| `dendron_lens_lite3` | `dendron_dialects`, `dendron_codec_lite3` | `-fno-rtti` | Zero-copy `lite3.lens@1` dialect & `CompiledLens` (`BufferView` → `Buffer` redaction, projection, and schema migration) |
| `dendron_active_lite3` | `dendron_lens_lite3` | `-fno-rtti` | Zero-copy Active Objects (`lite3.active@1` dialect, compile-time mixins & property inlining, `ActiveType`, `create_object`, `validate`, `eval_property`, `can_transition`, `invoke_method`, `migrate`, `ActiveTypeRegistry`, `ActiveEnvelope`) |
| `dendron_synth` | `dendron_active_lite3` | `-fno-rtti` | Agent-Safe Executable Synthesis (`SynthesisRegistry`, type-stratified Draft-2020-12 JSON Schema export, `RepairDiagnostic` feedback, `SynthesisPipeline`, pure-C++20 Secure Hash Algorithm 256-bit (SHA-256) / Hash-based Message Authentication Code (`HmacSha256Sealer`) / `IBundleSealer`, signed `ExecutableBundle` v1 lifecycle, built-in profiles) |
| `dendron_smt_z3` *(optional)* | `dendron_dialects`, `libz3` | `-fno-rtti` | Built when `DENDRON_ENABLE_Z3=ON` and `libz3` is found; lowers `core.*` expressions + extensible `DialectExprLowerer` callbacks to Z3, including exact wildcard glob & Comma-Separated Values (CSV) regex lowering and Satisfiability (SAT) model extraction |
| `dendron_active_z3` *(optional)* | `dendron_active_lite3`, `dendron_smt_z3` | `-fno-rtti` | Built when `dendron_smt_z3` is enabled; Z3 `ActiveTypeVerifier` (SAT, symbolic `lite3.lens@1` execution, inductive invariant preservation, transition safety, `v1 → v2` migration soundness) |
| `dendron_synth_z3` *(optional)* | `dendron_synth`, `dendron_active_z3` | `-fno-rtti` | Built when `dendron_active_z3` is enabled; Z3 formal verifier hooks (`make_predicate_z3_hook`, `make_lens_z3_hook`, `make_active_type_z3_hook`, `attach_builtin_z3_verifiers`) with fail-closed `Unknown` handling and SAT counterexample witnesses |
| `dendron-synth` *(CLI/MCP)* | `dendron_synth` *(+ `dendron_synth_z3`)* | `-fno-rtti` | Built when `DENDRON_BUILD_CLI=ON`; standalone synthesis CLI (7 subcommands) and `--stdio` MCP JavaScript Object Notation Remote Procedure Call (JSON-RPC) 2.0 server (7 tools + `dendron://` resources) |

### Zero-Copy, Zero-Latency Guarantees
- **Zero heap allocations on steady-state evaluation**: verified by `test_zero_alloc` (`0` allocations across 1,000 `exec` + `eval` iterations) and `test_active_lite3` (`0` allocations across 10,000 `validate` + `eval_property` + `can_transition` iterations).
- **Flat-arena IR**: relocatable 32-bit `NodeId` indices, contiguous `std::vector<char>` / `std::vector<uint8_t>` literal pools, 16-byte `NodeView` returning `std::span`s, immutable `std::shared_ptr<const AstModule>` for lock-free hot reload.
- **O(1) dense `OpId` dispatch & Computed-Goto `BytecodeVM`**: flat function-pointer tables (no `std::function`, no virtuals, no hash maps, no Run-Time Type Information (RTTI)), 16-slot stack-allocated `EvalFrame`, 8-byte bytecode instructions with constant/local superinstructions and inverted `for_each` loops (**4.8M PEP evals/s**, **10.8M GenQuery rows/s**, **12M+ shard pushdown rec/s** in `l3kvg`).
- **Zero-copy borrowed `Value`s**: `std::string_view` and `BytesView` pointing directly into `lite3cpp::BufferView`s with explicit `materialize()` only at async boundaries (`AsyncScheduler` / `core.control.delay`).

---

## Common Critical User Journeys (CUJs)

Below are the six most common ways to use `project_dendron`, from embedding a custom dialect in C++ to mounting `dendron-synth --stdio` directly in an AI agent harness.

### CUJ 1: Author & Execute a Custom Domain Dialect at Zero Allocation
*When you want to embed safe, hot-reloadable business rules, policy expressions, or query filters into a C++ service.*

1. Register `core.*` plus your domain ops on a `SchemaRegistry`, then freeze into an immutable `Schema` (giving you a stable 64-bit `schema->fingerprint()`).
2. Decode untrusted JSON or binary Lite3 ASTs with `decode_json()` / `decode_lite3()`, run 3-tier `Validator` + `PassManager` (`ConstantFold`, `NormalizeInSets`, `BindLocals`), and compile once to a `BytecodeProgram`.
3. Reuse a stack-allocated `EvalFrame` + `HostContext` per evaluation for **0 heap allocations** on the hot path.

```cpp
#include "dendron/bytecode.hpp"
#include "dendron/codec_lite3.hpp"
#include "dendron/std_dialects.hpp"
#include "dendron/validator.hpp"

// 1. Freeze schema (core.* + your domain dialect)
dendron::SchemaRegistry reg;
dendron::register_core_dialects(reg);
// register_my_domain_dialect(reg);
auto schema = reg.freeze().value();

// 2. Decode, validate, optimize, and compile once
auto ast = dendron::decode_json(rule_json, *schema, {.verify_fingerprint = true}).value();
dendron::PassManager pm;
pm.add_transform(&dendron::constant_fold);
pm.add_transform(&dendron::normalize_in_sets);
pm.enable_bind_locals(true);
auto opt_ast = pm.run(ast, *schema).value();

dendron::ExecutionEngine engine(*schema);
dendron::register_core_handlers(engine, *schema);
auto program = dendron::compile_bytecode(opt_ast, opt_ast->roots[0], *schema, engine).value();

// 3. Hot path: 0 heap allocations per evaluation
dendron::EvalFrame frame;
dendron::HostContext host_ctx;
host_ctx.set(0, &my_request);
auto res = dendron::BytecodeVM::run(*program, frame, host_ctx, dendron::ExecLimits{});
```

See [examples/pep_policy_demo.cpp](examples/pep_policy_demo.cpp) and [examples/genquery_demo.cpp](examples/genquery_demo.cpp) for complete runnable examples.

---

### CUJ 2: Zero-Copy Redaction, Projection & Migration Lenses (`lite3.lens@1`)
*When you want to redact Personally Identifiable Information (PII), reshape wide storage records, or lazily migrate Lite3 buffers without deserializing into C++ structs or JSON Document Object Models (DOMs).*

`CompiledLens` reads directly from a `lite3cpp::BufferView` (plus an optional `ctx` `BufferView` carrying caller role/clearance) and writes directly into an output `lite3cpp::Buffer`.

```cpp
#include "dendron/lens_lite3.hpp"

// Compile once from JSON or binary Lite3 (validated + BytecodeVM-compiled)
auto lens = dendron::CompiledLens::compile_json(R"({
  "version": 1,
  "roots": [{
    "op": "core.control.seq",
    "children": [
      {"op": "lite3.lens.copy_all"},
      {"op": "lite3.lens.drop", "attrs": {"key": "ssn"}},
      {"op": "lite3.lens.mask", "attrs": {"key": "email"},
       "children": {"replacement": {"op": "core.literal.str", "attrs": {"value": "***"}}}}
    ]
  }]
})").value();

// Hot path: BufferView -> Buffer with reusable EvalFrame
dendron::EvalFrame frame;
lite3cpp::Buffer out;
auto exec = lens->apply(in_record.view(), out, frame, principal_ctx.view());
```

---

### CUJ 3: Zero-Copy Active Objects with Invariants, Methods & Z3 Proofs (`dendron_active_lite3` + `dendron_active_z3`)
*When a stored or over-the-wire `lite3cpp::Buffer` should enforce its own schema, cross-field invariants, computed properties, state-transition guards, mutating methods, and `v1 → v2` migrations—and be formally proved before registration.*

```cpp
#include "dendron/active_lite3.hpp"
#include "dendron/active_z3.hpp" // when DENDRON_ENABLE_Z3=ON

// 1. Compile ActiveType from JSON/Lite3 (resolves mixins, pre-hashes dotted keys, inlines properties)
auto type = dendron::ActiveType::compile_json(active_type_json, &registry).value();

// 2. Prove mathematical soundness BEFORE activating the type
dendron::ActiveTypeVerifier verifier(/*timeout_ms=*/5000);
auto sat  = verifier.check_satisfiable(*type);
auto pres = verifier.prove_method_preserves_invariants(*type, "seal_worm");
// sat.is_proven() && pres.is_proven() -> guaranteed across ALL possible inputs!

// 3. Zero-copy runtime operations directly on Lite3 BufferViews (0 allocs on validate/prop/transition)
dendron::EvalFrame frame;
auto ok    = type->validate(record_view, frame);
auto prop  = type->eval_property(record_view, "is_worm_locked", frame, ctx_view);
auto guard = type->can_transition(old_view, new_view, frame, ctx_view);

lite3cpp::Buffer next_buf;
auto call  = type->invoke_method(old_view, "seal_worm", next_buf, frame, ctx_view);
```

For cross-node federation, wrap a compiled type + one or more records in a self-carrying `ActiveEnvelope` (`encode_active_envelope` / `unpack_active_envelope`).

---

### CUJ 4: Formal Verification of Custom Policies & Predicates (`dendron_smt_z3`)
*When you want to prove security invariants (e.g., "no low-assurance principal can delete a WORM-locked branch"), detect dead/shadowed rules, or obtain a concrete counterexample witness.*

Register a `DialectExprLowerer` callback for your domain's read ops and let `dendron::smt::Z3LoweringContext` lower all `core.logic.*`, `core.cmp.*` (including exact glob/CSV regex matching), `core.arith.*`, `core.control.let`/`if` expressions into a Z3 solver:

```cpp
#include "dendron/smt_z3.hpp"

z3::context zctx;
dendron::smt::Z3LoweringContext lowerer(zctx, *schema);
lowerer.set_dialect_lowerer(
    [&](dendron::smt::Z3LoweringContext& lctx, dendron::NodeView node)
        -> std::optional<dendron::smt::LowerResult> {
        if (auto field = node.attr("field")) {
            return dendron::smt::LowerResult::success(lctx.int_var(field->as_string()));
        }
        return std::nullopt; // unhandled op
    });

auto lowered = lowerer.lower_expr(ast, ast.roots[0]);
z3::solver s(zctx);
s.add(*lowered.expr && !safety_property);
// z3::unsat => Proven; z3::sat => lowerer.extract_model(s.get_model()) yields concrete witness
```

See [examples/smt_lowering_demo.cpp](examples/smt_lowering_demo.cpp) and [tests/test_smt_z3.cpp](tests/test_smt_z3.cpp).

---

### CUJ 5: Agent-Safe Executable Synthesis via `dendron-synth` CLI & MCP `--stdio` Server
*When an AI agent or autonomous swarm needs to synthesize a safe filter, data lens, or Active Object without writing untrusted scripts.*

#### A. CLI Workflow (Keyed HMAC-SHA256 Sealing)

```bash
export DENDRON_SYNTH_HMAC_KEY="replace-with-strong-secret"

# 1. Discover built-in profiles & Z3 capability
./build_rel/dendron-synth profiles

# 2. Fetch type-stratified Draft-2020-12 JSON Schema (for LLM constrained decoding)
#    Use --max-depth 4 for LLM backends that forbid recursive $ref.
./build_rel/dendron-synth schema --profile dendron.lens.v1 --strict

# 3. Verify, dry-run, Z3-prove, and seal a candidate AST
#    Exit 0 = VERIFIED/APPROVED; Exit 2 = repairable diagnostics (+ candidates & Z3 witness)
./build_rel/dendron-synth verify \
  --profile dendron.lens.v1 \
  --author agent:synth-1 \
  --input candidate_lens.json \
  --tests vectors.json \
  --invariants safety_invariants.json \
  --out lens.l3b

# 4. Inspect or dry-run a VERIFIED or APPROVED bundle under its pinned ExecLimits
./build_rel/dendron-synth inspect --bundle lens.l3b
./build_rel/dendron-synth dry-run --bundle lens.l3b --input sample_record.json

# 5. Governance lifecycle (required for StateMutating / Governance profiles like dendron.active_type.v1)
#    Self-approval (approver == author) is rejected fail-closed (exit 2).
./build_rel/dendron-synth approve --bundle type_v1.l3b --approver human:alice --out type_v1_approved.l3b
./build_rel/dendron-synth revoke  --bundle type_v1_approved.l3b --revoker human:alice --reason "superseded" --out type_v1_revoked.l3b
```

*(For ephemeral local experiments with no HMAC key configured, pass `--allow-unkeyed` explicitly; responses always emit `"keyed": false` so unkeyed test bundles can never be mistaken for production-signed artifacts. Omitting both a key and `--allow-unkeyed` fails closed with exit `1`.)*

#### B. Native MCP Server Mode (`dendron-synth --stdio`)
Any MCP-capable LLM harness (Claude, Gemini, custom agent loops) can mount `dendron-synth --stdio` directly as a sub-millisecond, zero-dependency local MCP server:

```json
{
  "mcpServers": {
    "dendron-synth": {
      "command": "/path/to/project_dendron/build_rel/dendron-synth",
      "args": ["--stdio", "--key-file", "/etc/dendron/synth.key", "--key-id", "prod-1"]
    }
  }
}
```

Exposed MCP surface:
- **Resources**: `dendron://profiles`, `dendron://schema/{profile}`, `dendron://manifest/{profile}`
- **Tools**: `dendron_list_profiles`, `dendron_get_schema`, `dendron_verify_and_package`, `dendron_dry_run_bundle`, `dendron_approve_bundle`, `dendron_revoke_bundle`, `dendron_inspect_bundle`

Typical agent loop:
1. Agent reads `dendron://schema/dendron.lens.v1` (or calls `dendron_get_schema`).
2. Agent emits candidate JSON and calls `dendron_verify_and_package` with `tests` and `invariants`.
3. If `ok == false`, `diagnostics[]` pinpoints the exact JSONPath (`$.roots[0].children.rhs`), `expected`/`actual`, top-5 edit-distance `candidates` (filtered strictly to profile-allowed ops), `candidate_sha256` (for multi-turn repair lineage via `parent_bundle_id`), and—on Z3 failure—a concrete JSON `witness_json`.
4. Once `ok == true`: `PureReadOnly` profiles auto-promote to `APPROVED`; `StateMutating`/`Governance` profiles stop at `VERIFIED`, allowing an independent verifier to run `dendron_dry_run_bundle` before calling `dendron_approve_bundle`.

---

### CUJ 6: Embedding `dendron_synth` in a Downstream Host (`l3kvg`, `project_lithos`, or Custom Services)
*When your service wants to expose domain-specific synthesis profiles, seal bundles with its native key root (e.g., keyed BLAKE3 or Ed25519), and ingest only verified `APPROVED` bundles fail-closed.*

```cpp
#include "dendron/synth.hpp"
#include "dendron/synth_z3.hpp" // optional

// 1. Register built-in and/or custom host profiles (AstModule, ActiveTypeSpec, or CustomEnvelope)
dendron::synth::SynthesisRegistry registry;
dendron::synth::register_builtin_profiles(registry);
dendron::synth::attach_builtin_z3_verifiers(registry);
// registry.register_profile(my_custom_profile);

// 2. Implement IBundleSealer for your native trust root (or use built-in HmacSha256Sealer)
dendron::synth::HmacSha256Sealer sealer("svc-key-1", secret_key);

// 3. Export constrained JSON Schema (optionally narrowed to a bound ActiveType's fields & properties)
dendron::synth::JsonSchemaOptions js_opts;
js_opts.target_active_type = bound_active_type.get();
auto schema_json = registry.export_json_schema("dendron.predicate.v1", js_opts).value();

// 4. Verify & package candidate AST into a sealed ExecutableBundle
dendron::synth::SynthesisPipeline pipeline(registry);
dendron::synth::SynthesisRequest req;
req.profile_name = "dendron.predicate.v1";
req.payload_json = agent_ast_json;
req.author_id = "agent:planner-7";
req.target_active_type = bound_active_type.get();
auto synth_res = pipeline.verify_and_package(req, sealer);

// 5. Fail-closed production ingestion at consumer boundary:
//    Defaults: require_keyed_seal = true, allow_verified_only = false (APPROVED mandatory!)
dendron::synth::UnpackOptions uopts;
uopts.max_allowed_limits = consumer_ceiling;
auto verified = dendron::synth::unpack_verified_bundle(
    lite3cpp::BufferView(synth_res.bundle_lite3),
    "dendron.predicate.v1",
    expected_schema->fingerprint(),
    sealer,
    uopts);
// verified.value().payload_bytes is a zero-copy span directly into the bundle buffer!
```

Reference downstream integrations in the ecosystem:
- **`l3kvg` (`SynthBridge`)**: registers `l3kvg.{predicate,lens,active_type}.v1` and ingests `APPROVED` bundles into parallel shard pushdown (`compile_verified_predicate_bundle`), `Engine::transform_blob_bundle`, and `Engine::register_active_type_bundle`.
- **`project_lithos`**: plugs in keyed `LithosBlake3BundleSealer`, registers multi-rule `lithos.pep.v2` (`CustomEnvelope` + `PepFormalVerifier`), `lithos.lens.v1`, and `lithos.active_type.v1`, and serves `/admin/synth/{profiles,schema,verify,dry-run,approve,revoke,ingest}` + `lithos-cli synth`.

---

## Assurance Scope

[docs/ASSURANCE.md](docs/ASSURANCE.md) is the single source of truth for verification claims across the whole stack: what is proven, what is trusted, and the known gaps.

- **Proven:** policy ASTs over all inputs (`dendron_smt_z3`); memory/bounds safety of the Telos core (1,358 VCs, 0 failed).
- **Trusted, not proven:** ~35.7k LOC of hand-written C++ in `src/` + `include/` (AST engine, passes, lowering, `BytecodeVM` host), plus Z3, LLVM and TLC.
- **Not claimed:** that Dendron's C++ is formally verified, or that a proven policy correctly encodes the regulation it targets.

## Security & Fail-Closed Contract

| Boundary | Default Enforcement |
|---|---|
| **Sealing & Authenticity** | `unpack_verified_bundle` defaults `require_keyed_seal = true`; seal covers every non-`seal` field (`version`, `bundle_id`, `profile`, `artifact_kind`, `schema_fingerprint`, `payload_sha256`, `exec_limits`, `provenance`, `verification`, `lifecycle`) under domain `"dendron.synth.bundle.v1\0"` with constant-time verification. |
| **Lifecycle & Separation of Duties** | `PureReadOnly` profiles may set `auto_approve_verified = true`; `StateMutating` / `Governance` profiles reject `auto_approve_verified` at registration and stop at `VERIFIED`. `approve_bundle` strictly rejects `approver_id == provenance.author_id`. |
| **Pre-Approval vs. Production Gate** | `dry_run_bundle` allows `VERIFIED` or `APPROVED` (`allow_verified_only = true`, still rejecting `PROPOSED`/`REVOKED`/tampered) so verifiers can test before approving; production `unpack_verified_bundle` strictly requires `APPROVED` (`allow_verified_only = false`). |
| **Resource Ceilings** | `ValidationLimits` (node/depth/byte caps) + pinned `BundleExecLimits` (`max_steps`, `max_depth`, `max_loop_iterations`, `max_output_bytes`, `max_bytecode_ops`) enforced during synthesis, dry-run, and consumer unpack (`exec_limits <= consumer_max_limits`). |
| **Z3 Soundness** | Any unmodeled op, nullable `lens.set`/`mask` right-hand side (RHS), sort conflict, or missing migration source version downgrades to `ProofCheckStatus::Unknown` (never falsely `Proven`); `require_exact_proof = true` fails closed on `Unknown`. |

---

## Build, Test & Benchmark

### Z3-Verified Telos Core (`dendron_telos`)

`project_dendron` ships a unified 14-module formally verified [Telos](https://github.com/project_telos) workspace ([telos/](telos/)) running on top of [`project_morphe`](../project_morphe) (verified Lite3 binary substrate). Every hot-path, cryptographic, validation, and wire-parsing kernel compiles through `telos ws build` (`-O3`, LTO, portable `"cpu": "generic"`) to native machine code (`libdendron_telos.a` + `dendron_telos.h`) after passing Z3 SMT verification with **0 failed VCs** and **0 diagnostics**:

| Wave | Module | Responsibility | VCs Passed | Loops Proved | Slice Bounds | Telos Tests |
|---|---|---|---:|---:|---:|---:|
| 1 | `dendron_hash` | FNV-1a 64-bit schema fingerprinting & UTF-8 validation | 29 / 29 | 2 | 8 | 5 |
| 1 | `dendron_match` | Linear-time bounded wildcard glob, CSV & Levenshtein edit distance | 156 / 156 | 11 | 27 | 2 |
| 1 | `dendron_crypto` | Unrolled SHA-256, HMAC-SHA256, hex & Base64 codecs, constant-time compare | 439 / 439 | 14 | 167 | 3 |
| 1 | `dendron_bundle_verify` | ExecutableBundle lifecycle, separation-of-duties & `ExecLimits` ceiling gate | 22 / 22 | 1 | 4 | 4 |
| 2 | `dendron_value_pod` | Checked signed `i64` arithmetic & POD `Value` comparison/hash kernels | 18 / 18 | 2 | 4 | 4 |
| 2 | `dendron_validator` | Flat-arena DAG DFS cycle detection, depth & node-budget validator | 86 / 86 | 4 | 46 | 1 |
| 2 | `dendron_bc_verify` | Bytecode jump-target & instruction stream verifier | 19 / 19 | 1 | 2 | 2 |
| 2 | `dendron_vm` | Zero-copy native `BytecodeVM` execution kernel over 24B `Value` stack | 280 / 280 | 1 | 142 | 1 |
| 3 | `dendron_pass_kernels` | Constant-fold & `NormalizeInSets` pass kernels | 29 / 29 | 1 | 17 | 1 |
| 3 | `dendron_bc_emit` | 8-byte little-endian bytecode instruction packer & jump patcher | 8 / 8 | 0 | 2 | 1 |
| 3 | `dendron_lens_path` | Dotted-path splitter & segment parser for `lite3.lens@1` | 34 / 34 | 2 | 13 | 1 |
| 3 | `dendron_active_shape` | `ActiveType` field-type & mixin-cycle shape checker | 9 / 9 | 1 | 2 | 4 |
| 4 | `dendron_synth_policy` | Synthesis profile tier & `auto_approve_verified` policy gate | 15 / 15 | 1 | 3 | 4 |
| 4 | `dendron_codec_wire` | Hex schema fingerprint parser & RFC-6901 JSON Pointer encoder | 13 / 13 | 1 | 4 | 3 |
| **Total** | **14 Modules** | **All VCs pass (`0` dead branches, `0` diagnostics)** | **1,358 / 1,358** | **42** | **441** | **36 / 36** |

> **Scope:** these VCs prove memory/bounds safety and termination for all 48 functions. Only 1 function carries a `strong` functional contract (3 `partial`, 44 safety-only). See [docs/ASSURANCE.md](docs/ASSURANCE.md).

#### Release Parity Benchmarks (Telos + Morphe vs. Pure C++ `-O3`)

5-trial interleaved Release (`-O3`, portable `"cpu": "generic"`, LTO) comparison of `DENDRON_USE_TELOS=ON` (with `MORPHE_USE_TELOS=ON`) against the pure-C++ baseline (`DENDRON_USE_TELOS=OFF -DLITE3CPP_USE_TELOS=OFF`):

| Benchmark | Pure C++ (med) | Telos + Morphe (med) | Speedup |
|---|---:|---:|---:|
| `bench_pep_policy` | 262.40 ns | 259.80 ns | **1.01x** |
| `bench_pep_policy_vm` | 229.90 ns | 238.40 ns | 0.96x |
| `bench_genquery_rows` | 102.60 ns | 100.10 ns | **1.02x** |
| `bench_genquery_rows_vm` | 98.20 ns | 102.30 ns | 0.96x |
| `bench_arith_loop_64` | 2284.70 ns | 2289.90 ns | **1.00x** |
| `bench_arith_loop_64_vm` | 1273.80 ns | 1183.70 ns | **1.08x** |
| `bench_codec_encode_l3` | 16.78 us | 12.49 us | **1.34x** |
| `codec_dec_spans` | 44.56 us | 47.41 us | 0.94x |
| `codec_dec_val_spans` | 50.16 us | 52.96 us | 0.95x |
| `codec_dec_nospan` | 37.37 us | 40.21 us | 0.93x |
| `codec_dec_val_nospan` | 42.77 us | 44.03 us | 0.97x |
| `bench_lens_projection` | 605.80 ns | 581.00 ns | **1.04x** |
| `bench_lens_redaction` | 685.40 ns | 703.70 ns | 0.97x |
| `bench_lens_migration` | 1033.70 ns | 1004.50 ns | **1.03x** |
| `bench_sha256_4kb` | 24.36 us | 21.17 us | **1.15x** |
| `bench_hmac_sha256_1kb` | 7.19 us | 6.54 us | **1.10x** |
| `bench_base64_1kb_rt` | 5.52 us | 4.24 us | **1.30x** |
| **Geomean (17 benchmarks)** | | | **1.039x** |

#### Native AST-to-Binary Lowering (`dendron_native` — Telos IR v10 + `.so` LLVM `-O3`)

In addition to `ExecutionEngine` and `BytecodeVM`, `dendron_native` ([include/dendron/native.hpp](include/dendron/native.hpp)) lowers validated Dendron ASTs directly into Z3-verified **Telos IR v10** modules with **Z3-consistent G2 contracts** on the host callback bridge (`host_expr_cb`, `host_stmt_cb`, `value_op_cb`) and a strong entry postcondition on `fn:dendron_native_entry` (`ensures (0 <= result <= 4)`, `"strength": "strong"`, `tcb_uncontracted_count == 0`, byte-identical C ABI). It also exposes async-signal-safe `verify_telos_ir(...)` and `explain_telos_ir(...)` verification/TCB-audit helpers alongside the SHA-256 content-addressed `.so` disk cache (`< 1 ms` warm `dlopen`) and lock-free `AsyncNativeHandle` (`BytecodeVM` immediate cold start → atomic swap to native). Downstream systems such as `project_lithos` build on this verified lowering pipeline for full zero-TCB policy proof certificates ([`project_lithos/docs/formal_policy_proofs.md`](../project_lithos/docs/formal_policy_proofs.md)):

```cpp
#include "dendron/native.hpp"

dendron::NativeCompiler compiler; // auto-discovers telos CLI + 0700 SHA-256 .so cache
auto handle = compiler.compile_async(opt_ast, opt_ast->roots[0], *schema, engine).value();
auto res = handle->run(frame, host_ctx); // instant BytecodeVM on cold start -> native .so once ready
```

5-trial warm-cache Release (`-O3`, portable `"cpu": "generic"`) comparison:

| Workload | `ExecutionEngine` | `BytecodeVM` | `NativeProgram (.so)` | vs `BytecodeVM` | vs `ExecutionEngine` |
|---|---:|---:|---:|---:|---:|
| `bench_arith_loop_64` (pure unboxed loop) | 2,267.0 ns | 1,272.9 ns | **27.5 ns** | **46.3x** | **82.4x** |
| `bench_pep_policy` (fused host callbacks, `0` allocs) | 269.5 ns | 246.1 ns | **226.9 ns** | **1.08x** | **1.19x** |
| `bench_genquery_rows` (fused host callbacks) | 104.5 ns | 104.8 ns | **90.6 ns** | **1.16x** | **1.15x** |

### Building

```bash
# Default Release build (auto-enables DENDRON_USE_TELOS=ON when telos binary is present)
cmake -S . -B build_rel -DCMAKE_BUILD_TYPE=Release
cmake --build build_rel -j
ctest --test-dir build_rel --output-on-failure
./build_rel/bench_dendron

# Pure C++ bootstrap / fallback build (no Telos required)
cmake -S . -B build_notelos -DCMAKE_BUILD_TYPE=Release \
  -DDENDRON_USE_TELOS=OFF -DLITE3CPP_USE_TELOS=OFF
cmake --build build_notelos -j
ctest --test-dir build_notelos --output-on-failure
```

### Key CMake Options
- `-DLITE3CPP_DIR=/path/to/project_morphe` — override sibling Lite3 / Morphe substrate path (auto-resolves `../project_morphe`, falling back to `../lib/lite3-cpp`).
- `-DDENDRON_USE_TELOS=AUTO|ON|OFF` — enable/disable the 14-module Z3-verified `dendron_telos` kernel library (default `AUTO`; automatically resolves to `OFF` whenever `LITE3CPP_USE_TELOS=OFF` is forced by bootstrap-embedding parents like `project_telos` or `project_insight`).
- `-DDENDRON_BUILD_NATIVE=ON|OFF` — build `dendron_native` (AST → Z3-verified Telos IR v10 with G2-contracted callbacks + `verify_telos_ir`/`explain_telos_ir` → `.so` `dlopen` native lowering library; default `ON` on POSIX systems, zero LLVM/Z3/Lite3 linkage).
- `-DDENDRON_ENABLE_Z3=ON|OFF` — enable/disable optional Z3 libraries (`dendron_smt_z3`, `dendron_active_z3`, `dendron_synth_z3`; default `ON`, auto-detected via `z3++.h` / `libz3`).
- `-DDENDRON_BUILD_CLI=ON|OFF` — build standalone `dendron-synth` CLI/MCP server (default `ON` for top-level builds, `OFF` when embedded via `add_subdirectory`).
- `-DDENDRON_BUILD_TESTS=ON|OFF` — build test suites, demos, and benchmarks (default `ON` for top-level builds).

### Test Coverage (23/23 CTest Suites Passing in Both `ON` and `OFF` Modes)
- Core, VM & Native Lowering: `test_value_and_ir`, `test_schema`, `test_validator`, `test_passes`, `test_engine`, `test_zero_alloc`, `test_bytecode`, `test_native_lowering`
- Lite3 Codecs, Lenses & Active Objects: `test_codec_lite3`, `test_lens_lite3`, `test_active_lite3`
- Synthesis & CLI/MCP: `test_synth` (23 tests), `test_synth_cli` (8 subprocess & `--stdio` MCP tests)
- Telos Differential Parity: `test_telos_wave1_parity`, `test_telos_wave2_parity`, `test_telos_wave3_parity`, `test_telos_wave4_parity`
- Optional Z3 Verification: `test_smt_z3`, `test_active_z3`, `test_synth_z3` (13 tests)
- Reference Demos: `pep_policy_demo`, `genquery_demo`, `smt_lowering_demo`

---

## Documentation

- **Native AST-to-Binary Lowering Design Spec**: [docs/superpowers/specs/2026-12-26-dendron-native-lowering-design.md](docs/superpowers/specs/2026-12-26-dendron-native-lowering-design.md)
- **Native AST-to-Binary Lowering Implementation Plan**: [docs/superpowers/plans/2026-12-26-dendron-native-lowering.md](docs/superpowers/plans/2026-12-26-dendron-native-lowering.md)
- **Telos Port & Morphe Substrate Design Spec**: [docs/superpowers/specs/2026-12-26-dendron-telos-port-design.md](docs/superpowers/specs/2026-12-26-dendron-telos-port-design.md)
- **Telos Port 4-Wave Implementation Plan**: [docs/superpowers/plans/2026-12-26-dendron-telos-port.md](docs/superpowers/plans/2026-12-26-dendron-telos-port.md)

- **Active-Data Substrate Vision & 5-Direction Roadmap (5/5 Delivered)**: [docs/research/2026-12-18-active-data-substrate-vision.md](docs/research/2026-12-18-active-data-substrate-vision.md)
- **Direction #5 Design Spec (Agent-Safe Executable Synthesis)**: [docs/superpowers/specs/2026-12-20-agent-safe-synthesis-design.md](docs/superpowers/specs/2026-12-20-agent-safe-synthesis-design.md)
- **Direction #5 Implementation Plan**: [docs/superpowers/plans/2026-12-20-agent-safe-synthesis-plan.md](docs/superpowers/plans/2026-12-20-agent-safe-synthesis-plan.md)
- **Direction #2 Design Spec (Zero-Copy Active Objects)**: [docs/superpowers/specs/2026-12-20-active-objects-design.md](docs/superpowers/specs/2026-12-20-active-objects-design.md)
- **Direction #2 Implementation Plan**: [docs/superpowers/plans/2026-12-20-active-objects-plan.md](docs/superpowers/plans/2026-12-20-active-objects-plan.md)
- **Core IR & Engine Design Specification**: [docs/superpowers/specs/2026-12-15-project-dendron-design.md](docs/superpowers/specs/2026-12-15-project-dendron-design.md)
- **Core IR & Engine Implementation Plan**: [docs/superpowers/plans/2026-12-15-project-dendron.md](docs/superpowers/plans/2026-12-15-project-dendron.md)

## License

BSD 3-Clause License. See [LICENSE](LICENSE).
