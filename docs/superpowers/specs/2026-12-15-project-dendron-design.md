# `project_dendron` — Schema-Validated AST & Zero-Copy Execution Engine Design

**Date**: 2026-12-15  
**Status**: Draft — Pending Review  
**Target Repository**: `/home/darkfell/dev/project_dendron`  
**C++ Namespace**: `dendron::`  
**Language / Standard**: C++20 (`-fno-rtti` and `-fno-exceptions` compatible)

---

## 1. Motivation & Scope

Across `project_lithos` and `project_insight`, multiple subsystems build, validate, transform, transport, and execute domain-specific ASTs:
- **`project_lithos` PEP Rule Engine (`CompiledPolicySet`)**: flat-array arena AST with JSON compilation, zero-copy `lite3cpp::Buffer` context reads, atomic hot-reload, async `Delay`, and UI schema export.
- **`project_lithos` GenQuery (`GenQueryPlan`)**: flat-array boolean AST with dual frontends (XML & SQL), index pushdown analysis, and residual evaluation.
- **`project_insight` SMT Path Conditions (`ConditionParser` → `z3::expr`)**: expression parser lowering C/C++ branch conditions to Z3.
- **Future DSLs & Query IRs** (e.g., unified Cypher/query IRs, policy plugins).

Hand-rolling each AST leads to duplicated boilerplate and silent drift between the schema exported to UIs, the wire parser, the validator, and the evaluator (e.g., ops present in the AST but missing from the JSON compiler, or arity mismatches between builder and evaluator).

### In Scope (v1)
1. **`dendron_core`**: Zero-external-dependency C++20 static library providing:
   - Immutable flat-array arena IR (`AstModule`, `AstBuilder`, `NodeView`)
   - Runtime-registered, composable **Dialects** & **Schema Registry** (`SchemaRegistry`, `Schema`, `OpDef`)
   - **3-Tier Validator** (Structural/Safety → Gradual Static Type Checking → Dialect Domain Validators)
   - **Pass Pipeline** (`PassManager`: Analysis, Immutable Transform, and Lowering passes)
   - **Zero-Copy Execution Engine** (`ExecutionEngine`: dense `OpId` dispatch, stack `EvalFrame`, `HostContext`, execution limits, and `AsyncScheduler` hook)
2. **`dendron_dialects`**: Built-in reusable standard dialects (`core.literal`, `core.logic`, `core.cmp`, `core.arith`, `core.control`).
3. **`dendron_codec_lite3`**: Single wire & JSON codec target backed by `/home/darkfell/dev/lib/lite3-cpp` providing direct zero-copy `lite3cpp::Buffer` encode/decode, JSON encode/decode (via `lite3_json`), and live `Schema` export.
4. **Unit Tests & 3 Standalone Reference Dialect Demos** (proving the abstraction before migrating `project_lithos` or `project_insight`):
   - `pep_policy_demo` (Lithos-style PEP rules + JSON/`lite3-cpp` + schema export + async `Delay`)
   - `genquery_demo` (GenQuery-style AST + pushdown hint analysis pass + residual evaluation)
   - `smt_lowering_demo` (Insight-style branch conditions + constant folding + SMT-LIB2 lowering pass)

### Explicitly Out of Scope (v1)
- Replacing Clang's internal C++ AST or `project_insight`'s cyclic multi-million-node `InsightGraph` (CPG/CFG/DFG/SVFG). `dendron` models **acyclic trees/DAGs** for DSLs, policies, queries, and conditions.
- Modifying `project_lithos` or `project_insight` in v1 (migration is a separate follow-on phase once `project_dendron` is validated).
- Mandatory bytecode VM (can be added later as an optional `LoweringPass` without changing core APIs).

---

## 2. Zero-Copy, Zero-Latency Policy (Hard Invariants)

Every hot-path component in `project_dendron` must obey these invariants:

1. **Zero Heap Allocations on Steady-State Evaluation**:
   - `EvalFrame` uses 16 inline stack slots (`std::array<Value, 16>`) plus an optional caller-reusable overflow buffer.
   - `ExecutionEngine` dispatches via a contiguous flat function-pointer array indexed by dense `OpId` (`handlers_[op_id]`)—no `std::function` heap allocations, no `std::unordered_map`, no virtual dispatch, no RTTI.
   - `BindLocalsPass` resolves variable names to `uint16_t local_slot` at compile/load time; runtime `Var`/`Let` performs O(1) array indexing.
2. **Zero-Copy Borrowed Values**:
   - `Value` supports borrowed `std::string_view` and `BytesView` (`std::span<const uint8_t>`) pointing directly into `AstModule::string_pool` (immutable) or the host's `lite3cpp::Buffer` request/entity payloads.
   - `Value::materialize()` and `EvalFrame::materialize()` promote borrowed views to owned `std::string`/`std::vector<uint8_t>` **only** when a value escapes synchronous execution (e.g., async `Delay`).
3. **Pre-Hashed Keys & Pre-Sorted Lookup Sets**:
   - Attribute keys and static string lookup keys store pre-computed DJB2 hashes (`uint32_t key_hash`) at build/decode time, matching `lite3cpp::HashedKey` for O(1) zero-hash lookups on the hot path.
   - `NormalizeInSetsPass` deduplicates and sorts static `In` lists at load time so membership checks run in O(log N) binary search with zero allocations.
4. **Zero-Copy Traversal & Lock-Free Hot Reload**:
   - `NodeView` is a 16-byte value type (`const AstModule*`, `NodeId`) returning `std::span<const NodeId>` and `std::span<const AttrEntry>`.
   - Sealed `AstModule` and frozen `Schema` are immutable (`std::shared_ptr<const ...>`) for lock-free atomic swap across threads—zero mutexes on the evaluation path.
5. **Direct Binary Wire Codec (`lite3-cpp`)**:
   - `decode_lite3` reads directly from `lite3cpp::Buffer` via zero-copy views into `AstBuilder` (copying literals once into `AstModule::string_pool`), with no intermediate JSON DOM.
   - `encode_lite3` writes directly into a caller-provided reusable `lite3cpp::Buffer`.
   - JSON encode/decode (`decode_json` / `encode_json`) is a thin convenience layer over `lite3-cpp`'s `lite3_json`, guaranteeing identical wire semantics for JSON and binary transport.

---

## 3. Architecture & Module Boundaries

```mermaid
flowchart LR
    subgraph Wire["Wire & JSON Codec (dendron_codec_lite3)"]
        L3["lite3cpp::Buffer<br/>(Binary Fast Path)"]
        JS["JSON Text<br/>(via lite3_json)"]
    end

    subgraph Core["dendron_core (Zero-Dep C++20, -fno-rtti, -fno-exceptions)"]
        BUILDER["AstBuilder"]
        SCHEMA["SchemaRegistry / Schema"]
        IR["AstModule<br/>(Immutable Flat Arena)"]
        VAL["3-Tier Validator"]
        PASS["PassManager<br/>(Analysis / Transform / Lowering)"]
        EXEC["ExecutionEngine<br/>(OpId Dispatch + EvalFrame)"]
    end

    subgraph Std["dendron_dialects"]
        DIAL["core.literal / core.logic<br/>core.cmp / core.arith / core.control"]
    end

    L3 <--> IR
    JS <--> L3
    BUILDER --> IR
    DIAL --> SCHEMA
    SCHEMA --> VAL
    SCHEMA --> L3
    IR --> VAL --> PASS --> EXEC
```

### CMake Targets
| Target | Dependencies | Responsibility |
|---|---|---|
| `dendron_core` | None (C++20 STL only) | Arena IR, `Value`/`Type`, `SchemaRegistry`/`Schema`, 3-tier `Validator`, `PassManager`, `ExecutionEngine`, built-in passes |
| `dendron_dialects` | `dendron_core` | Standard reusable dialects (`core.literal`, `core.logic`, `core.cmp`, `core.arith`, `core.control`) with default validators & handlers |
| `dendron_codec_lite3` | `dendron_core`, `lite3-cpp` (`/home/darkfell/dev/lib/lite3-cpp`) | Binary `lite3cpp::Buffer` + JSON encode/decode for `AstModule` and `Schema` |
| `dendron_tests` | `dendron_core`, `dendron_dialects`, `dendron_codec_lite3` | Full unit, fuzz/limit, and round-trip test suite |
| `dendron_examples` | `dendron_core`, `dendron_dialects`, `dendron_codec_lite3` | 3 standalone reference dialect demos (`pep_policy_demo`, `genquery_demo`, `smt_lowering_demo`) |

---

## 4. Core IR (`AstModule`, `Node`, `Value`, `Type`)

### 4.1 Handles & Categories
- `NodeId` (`uint32_t`, `kInvalidNode = UINT32_MAX`)
- `OpId` (`uint16_t`, dense index assigned by `SchemaRegistry`)
- `TypeId` (`uint16_t`)
- `AttrKeyId` (`uint32_t`)
- `enum class NodeCategory : uint8_t { Expr = 0, Stmt = 1 };`

### 4.2 Type System (`TypeId`)
- Built-in types: `Void`, `Any` (gradual-typing escape hatch), `Bool`, `Int64`, `Float64`, `String`, `Bytes`, `List`, `Map`, `Stmt`.
- Dialect opaque types: registered at runtime via `DialectBuilder::register_opaque_type(name)` returning a unique `TypeId` (no RTTI).

### 4.3 `Value`
```cpp
struct BytesView { const uint8_t* data = nullptr; size_t size = 0; };
struct OpaqueHandle { TypeId type_id = 0; const void* ptr = nullptr; };

using ValueList = std::shared_ptr<const std::vector<Value>>;
using ValueMap  = std::shared_ptr<const std::vector<std::pair<std::string, Value>>>; // sorted by key

using ValueStorage = std::variant<
    std::monostate,           // Null / Void
    bool,                     // Bool
    int64_t,                  // Int64
    double,                   // Float64
    std::string_view,         // Zero-copy borrowed String
    std::string,              // Owned String
    BytesView,                // Zero-copy borrowed Bytes
    std::vector<uint8_t>,     // Owned Bytes
    ValueList,                // List (also sorted set for `In`)
    ValueMap,                 // Ordered string-keyed Map (and `ui` metadata)
    OpaqueHandle              // RTTI-free host object handle
>;
```
- `Value::materialize()` recursively promotes `std::string_view` → `std::string` and `BytesView` → `std::vector<uint8_t>` so values safely outlive transient `lite3cpp::Buffer` frames.
- `Value::type_id()` returns the corresponding `TypeId` in O(1).

### 4.4 Flat Arena (`AstModule`)
```cpp
struct Node {
    OpId op;
    NodeCategory category;
    TypeId resolved_type;     // Filled by Tier-2 Validator
    uint16_t local_slot;      // Filled by BindLocalsPass (0xFFFF if unused)
    uint32_t child_offset;
    uint16_t child_count;
    uint16_t attr_count;
    uint32_t attr_offset;
    uint32_t span_idx;        // kInvalidSpan if none
};

struct AttrEntry {
    AttrKeyId key_id;
    uint32_t key_hash;        // Pre-computed DJB2 hash (compatible with lite3cpp::HashedKey)
    std::string_view key;     // Points into AstModule::string_pool
    Value value;              // String/Bytes values point into AstModule::string_pool / byte_pool
};
```
`AstModule` owns:
- `std::vector<Node> nodes`
- `std::vector<NodeId> children`
- `std::vector<AttrEntry> attrs`
- `std::string string_pool` (contiguous immutable string buffer)
- `std::vector<uint8_t> byte_pool` (contiguous immutable binary literal buffer)
- `std::vector<SourceSpan> spans` (optional line/col or JSON pointer path for diagnostics)
- `std::vector<NodeId> roots`
- `uint64_t schema_fingerprint`

Built via `AstBuilder` (fluent `begin_node` / `attr` / `child` / `end_node` → `finish()`), which seals the arena into `std::shared_ptr<const AstModule>`.

---

## 5. Runtime Schema Registry & 3-Tier Validator

### 5.1 `Dialect`, `OpDef`, and `SchemaRegistry`
Dialects are named, versioned bundles (e.g., `core.logic@1`, `lithos.pep@1`) registered via `DialectBuilder`:
- **`OpDef`**:
  - `std::string name` (qualified, e.g., `"core.control.if"`)
  - `NodeCategory category` (`Expr` or `Stmt`)
  - **`ChildSpec`**:
    - `Fixed`: ordered list of `ChildSlot { std::string name; NodeCategory category; TypeId expected_type; bool optional; }`
    - `Variadic`: `{ uint16_t min_count; uint16_t max_count; NodeCategory category; TypeId expected_type; }`
  - **`std::vector<AttrSpec> attrs`**: `{ name, expected_type, required, optional<Value> default_value, vector<Value> allowed_values }`
  - **Type Rule**: static `TypeId return_type` OR `TypeInferFn(NodeView, std::span<const TypeId> child_types, DiagnosticSink&) -> TypeId`
  - **Domain Validator**: optional `ValidateFn(NodeView, DiagnosticSink&)`
  - **Metadata**: optional `description`, `tags` (exported verbatim by schema export)
- `SchemaRegistry::freeze()` assigns dense `OpId`s (`0..N-1`), computes a 64-bit `schema_fingerprint` over all registered dialect versions, op signatures, child specs, and attribute specs, and returns `std::shared_ptr<const Schema>`.

### 5.2 3-Tier Validator (`Validator::validate`)
Accepts `AstModule&` (pre-seal), `const Schema&`, and `ValidationLimits { uint32_t max_depth = 64; uint32_t max_nodes = 16384; bool allow_unknown_attrs = false; }`:

1. **Tier 1 — Structural & Safety**:
   - Verifies all `OpId`s exist in `Schema`, all child `NodeId`s are in-bounds, `nodes.size() <= max_nodes`.
   - Runs 3-color iterative/bounded DFS to reject cycles and enforce `depth <= max_depth`.
   - Validates child arity, `Expr`/`Stmt` category per slot, required attributes, attribute value types, and enum constraints.
   - Allows reserved optional `"ui"` (`Map`) attribute on any node for lossless editor round-tripping.
2. **Tier 2 — Gradual Static Type Checking**:
   - Post-order type inference with lexical scope tracking for `Let`/`ForEach` bindings.
   - `Type::Any` is compatible with any concrete `TypeId`; concrete mismatches (e.g., `Int64 + Bool`, `If(String, ...)`) emit `ErrorCode::TypeMismatch`.
   - Writes `Node::resolved_type` into each `Node`.
3. **Tier 3 — Dialect Domain Validators**:
   - Invokes each op's `ValidateFn` in deterministic post-order.

Returns `ValidationResult { bool ok() const; std::vector<Diagnostic> diagnostics; }`.

---

## 6. Pass Pipeline & Execution Engine

### 6.1 `PassManager`
- **Analysis Passes**: Read-only `AnalysisPass` returning typed domain outputs (e.g., `PushdownHints`, `RulePhaseIndex`) without copying the arena.
- **Transform Passes**: Immutable `const AstModule&` → `Result<AstModule>` rewrites. Built-in passes:
  - `BindLocalsPass`: assigns dense `local_slot` indices to `Let`/`ForEach`/`Var` nodes; emits error on unbound variables.
  - `ConstantFoldPass`: evaluates pure constant subexpressions and collapses constant `If`/`AllOf`/`AnyOf` branches.
  - `NormalizeInSetsPass`: deduplicates and sorts static `ValueList` attributes on `core.cmp.in` for O(log N) binary search.
- **Lowering Passes**: Post-order/recursive visitors translating a validated `AstModule` into external targets (e.g., SMT-LIB2 / `z3::expr`).

### 6.2 `ExecutionEngine`
- **Dispatch Table**: `std::vector<ExprHandler>` and `std::vector<StmtHandler>` indexed directly by `OpId` (plain C++ function pointers: `Value(*)(ExecContext&, NodeView)` and `ExecSignal(*)(ExecContext&, NodeView)`).
- **`EvalFrame`**:
  - `std::array<Value, 16> inline_slots` + `std::vector<Value> overflow_slots` (untouched when `slot_count <= 16`).
  - `materialize()` promotes all borrowed `string_view`/`BytesView` slots into owned storage.
- **`HostContext`**:
  - Fixed small array of `void*` slots indexed by dialect-defined `HostSlotId` (`uint16_t`)—zero RTTI, zero heap allocations.
- **Execution Guardrails (`ExecLimits`)**:
  - `uint32_t max_steps = 100000`, `uint16_t max_depth = 64`, `uint32_t max_loop_iterations = 10000`.
  - Exceeding any limit immediately returns `ExecSignal::Error` with `ErrorCode::LimitExceeded`.
- **Control Flow (`ExecSignal`)**: `Continue`, `Return`, `Break`, `Halt`, `Error`.
- **Async Continuation Hook (`AsyncScheduler`)**:
  - Optional host callback `void(*schedule)(void* user_data, uint64_t delay_ms, AsyncTask task)` for deferred statements (e.g., `Delay`).
  - Engine calls `frame.materialize()`, captures `std::shared_ptr<const AstModule>`, and delegates scheduling to the host—never blocking worker threads with `sleep_for`.

---

## 7. Wire Format & `dendron_codec_lite3`

### 7.1 Canonical Envelope
```json
{
  "version": 1,
  "schema_fingerprint": "0x...",
  "dialects": ["core.logic@1", "core.control@1", "lithos.pep@1"],
  "roots": [
    {
      "op": "core.control.if",
      "attrs": {},
      "children": {
        "cond": { "op": "core.literal.bool", "attrs": { "value": true } },
        "then": { "op": "lithos.pep.allow", "attrs": {} }
      },
      "ui": { "x": 120, "y": 40 }
    }
  ]
}
```
- Named-slot ops accept either a named object (`{ "cond": ..., "then": ... }`) or positional array (`[ ..., ... ]`); variadic ops use arrays.
- `decode_lite3` validates `version` and optional `schema_fingerprint`, resolves `op` strings → `OpId`s via `Schema`, records JSON-pointer `SourceSpan`s on error, and writes directly into `AstBuilder`.
- `encode_lite3` writes directly into a reusable `lite3cpp::Buffer`.
- `decode_json` / `encode_json` and `export_schema_json` delegate to `lite3-cpp`'s `lite3_json` so there is only one serialization path to maintain.

---

## 8. Error Handling & Diagnostics

`dendron_core` is **exception-free and RTTI-free**:
- `Result<T>`: lightweight tagged union (`T` or `std::vector<Diagnostic>`).
- `Diagnostic`: `{ Severity severity; ErrorCode code; std::string message; NodeId node_id; SourceSpan span; }`.
- `ErrorCode` covers: `UnknownOp`, `InvalidNodeId`, `CycleDetected`, `DepthLimitExceeded`, `NodeLimitExceeded`, `ArityMismatch`, `CategoryMismatch`, `MissingRequiredAttr`, `UnknownAttr`, `AttrTypeMismatch`, `EnumConstraintViolation`, `TypeMismatch`, `UnboundVariable`, `DomainValidationFailed`, `SchemaFingerprintMismatch`, `WireDecodeError`, `ExecStepLimitExceeded`, `ExecLoopLimitExceeded`, `MissingHandler`.

---

## 9. Verification, Benchmarks & Reference Dialect Demos

1. **Unit & Property Tests (`dendron_tests`)**:
   - Arena layout & `NodeView` span access; `Value` (all variants including `BytesView`/`Bytes`/`ValueMap`) & `materialize()` lifetime safety.
   - 3-tier validation covering every `ErrorCode`, gradual `Any` typing, cycle/depth/node DoS guards, and domain validator hooks.
   - Built-in passes (`BindLocals`, `ConstantFold`, `NormalizeInSets`) verifying semantic equivalence before/after transform.
   - `ExecutionEngine` short-circuiting, `Let`/`ForEach` scoping, `ExecLimits`, `HostContext`, and `AsyncScheduler` non-blocking handoff.
   - `dendron_codec_lite3` round-trip fidelity (binary `lite3cpp::Buffer` + JSON text + `Bytes` blobs + `ui` metadata + `export_schema_json`).
   - **Zero-Allocation Hot-Path Test**: custom `operator new` counter asserting **0 heap allocations** during steady-state `ExecutionEngine::eval` on a pre-compiled `AstModule` with `EvalFrame` + `lite3cpp::Buffer` host context.
2. **3 Reference Dialect Demos (`dendron_examples`)**:
   - **`pep_policy_demo`**: Lithos-style PEP rules (`AllOf`, sorted `In`, `Let`/`ForEach`, `Allow`/`Deny`/`Delay`, zero-copy `lite3cpp::Buffer` context reads, JSON/`lite3-cpp` round-trip & live schema export).
   - **`genquery_demo`**: Lithos-style GenQuery AST (`And`/`Or`/`Not`/`Cmp`/`Like`/`Between`) with a Pass 1 `PushdownHintExtractor` analysis pass and Pass 2 `ExecutionEngine` residual row filter.
   - **`smt_lowering_demo`**: Insight-style branch condition AST (`And`/`Or`/`Cmp`/`Arith`/`Ident`) with validation, `ConstantFoldPass`, and a `LoweringPass` emitting SMT-LIB2 S-expressions.
