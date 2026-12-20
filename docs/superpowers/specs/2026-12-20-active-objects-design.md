# Direction #2 Design Specification: Zero-Copy Active Objects (`dendron_active_lite3`)

**Date**: 2026-12-20  
**Status**: Proposed (Ready for Review)  
**Scope**: `project_dendron` (`dendron_active_lite3` + optional Z3 `ActiveTypeVerifier`), `l3kvg` (striped-lock atomic transitions, opt-in strict prefix enforcement, `ACTIVE_CALL` opcode), and `project_lithos` (built-in `lithos.Branch@1` & `lithos.Replica@1` active types + runtime user-defined `/admin/types` registry).

---

## 1. Motivation & Goals

Across `lite3-cpp`, `l3kvg`, and `project_lithos`, domain entities (`RefRecord`/Branch, `ReplicaRecord`, `VaultRecord`, `PrincipalRecord`, `PolicySet`, Blackboard `Task`, and user-defined scientific metadata) are currently fragmented across:
1. Hand-written C++ structs with `serialize()` / `deserialize()` copies into and out of `lite3cpp::Buffer`.
2. Implicit structural constraints scattered across handlers (enum strings, non-negative bounds, conditional required fields).
3. Imperative state-machine laws (`replica_state_is_readable()`, WORM lock monotonicity, replica lifecycle FSMs) that cannot be inspected, shared, or mathematically verified by other subsystems.
4. Untyped string AVU bags for user-defined domain records that suffer from typo drift and illegal state transitions.

### Core Goals
- **Unified Dynamic Active Type Engine**: Built-in system governance types and runtime user-defined domain types share one schema-validated, versioned, immutable runtime (`ActiveType` + `ActiveTypeRegistry`).
- **Zero-Copy, Zero-Alloc Hot Path**: Shape validation, cross-field invariants, computed properties, and `(old, new, ctx)` transition guards execute directly on `lite3cpp::BufferView` via `dendron::BytecodeVM` with **0 heap allocations** in steady state.
- **Zero On-Disk Format Break**: Content-addressed hybrid typing supports both self-describing buffers (`"__type"` + 64-bit `"__fp"`) for dynamic user objects AND external / prefix-bound typing for existing `RefRecord` / `ReplicaRecord` blobs, plus optional self-carrying `ActiveEnvelope`s for cross-zone federation.
- **Mathematical Guarantees via `dendron_smt_z3`**: Pre-registration Z3 proofs verify invariant satisfiability, inductive invariant preservation across active methods, migration soundness (`v1 → v2`), and transition safety invariants (e.g., active WORM lock monotonicity), with concrete counterexamples on violation.
- **Strict Opt-In Storage Enforcement**: Zero overhead (~0.3 ns atomic flag check) on untyped keys in `l3kvg`, with airtight striped-lock enforcement whenever a key prefix is bound to an `ActiveType`.

### Explicit Non-Goals
- **Not a replacement for C++ data-plane kernels**: BLAKE3 hashing, Reed-Solomon erasure coding, chunk streaming, and 4KB adjacency page layouts stay in native C++ / `l3std::record_view`.
- **Single-object scope only**: Active Object methods and guards operate strictly on a single object (`self` or `(old, new)`) plus read-only `ctx`. Cross-object relationships and multi-entity joins stay in `l3kvg` graph edges and `Query`.

---

## 2. Architecture Overview

```mermaid
flowchart TB
    subgraph Dendron["project_dendron (dendron_active_lite3)"]
        DEF["ActiveTypeDef<br/>(JSON / Lite3 / C++ Builder)"]
        DIAL["lite3.active@1 Dialect<br/>(old_get, old_has, new_get, new_has,<br/>prop, old_prop, new_prop)"]
        COMP["ActiveType::compile()<br/>• Pre-hashed FieldShape table<br/>• PassManager (InlineProps + Fold)<br/>• BytecodeVM programs<br/>• 64-bit type_fingerprint"]
        REG["ActiveTypeRegistry<br/>(Immutable, O(1) by name@ver / fp)"]
        ENV["ActiveEnvelope<br/>(Self-Carrying {type_def, data/batch})"]
        Z3["ActiveTypeVerifier (optional Z3)<br/>• SAT • Inductive Preservation<br/>• Migration Soundness • Safety Proofs"]
        DEF --> COMP
        DIAL --> COMP
        COMP --> REG
        COMP --> ENV
        COMP --> Z3
    end

    subgraph Storage["l3kvg Storage Layer"]
        PFX["Prefix Binding Table<br/>(atomic has_active_prefixes_ fast path)"]
        RMW["Striped RMW Lock (64 stripes)<br/>put_active / invoke_active_method<br/>+ strict put_node / transform_blob"]
        WIRE["l3kvg_server ACTIVE_CALL opcode"]
        REG --> PFX --> RMW
        WIRE --> RMW
    end

    subgraph Lithos["project_lithos Domain & API"]
        SYS["Built-In Governance Types<br/>lithos.Branch@1 · lithos.Replica@1"]
        USR["Runtime User Types (/admin/types)<br/>Immutable BLAKE3-sealed in MetaStore<br/>+ optional Z3 pre-publish gate"]
        SYS --> REG
        USR --> Z3
        USR --> REG
    end
```

---

## 3. Layer 1: `dendron_active_lite3` (`project_dendron`)

### 3.1 CMake Targets & Dependencies
- **`dendron_active_lite3`** (`STATIC`, `-fno-rtti -Wall -Wextra`):
  - Sources: `src/active_lite3/active_lite3.cpp`
  - Public links: `dendron_lens_lite3` (transitively `dendron_dialects`, `dendron_codec_lite3`, `dendron_core`, `lite3-cpp`).
  - Zero dependency on `L3KV`, `l3kvg`, `project_lithos`, or `libz3`.
- **`dendron_active_z3`** (optional `STATIC`, built automatically when `TARGET dendron_smt_z3`):
  - Sources: `src/active_lite3/active_z3.cpp`
  - Public links: `dendron_active_lite3`, `dendron_smt_z3`.
- Headers:
  - `include/dendron/active_lite3.hpp`
  - `include/dendron/active_z3.hpp` (available when `dendron_smt_z3` is enabled)

### 3.2 Dialect Extension: `lite3.active@1` (Approach A) & `core.logic.ite`
Adds expression-level ternary conditional `core.logic.ite(cond, then_expr, else_expr)` to `core.logic@1` (supported natively in `ExecutionEngine`, `BytecodeVM`, and `dendron_smt_z3`) and builds `lite3.active@1` directly on `core.*` + `lite3.lens@1` (via `default_active_schema()`):

| Op Name | Category | Attributes | Return | Semantics |
|---|---|---|---|---|
| `lite3.active.old_get` | `Expr` | `path: str` (required) | `Any` | Zero-copy dotted-path lookup on `ActiveContext::old_in` |
| `lite3.active.old_has` | `Expr` | `path: str` (required) | `Bool` | Existence check on `ActiveContext::old_in` |
| `lite3.active.new_get` | `Expr` | `path: str` (required) | `Any` | Zero-copy dotted-path lookup on `ActiveContext::new_in` |
| `lite3.active.new_has` | `Expr` | `path: str` (required) | `Bool` | Existence check on `ActiveContext::new_in` |
| `lite3.active.prop` | `Expr` | `name: str` (required) | `Any` | References computed property `name` on `self` (inlined at compile time) |
| `lite3.active.old_prop` | `Expr` | `name: str` (required) | `Any` | References computed property `name` on `old_in` (inlined at compile time, rewriting `lens.get`/`has` → `active.old_get`/`old_has`) |
| `lite3.active.new_prop` | `Expr` | `name: str` (required) | `Any` | References computed property `name` on `new_in` (inlined at compile time, rewriting `lens.get`/`has` → `active.new_get`/`new_has`) |

**HostContext Layout**:
- Slot `0` (`kLensContextHostSlot`): `LensContext { BufferView in, Buffer* out, BufferView ctx }` (used by all `lite3.lens.*` ops).
- Slot `1` (`kActiveContextHostSlot`): `ActiveContext { BufferView old_in, BufferView new_in }` (used by `lite3.active.old_*` / `new_*` during transition guards).

**Property Inlining Pass (`inline_active_properties`)**:
- Runs during `ActiveType::compile()` before `ConstantFold` and bytecode compilation.
- Performs topological cycle detection (cycles fail compilation with `ErrorCode::CycleDetected`).
- Inlines `lite3.active.prop` / `old_prop` / `new_prop` AST subtrees directly into callers so runtime dispatch has **0 call overhead** and `dendron_smt_z3` lowers references natively without inter-procedural calls.

### 3.3 Data Model & Runtime API (`include/dendron/active_lite3.hpp`)

```cpp
namespace dendron {

inline constexpr uint16_t kActiveContextHostSlot = 1;

struct ActiveContext {
    lite3cpp::BufferView old_in;
    lite3cpp::BufferView new_in;
};

struct FieldSpec {
    std::string name;               // Supports dotted paths, e.g. "meta.region"
    TypeId type = kTypeAny;         // kTypeInt64, kTypeFloat64, kTypeBool, kTypeString, kTypeBytes, kTypeMap, kTypeList, kTypeAny
    bool required = false;
    std::vector<std::string> enum_values;  // Non-empty constrains kTypeString values
    std::optional<int64_t> min_i64;
    std::optional<int64_t> max_i64;
    std::optional<double> min_f64;
    std::optional<double> max_f64;
};

struct ActiveMethodDef {
    std::string name;
    std::shared_ptr<const AstModule> precondition;  // Optional Expr over (self, ctx)
    std::shared_ptr<const AstModule> body;          // Required Stmt (lite3.lens@1 transform)
    std::string description;
};

struct ActiveTypeDef {
    std::string name;               // e.g. "lithos.Branch", "clinical.Study"
    std::string version = "1";      // e.g. "1", "2026.1"
    std::string description;
    std::vector<std::string> mixins; // Optional trait/base type refs ("name@ver") flattened at compile time
    std::vector<FieldSpec> fields;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> invariants;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> properties;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> transition_guards;
    std::optional<ActiveMethodDef> constructor; // Optional create_object(args_ctx -> out_buf) initializer
    std::vector<ActiveMethodDef> methods;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> migrations; // from_version -> lens
};

struct ActiveValidationResult {
    bool ok = true;
    ErrorCode error = ErrorCode::Ok;
    std::string check_name;  // Field name, invariant name, guard name, or method name
    std::string detail;
};
```

**Compile-Time Mixin / Trait Flattening**:
- When `ActiveTypeDef::mixins` lists reusable traits (e.g., `["traits.WormLockable@1", "traits.Auditable@1"]`), `ActiveType::compile(def, registry)` resolves and flattens all mixin fields, invariants, properties, transition guards, and methods at compile time (detecting field type conflicts or cyclic mixins with `ErrorCode::DomainValidationFailed` / `CycleDetected`) — incurring **zero runtime inheritance overhead**.

**`ActiveType` Runtime Operations** (all `const`, thread-safe, 0 hot-path heap allocations on read/validate/guard paths):
- `ActiveType::compile(const ActiveTypeDef& def, const ActiveTypeRegistry* mixin_registry = nullptr, std::shared_ptr<const Schema> schema = nullptr, ExecLimits limits = {})`
- `ActiveType::compile_json(std::string_view json, ...)` / `compile_lite3(const lite3cpp::Buffer& buf, ...)`
- `encode_json()` / `encode_lite3(lite3cpp::Buffer& out)` / `export_schema_json()`
- `uint64_t type_fingerprint() const noexcept` — deterministic 64-bit hash over `name`, `version`, canonicalized fields, and all compiled AST fingerprints.
- `ActiveValidationResult create_object(lite3cpp::Buffer& out, EvalFrame& frame, lite3cpp::BufferView args_ctx = {}, bool stamp_type_tags = true) const noexcept` — executes optional `constructor` lens from an empty object + `args_ctx` (stamping `"__type"` and `"__fp"` when `stamp_type_tags == true`), validates post-state `validate(out.view(), frame, args_ctx)`, and clears `out` fail-closed on any violation.
- `ActiveValidationResult validate_shape(lite3cpp::BufferView view) const noexcept` — linear scan over pre-hashed `CompiledFieldSpec` vector (`HashedKey` segments computed once at compile time).
- `ActiveValidationResult validate(lite3cpp::BufferView view, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept` — runs `validate_shape` then all compiled `invariants`.
- `ExecResult eval_property(lite3cpp::BufferView view, std::string_view prop_name, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept` — evaluates named computed property.
- `ActiveValidationResult can_transition(lite3cpp::BufferView old_view, lite3cpp::BufferView new_view, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept` — runs all compiled `transition_guards` against `(old_view, new_view, ctx)`.
- `ActiveValidationResult invoke_method(lite3cpp::BufferView old_view, std::string_view method_name, lite3cpp::Buffer& out, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept`:
  1. Checks method existence and buffer-aliasing safety (`old_view` / `ctx` must not overlap `out`).
  2. Evaluates optional `precondition(old_view, ctx)`.
  3. Runs method's `lite3.lens@1` `BytecodeVM` transform `old_view → out`.
  4. Validates post-state `validate(out.view(), frame, ctx)`.
  5. Evaluates all `transition_guards` via `can_transition(old_view, out.view(), frame, ctx)`.
  6. **Fail-closed**: if any step fails, calls `out.clear()` and returns exact `ActiveValidationResult`.
- `ActiveValidationResult migrate(lite3cpp::BufferView old_view, std::string_view from_version, lite3cpp::Buffer& out, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept` — runs registered `from_version` migration lens, updates `"__type"`/`"__fp"` if present in `old_view`, and runs `validate(out.view())`; fails closed on error.

### 3.4 `ActiveTypeRegistry` & `ActiveEnvelope`
- **`ActiveTypeRegistry`**:
  - Thread-safe (`std::shared_mutex`) registry mapping:
    - `"name@version"` → `std::shared_ptr<const ActiveType>`
    - `uint64_t type_fingerprint` → `std::shared_ptr<const ActiveType>`
    - `"name"` → latest registered version (for convenience)
  - `resolve_from_buffer(lite3cpp::BufferView view)`: checks `"__fp"` (`i64`) first (O(1) exact fingerprint lookup), falling back to `"__type"` (`str`, `"name@version"`). Returns `nullptr` if neither tag is present (allowing caller/prefix-bound resolution).
- **`ActiveEnvelope`** (Content-Addressed Hybrid Wire Format):
  - Binary Lite3 object: `{"__envelope": 1, "type_name": "...", "type_version": "...", "type_fp": <i64>, "type_def": <bytes>, "data": <bytes> | "batch": [<bytes>, ...]}`.
  - `ActiveEnvelope::pack_single(const ActiveType& type, lite3cpp::BufferView data, lite3cpp::Buffer& out)`
  - `ActiveEnvelope::pack_batch(const ActiveType& type, std::span<const lite3cpp::BufferView> items, lite3cpp::Buffer& out)`
  - `ActiveEnvelope::unpack(lite3cpp::BufferView env, ActiveTypeRegistry& registry, UnpackedEnvelope& out)`:
    - Fast path: if `registry.find_by_fingerprint(type_fp)` hits, skips re-compiling `type_def`!
    - Cold path: decodes `type_def`, verifies compiled `type_fingerprint == type_fp` (fail-closed on mismatch!), caches in `registry`, and returns zero-copy `BufferView`s over the payload item(s).

### 3.5 Optional Z3 Formal Verifier (`include/dendron/active_z3.hpp`)
Built on `dendron_smt_z3`:
- **Domain Axiom Generation**: Automatically asserts every `FieldSpec`'s enum domain (`field ∈ enum_values`) and numeric bounds (`min_i64 <= field <= max_i64`, `min_f64 <= field <= max_f64`) on both `self` / `old` and `new` symbolic states!
- **Symbolic Lens Executor for `lite3.lens@1`**:
  - Models `old` fields as symbolic variables `old.<field>`, initializes `new` map (empty initially, or copy of all known `old` fields on `copy_all`), updates on `copy_field`, `set`, `set_if_missing`, `drop`, `mask`, `rename`, and merges `core.control.if` / `core.control.seq` via `z3::ite` (marking `exact = false` if dynamic `for_each_field` is present).
- **Proof Queries**:
  1. `check_satisfiable(const ActiveType&)` — verifies shape axioms ∧ all `invariants` is `SAT` (catches vacuous/contradictory type definitions).
  2. `prove_invariant_implies(const ActiveType&, property_fn)` — proves `shape_axioms(self) ∧ invariants(self) ⇒ P(self, ctx)` (`UNSAT` = proven; `SAT` = concrete counterexample).
  3. `prove_transition_property(const ActiveType&, property_fn)` — proves `shape_axioms(old) ∧ invariants(old) ∧ shape_axioms(new) ∧ invariants(new) ∧ guards(old, new, ctx) ⇒ P(old, new, ctx)`.
  4. `prove_method_preserves_invariants(const ActiveType&, std::string_view method_name)` — symbolically executes `method`'s lens (`old → new`) and proves `shape_axioms(old) ∧ invariants(old) ∧ pre(old, ctx) ⇒ shape_axioms(new) ∧ invariants(new) ∧ guards(old, new, ctx)`. Returns a concrete counterexample witness (`old.*`, `ctx.*`, resulting `new.*`) if a method can break any invariant or transition guard!
  5. `prove_migration_soundness(const ActiveType& v1, const ActiveType& v2)` — symbolically executes `v2`'s migration lens from `v1.version` and proves `shape_v1(old) ∧ inv_v1(old) ⇒ shape_v2(new) ∧ inv_v2(new)`.

---

## 4. Layer 2: `l3kvg` Storage-Engine Integration

### 4.1 Prefix Binding & Zero-Overhead Fast Path (`include/L3KVG/Engine.hpp`)
- `Engine` owns an `dendron::ActiveTypeRegistry active_types_` and a longest-prefix map protected by `std::shared_mutex active_prefix_mu_`, guarded by `std::atomic<bool> has_active_prefixes_{false}`.
- APIs:
  - `dendron::ActiveTypeRegistry& active_type_registry()`
  - `void bind_active_type_prefix(std::string prefix, std::shared_ptr<const dendron::ActiveType> type)`
  - `bool unbind_active_type_prefix(std::string_view prefix)`
  - `std::shared_ptr<const dendron::ActiveType> resolve_active_type(std::string_view key, lite3cpp::BufferView payload = {}) const`
    - Precedence: buffer `"__fp"`/`"__type"` (if present in `active_types_`) → longest matching bound prefix.

### 4.2 Atomic Striped-Lock Active Mutations
Reuses `Engine::node_rmw_locks_` (64 key-striped mutexes) for deadlock-free single-key atomicity:
- `dendron::ActiveValidationResult Engine::put_active(std::string_view key, lite3cpp::BufferView payload, std::shared_ptr<const dendron::ActiveType> explicit_type = nullptr, uint32_t principal_id = INTERNAL_UID, lite3cpp::BufferView ctx = {})`
  - Under stripe lock: resolves `ActiveType` (explicit → buffer tag → bound prefix); validates `payload`; if `key` already exists in `store_`, reads existing `old_view` (auto-migrating `old_view` if its version differs and a migration lens is registered) and runs `can_transition(old_view, payload, frame, ctx)`; writes to `store_` and invalidates node cache if `n:{hex}`.
- `dendron::ActiveValidationResult Engine::invoke_active_method(std::string_view key, std::string_view method_name, lite3cpp::Buffer& out, std::shared_ptr<const dendron::ActiveType> explicit_type = nullptr, uint32_t principal_id = INTERNAL_UID, lite3cpp::BufferView ctx = {})`
  - Under stripe lock: reads current `old_view` (returning error if absent), runs `type->invoke_method(old_view, method_name, out, frame, ctx)`, writes `out` back to `store_`, invalidates node cache if `n:{hex}`.
- **Strict Interception on Bound Prefixes**:
  - `Engine::put_node` and `Engine::transform_blob` check `if (has_active_prefixes_.load(std::memory_order_relaxed)) [[unlikely]]`: when `key` matches a bound prefix, both validate the new payload and check `can_transition(old_view, new_view)` before persisting (fail-closed!).
- **Computed-Property Bridge into `ShardPushdown` & `PepEngine`**:
  - `CompiledShardPredicate::compile(..., const ActiveType* active_type = nullptr)` runs `inline_active_properties` so shard pushdown predicates can reference `lite3.active.prop("is_durable")` or `lite3.active.prop("is_worm_locked")` with zero runtime call overhead (and `ShardAggRequest` can group or aggregate over an `ActiveType` computed property!). Similarly, `project_lithos` PEP rules can invoke registered Active Type computed properties directly on entity buffers.

### 4.3 Wire Protocol (`l3kvg_server` `ACTIVE_CALL` Opcode)
- `ACTIVE_CALL` receives a binary Lite3 envelope:
  - `{"op": "invoke"|"put", "key": "...", "method": "...", "type": "name@ver"?, "payload": <bytes>?, "ctx": <bytes>?, "envelope": <bytes>?}`
- Dispatches to `Engine::invoke_active_method` or `Engine::put_active` (unpacking `envelope` into `active_type_registry()` if supplied), returning the resulting binary `lite3cpp::Buffer` on success or `{"error": "...", "check_name": "...", "detail": "..."}` on rejection.

---

## 5. Layer 3: `project_lithos` Pilot & Runtime User-Defined Types

### 5.1 Built-In Governance Active Types (`include/lithos/active_types.hpp`, `src/active_types.cpp`)
Operate directly on existing `RefRecord` and `ReplicaRecord` Lite3 field layouts (zero on-disk format migration required):

1. **`lithos.Branch@1`** (matches `RefRecord::serialize()` on-disk Lite3 keys: `head`, `ovl`, `epoch`, `imm`, `worm`, `repl`):
   - **Shape**: `worm: i64 (min: 0)`, `epoch: i64 (min: 0)`, `repl: i64 (min: 0)`, `imm: bool` (optional `head: bytes`).
   - **Invariant (`non_negative_worm`)**: `worm >= 0`.
   - **Computed Properties**:
     - `is_worm_locked`: `worm > ctx_get("now_us")`
     - `worm_years_remaining`: `core.logic.ite(worm > ctx_get("now_us"), (worm - ctx_get("now_us")) / 31536000000000, 0)`
   - **Transition Guards**:
     - `worm_monotonic`: `(!old_prop("is_worm_locked")) || (new_get("worm") >= old_get("worm"))` (an active WORM lock can never shorten).
     - `immutable_ratchet`: `(!old_get("imm")) || new_get("imm")` (an immutable branch can never be unlocked).
   - **Active Method (`extend_worm`)**: precondition `ctx_get("new_worm_until_us") >= get("worm")`; body `copy_all; set("worm", ctx_get("new_worm_until_us"))`.
   - **Z3 Proof**: `prove_method_preserves_invariants("extend_worm")` and `prove_transition_property` prove an active WORM lock can never shorten.

2. **`lithos.Replica@1`** (matches `ReplicaRecord::serialize()` on-disk Lite3 keys: `st` (`0=Intermediate, 1=Good, 2=Stale, 3=Quarantined, 4=Nearline, 5=Staging`), `upd`, `ver`, `cost`, `rsn`):
   - **Shape**: `st: i64 (required, min: 0, max: 5)`, `upd: i64 (min: 0)`, `ver: i64 (min: 0)`, `cost: f64 (min: 0.0)`, optional `rsn: str`.
   - **Invariant (`good_requires_verification`)**: `st != 1 || ver > 0`.
   - **Computed Properties**:
     - `is_readable`: `st == 1` (`Good`)
     - `is_durable`: `st in [1, 4, 5]` (`Good`, `Nearline`, `Staging`)
   - **Transition Guard (`valid_replica_fsm`)**:
     - If `old.st == 3` (`Quarantined`): `new.st in [3, 2, 1]` (`Quarantined`, `Stale`, `Good`) AND (`new.st != 1 || new.ver > old.ver`) (cannot jump directly to `Nearline`, cannot become `Good` without fresh verification).
     - If `old.st == 4` (`Nearline`): `new.st in [4, 5, 1, 3]` (`Nearline`, `Staging`, `Good`, `Quarantined`).
   - **Active Methods**:
     - `mark_quarantined`: precondition `ctx_get("now_us") >= 0`; body `copy_all; set("st", 3); set("rsn", ctx_get("reason")); set("upd", ctx_get("now_us"))`.
     - `mark_verified_good`: precondition `ctx_get("now_us") > get("ver") && ctx_get("now_us") > 0`; body `copy_all; set("st", 1); set("ver", ctx_get("now_us")); set("upd", ctx_get("now_us"))`.
     - `begin_recall`: precondition `get("st") == 4 && ctx_get("now_us") >= 0`; body `copy_all; set("st", 5); set("upd", ctx_get("now_us"))`.
   - **Z3 Proofs**: `st == 3 ⇒ !is_readable()`, `st == 1 ⇒ is_durable()`, and inductive preservation for all three methods.

### 5.2 Dynamic User-Defined Active Types in Lithos HTTP API
Persisted immutably in `MetaStore` under `active_type:{zone}:{name}:{version}` (BLAKE3-sealed, `409 Conflict` on overwrite — identical governance model to `PolicySet`s):
- `POST /admin/types?zone=z` (`ActionBit::PolicyWrite`): compiles an `ActiveTypeDef` JSON payload; when `"verify": true` (default `true` when `LITHOS_HAS_FORMAL_VERIFIER`), runs Z3 `check_satisfiable` + `prove_method_preserves_invariants` for every declared method and rejects with `400 Bad Request` + concrete counterexample if any method can violate an invariant or transition guard! Registers the compiled type into `Engine::active_type_registry()` (and binds `bind_prefix` if provided).
- `GET /admin/types?zone=z[&name=n][&version=v]` (`ActionBit::PolicyRead`): lists registered types or returns `export_schema_json()` for UI editors and AI agents.
- `POST /admin/types/verify?zone=z` (`ActionBit::PolicyRead`): dry-run Z3 verification of a candidate `ActiveTypeDef` (and optional `v1 → v2` migration soundness).
- `POST /admin/types/invoke?zone=z` (`ActionBit::MetaAvuWrite`): invokes a named Active Method atomically on a stored object key via `Engine::invoke_active_method(...)`.

---

## 6. Error Handling, Security & Safety Budgets

- **Fail-Closed Everywhere**: Any malformed `BufferView`, buffer overlap/aliasing, shape violation, invariant failure, failed precondition, failed transition guard, unknown fingerprint, or `ExecLimits` exhaustion leaves storage completely unmodified, clears `out_buf`, and returns a structured `ActiveValidationResult`.
- **Sandboxed Execution Budgets**: Every compiled `BytecodeProgram` inherits bounded `ExecLimits` (step count, recursion depth, copy/output byte limits) — user-defined types cannot infinite-loop, perform syscalls, or exhaust server memory.
- **No Unchecked Writes on Bound Prefixes**: Once a prefix is bound in `l3kvg`, mutations cannot silently bypass guards via `put_node` or `transform_blob`.

---

## 7. Verification & Testing Strategy (TDD)

1. **`project_dendron/tests/test_active_lite3.cpp`**:
   - Shape validation (required, types, enum, min/max bounds, nested dotted paths).
   - Cross-field invariants and compile-time property inlining (including cycle rejection).
   - `(old, new, ctx)` transition guards (`old_get`, `new_get`, `old_prop`, `new_prop`).
   - `invoke_method` success and fail-closed rejection (clearing `out` on precondition, invariant, or guard violation).
   - `v1 → v2` `migration_lens` upgrade + `ActiveEnvelope` single/batch pack/unpack + tampered fingerprint rejection.
   - **Zero-allocation hot-path proof**: override `operator new` and assert `0` heap allocations across 10,000 `validate`, `eval_property`, and `can_transition` calls.
   - **Z3 `ActiveTypeVerifier` tests**: satisfiability check, inductive method preservation proof (`Proven`), buggy method counterexample (`Counterexample` with concrete `old.*`/`ctx.*` witness), and `v1 → v2` migration soundness proof.
2. **`l3kvg/tests/test_active_objects.cpp`**:
   - `put_active` and `invoke_active_method` atomic transitions.
   - Strict prefix interception rejecting invalid `put_node` and `transform_blob` writes while keeping unbound prefixes unaffected.
   - Lazy `v1 → v2` migration on update.
   - Multi-threaded concurrent transitions under striped RMW locks.
   - Binary `ACTIVE_CALL` wire execution (including self-carrying `ActiveEnvelope`).
3. **`project_lithos/tests/test_lithos_active_types.cpp`**:
   - Z3 proofs on `lithos.Branch@1` (WORM monotonicity) and `lithos.Replica@1` (`quarantined ⇒ !is_readable()`, legal FSM, inductive preservation of all methods).
   - Live execution directly over real `RefRecord` and `ReplicaRecord` Lite3 buffers (verifying zero on-disk format break).
   - Live HTTP tests publishing a runtime user-defined type (`clinical.Study@1`) via `POST /admin/types` (with Z3 verification gate rejecting a buggy method with a counterexample and accepting the fixed definition) and invoking transitions via `POST /admin/types/invoke`.
