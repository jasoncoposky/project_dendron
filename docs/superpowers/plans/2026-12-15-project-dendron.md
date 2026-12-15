# `project_dendron` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `project_dendron`, a zero-dependency C++20 (`-fno-rtti`, `-fno-exceptions`) schema-validated flat-arena AST library, 3-tier validator, pass pipeline, zero-copy execution engine, `lite3-cpp` binary/JSON wire codec, and 3 reference dialect demos.

**Architecture:** `dendron_core` provides an immutable flat-array arena IR (`AstModule`), runtime-registered composable dialects (`SchemaRegistry`/`Schema`), a 3-tier validator (structural/safety, gradual static typing, domain hooks), a pass pipeline (`BindLocals`, `ConstantFold`, `NormalizeInSets`), and an O(1) `OpId`-dispatched `ExecutionEngine` using stack-allocated `EvalFrame` and borrowed zero-copy `Value`s. `dendron_dialects` provides reusable `core.*` dialects, and `dendron_codec_lite3` provides direct `lite3cpp::Buffer` binary and JSON codecs.

**Architecture Diagram:**

```mermaid
flowchart LR
    subgraph Codec["dendron_codec_lite3 (-fno-rtti)"]
        L3["lite3cpp::Buffer<br/>(Binary Fast Path)"]
        JS["JSON Text<br/>(via lite3_json)"]
    end

    subgraph Core["dendron_core (Zero-Dep C++20, -fno-rtti -fno-exceptions)"]
        BUILDER["AstBuilder"]
        SCHEMA["SchemaRegistry / Schema"]
        IR["AstModule<br/>(Flat Arena)"]
        VAL["3-Tier Validator"]
        PASS["PassManager"]
        EXEC["ExecutionEngine"]
    end

    subgraph Dialects["dendron_dialects (-fno-rtti -fno-exceptions)"]
        STD["core.literal / core.logic<br/>core.cmp / core.arith / core.control"]
    end

    L3 <--> IR
    JS <--> L3
    BUILDER --> IR
    STD --> SCHEMA
    SCHEMA --> VAL
    SCHEMA --> L3
    IR --> VAL --> PASS --> EXEC
```

**Tech Stack:** C++20, CMake 3.20+, CTest, `/home/darkfell/dev/lib/lite3-cpp` (for `dendron_codec_lite3` only).

## Global Constraints

- `dendron_core` and `dendron_dialects` MUST have **zero external dependencies** (C++20 STL only) and compile cleanly with `-fno-rtti -fno-exceptions -Wall -Wextra`.
- `dendron_codec_lite3` links `/home/darkfell/dev/lib/lite3-cpp` (`LITE3CPP_DIR` CMake variable), compiles with `-fno-rtti`, and catches `lite3cpp::exception` at the boundary—never propagating exceptions to callers.
- **Zero-Copy / Zero-Latency Hard Invariants**: steady-state `ExecutionEngine::eval` performs **0 heap allocations** (verified by `test_zero_alloc`); `Value` uses borrowed `std::string_view` and `BytesView` with explicit `materialize()` only for async boundaries; DJB2 key hashes are pre-computed at build/decode time; `OpId` dispatch uses a flat function-pointer table (no `std::function`, no virtuals, no hash maps).
- All code lives in `/home/darkfell/dev/project_dendron` under namespace `dendron::`.

---

### Task 1: CMake Scaffolding, Core Types, `Value` & Flat-Arena IR

**Files:**
- Create: `/home/darkfell/dev/project_dendron/CMakeLists.txt`
- Create: `/home/darkfell/dev/project_dendron/include/dendron/types.hpp`
- Create: `/home/darkfell/dev/project_dendron/include/dendron/value.hpp`
- Create: `/home/darkfell/dev/project_dendron/include/dendron/ast.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/core/value.cpp`
- Create: `/home/darkfell/dev/project_dendron/src/core/ast.cpp`
- Create: `/home/darkfell/dev/project_dendron/tests/test_main.hpp`
- Test: `/home/darkfell/dev/project_dendron/tests/test_value_and_ir.cpp`

**Interfaces:**
- Consumes: C++20 STL only.
- Produces:
  - `dendron::NodeId`, `OpId`, `TypeId`, `AttrKeyId`, `NodeCategory`, `BuiltinType`, `SourceSpan`, `ErrorCode`, `Diagnostic`, `Result<T>`, `djb2_hash(std::string_view)`
  - `dendron::BytesView`, `OpaqueHandle`, `ValueList`, `ValueMap`, `Value` (`type_id()`, `materialize()`, `is_null()`, `as_*()`, `operator==`, `operator<=>`)
  - `dendron::Node`, `AttrEntry`, `AstModule`, `NodeView`, `AstBuilder`

- [ ] **Step 1: Create CMakeLists.txt, tiny test runner `tests/test_main.hpp`, and failing test `tests/test_value_and_ir.cpp`**

`tests/test_main.hpp`:
```cpp
#pragma once
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string_view>
#include <vector>

namespace dendron::test {
struct TestCase { std::string_view name; void (*fn)(); };
inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}
struct Registrar {
    Registrar(std::string_view name, void (*fn)()) { registry().push_back({name, fn}); }
};
inline int g_failures = 0;
} // namespace dendron::test

#define DENDRON_TEST(name) \
    static void test_##name(); \
    static ::dendron::test::Registrar reg_##name(#name, &test_##name); \
    static void test_##name()

#define DENDRON_EXPECT(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        ++::dendron::test::g_failures; \
    } \
} while (0)

#define DENDRON_ASSERT(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "ASSERT FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        ++::dendron::test::g_failures; \
        return; \
    } \
} while (0)

inline int dendron_run_tests() {
    for (const auto& tc : ::dendron::test::registry()) {
        int before = ::dendron::test::g_failures;
        tc.fn();
        std::printf("[%s] %.*s\n", (::dendron::test::g_failures == before ? "PASS" : "FAIL"),
                    static_cast<int>(tc.name.size()), tc.name.data());
    }
    return ::dendron::test::g_failures == 0 ? 0 : 1;
}
```

`tests/test_value_and_ir.cpp`:
```cpp
#include "test_main.hpp"
#include "dendron/ast.hpp"
#include "dendron/value.hpp"

DENDRON_TEST(value_zero_copy_and_materialize) {
    std::string backing = "hello_zero_copy";
    dendron::Value v = dendron::Value::from_string_view(backing);
    DENDRON_EXPECT(v.type_id() == dendron::kTypeString);
    DENDRON_EXPECT(v.as_string_view().data() == backing.data());

    dendron::Value owned = v.materialize();
    backing[0] = 'X';
    DENDRON_EXPECT(owned.as_string_view() == "hello_zero_copy");

    std::vector<uint8_t> raw = {0xDE, 0xAD, 0xBE, 0xEF};
    dendron::Value bv = dendron::Value::from_bytes_view({raw.data(), raw.size()});
    DENDRON_EXPECT(bv.type_id() == dendron::kTypeBytes);
    dendron::Value bowned = bv.materialize();
    raw[0] = 0x00;
    DENDRON_EXPECT(bowned.as_bytes_view().data[0] == 0xDE);
}

DENDRON_TEST(value_map_sorted_lookup) {
    dendron::ValueMapEntries entries = {
        {"z", dendron::Value::from_i64(2)},
        {"a", dendron::Value::from_i64(1)},
    };
    dendron::Value m = dendron::Value::from_map(std::move(entries));
    DENDRON_EXPECT(m.type_id() == dendron::kTypeMap);
    const auto* val_a = m.map_get("a");
    DENDRON_ASSERT(val_a != nullptr);
    DENDRON_EXPECT(val_a->as_i64() == 1);
}

DENDRON_TEST(ast_builder_flat_arena_and_prehashed_attrs) {
    dendron::AstBuilder b;
    auto leaf = b.node(1, dendron::NodeCategory::Expr)
                    .attr("key", dendron::Value::from_string_view("val"))
                    .build();
    auto root = b.node(2, dendron::NodeCategory::Stmt)
                    .child(leaf)
                    .build();
    b.add_root(root);
    auto mod = b.finish();

    DENDRON_ASSERT(mod->nodes.size() == 2);
    DENDRON_ASSERT(mod->roots.size() == 1);
    dendron::NodeView rv(mod.get(), mod->roots[0]);
    DENDRON_EXPECT(rv.children().size() == 1);
    dendron::NodeView lv(mod.get(), rv.children()[0]);
    const auto* attr = lv.find_attr("key");
    DENDRON_ASSERT(attr != nullptr);
    DENDRON_EXPECT(attr->key_hash == dendron::djb2_hash("key"));
    DENDRON_EXPECT(attr->value.as_string_view() == "val");
}

int main() { return dendron_run_tests(); }
```

- [ ] **Step 2: Run CMake configure/build to verify test fails before implementation**

Run: `cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build && cmake --build /home/darkfell/dev/project_dendron/build --target test_value_and_ir`  
Expected: FAIL (missing `dendron/ast.hpp` / `dendron/value.hpp`).

- [ ] **Step 3: Implement `CMakeLists.txt`, `types.hpp`, `value.hpp/.cpp`, and `ast.hpp/.cpp`**
  - `CMakeLists.txt` defines `dendron_core` with `-fno-rtti -fno-exceptions -Wall -Wextra`, `enable_testing()`, and `test_value_and_ir`.
  - `types.hpp` defines handles (`NodeId`, `OpId`, `TypeId`, `AttrKeyId`), built-in `TypeId` constants (`kTypeVoid`..`kTypeStmt`, `kFirstCustomType = 64`), `djb2_hash`, `SourceSpan`, `ErrorCode`, `Diagnostic`, and exception-free `Result<T>`.
  - `value.hpp/.cpp` implements `Value` (all 11 variant alternatives), `materialize()`, `map_get()` (binary search on sorted `ValueMap`), `operator==`, and `compare()` for deterministic sorting.
  - `ast.hpp/.cpp` implements `Node`, `AttrEntry`, `AstModule` (with `string_pool` and `byte_pool` storing literals once and rebasing `string_view`/`BytesView` offsets in `finish()` so views remain valid after vector growth), `NodeView`, and `AstBuilder`.

- [ ] **Step 4: Build and run `test_value_and_ir`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_value_and_ir && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_value_and_ir --output-on-failure`  
Expected: `100% tests passed`.

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt include/dendron/types.hpp include/dendron/value.hpp include/dendron/ast.hpp src/core/value.cpp src/core/ast.cpp tests/test_main.hpp tests/test_value_and_ir.cpp
git commit -m "feat(core): add CMake scaffolding, Value, and flat-arena AstModule IR"
```

---

### Task 2: Runtime `SchemaRegistry`, `DialectBuilder` & `Schema` Fingerprint

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/schema.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/core/schema.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `src/core/schema.cpp` and `test_schema`)
- Test: `/home/darkfell/dev/project_dendron/tests/test_schema.cpp`

**Interfaces:**
- Consumes: `types.hpp`, `value.hpp`, `ast.hpp` (`NodeView`).
- Produces:
  - `ChildSlot`, `ChildSpec` (`Fixed` / `Variadic`), `AttrSpec`, `TypeInferFn`, `ValidateFn`, `OpDef`, `DialectInfo`
  - `DialectBuilder` (fluent `op(...)`, `opaque_type(...)`), `SchemaRegistry` (`register_dialect`, `freeze() -> Result<std::shared_ptr<const Schema>>`)
  - `Schema` (`find_op(std::string_view) -> std::optional<OpId>`, `op_def(OpId)`, `find_type(std::string_view)`, `type_name(TypeId)`, `fingerprint() -> uint64_t`, `dialects()`, `op_count()`)

- [ ] **Step 1: Write failing test `tests/test_schema.cpp`**

```cpp
#include "test_main.hpp"
#include "dendron/schema.hpp"

DENDRON_TEST(schema_register_freeze_and_fingerprint) {
    dendron::SchemaRegistry reg;
    auto d = reg.dialect("test.logic", 1);
    d.op("test.logic.and", dendron::NodeCategory::Expr)
        .variadic_children(1, 64, dendron::NodeCategory::Expr, dendron::kTypeBool)
        .returns(dendron::kTypeBool)
        .description("Logical conjunction");
    auto opaque = d.opaque_type("test.Vault");
    DENDRON_EXPECT(opaque >= dendron::kFirstCustomType);

    auto res = reg.freeze();
    DENDRON_ASSERT(res.ok());
    auto schema = res.value();
    auto id = schema->find_op("test.logic.and");
    DENDRON_ASSERT(id.has_value());
    DENDRON_EXPECT(schema->op_def(*id).return_type == dendron::kTypeBool);
    DENDRON_EXPECT(schema->fingerprint() != 0);
}

DENDRON_TEST(schema_rejects_duplicate_op_name) {
    dendron::SchemaRegistry reg;
    auto d = reg.dialect("dup", 1);
    d.op("dup.a", dendron::NodeCategory::Expr).returns(dendron::kTypeBool);
    d.op("dup.a", dendron::NodeCategory::Expr).returns(dendron::kTypeInt64);
    auto res = reg.freeze();
    DENDRON_EXPECT(!res.ok());
}

int main() { return dendron_run_tests(); }
```

- [ ] **Step 2: Run build to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_schema`  
Expected: FAIL (missing `dendron/schema.hpp`).

- [ ] **Step 3: Implement `include/dendron/schema.hpp` and `src/core/schema.cpp`**
  - Deterministic 64-bit FNV-1a `schema_fingerprint` computed over sorted dialect names/versions, op names, categories, child specs, attr specs, and return types.
  - Reject duplicate op names or duplicate dialect names in `freeze()`.

- [ ] **Step 4: Build and run `test_schema`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_schema && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_schema --output-on-failure`  
Expected: `100% tests passed`.

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt include/dendron/schema.hpp src/core/schema.cpp tests/test_schema.cpp
git commit -m "feat(core): add runtime SchemaRegistry, DialectBuilder, and deterministic fingerprinting"
```

---

### Task 3: 3-Tier `Validator` (Structural/Safety, Gradual Static Typing, Domain Hooks)

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/validator.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/core/validator.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt`
- Test: `/home/darkfell/dev/project_dendron/tests/test_validator.cpp`

**Interfaces:**
- Consumes: `ast.hpp`, `schema.hpp`.
- Produces:
  - `ValidationLimits { uint32_t max_depth = 64; uint32_t max_nodes = 16384; bool allow_unknown_attrs = false; }`
  - `ValidationResult { bool ok() const; std::vector<Diagnostic> diagnostics; }`
  - `Validator::validate(AstModule& mod, const Schema& schema, ValidationLimits limits = {}) -> ValidationResult`

- [ ] **Step 1: Write failing test `tests/test_validator.cpp`**

Tests covering:
1. Valid expression & statement tree passes all 3 tiers and populates `Node::resolved_type`.
2. Tier 1 errors: unknown `OpId`, out-of-bounds `NodeId`, cycle detection (crafted cyclic `children`), `max_depth` exceeded, `max_nodes` exceeded, arity mismatch, `Expr`/`Stmt` category mismatch, missing required attr, attr type mismatch, enum constraint violation, unknown attr rejected while reserved `"ui"` (`Map`) attr is accepted.
3. Tier 2 gradual typing: `Int64` passed to `Bool` slot fails with `ErrorCode::TypeMismatch`; `Type::Any` passed to `Bool` slot succeeds; `TypeInferFn` custom inference propagates types.
4. Tier 3 domain validator hook: custom `ValidateFn` emits `ErrorCode::DomainValidationFailed` and causes `ok() == false`.

- [ ] **Step 2: Run build to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_validator`  
Expected: FAIL.

- [ ] **Step 3: Implement `include/dendron/validator.hpp` and `src/core/validator.cpp`**
  - Iterative/depth-bounded 3-color DFS for Tier 1 cycle + depth checking (no unbounded C++ recursion).
  - Post-order Tier 2 gradual type checking (`is_type_compatible(actual, expected)` returns true if `actual == kTypeAny || expected == kTypeAny || actual == expected`), updating `mod.nodes[id].resolved_type`.
  - Post-order Tier 3 domain validator invocation.

- [ ] **Step 4: Build and run `test_validator`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_validator && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_validator --output-on-failure`  
Expected: `100% tests passed`.

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt include/dendron/validator.hpp src/core/validator.cpp tests/test_validator.cpp
git commit -m "feat(core): add 3-tier schema validator with gradual typing and safety budgets"
```

---

### Task 4: Standard Reusable Dialects (`dendron_dialects`) & Built-In `PassManager` Passes

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/dialects.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/dialects/std_dialects.cpp`
- Create: `/home/darkfell/dev/project_dendron/include/dendron/pass.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/core/pass.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `dendron_dialects` target and `test_passes`)
- Test: `/home/darkfell/dev/project_dendron/tests/test_passes.cpp`

**Interfaces:**
- Consumes: `ast.hpp`, `schema.hpp`, `validator.hpp`.
- Produces:
  - `register_core_literal(SchemaRegistry&)`, `register_core_logic(SchemaRegistry&)`, `register_core_cmp(SchemaRegistry&)`, `register_core_arith(SchemaRegistry&)`, `register_core_control(SchemaRegistry&)`, `register_all_core_dialects(SchemaRegistry&)`
  - `BindLocalsPass` (`bind_locals(AstModule&, const Schema&) -> ValidationResult`)
  - `ConstantFoldPass` (`constant_fold(const AstModule&, const Schema&) -> Result<AstModule>`)
  - `NormalizeInSetsPass` (`normalize_in_sets(const AstModule&, const Schema&) -> Result<AstModule>`)
  - `PassManager` (`add_transform(TransformFn)`, `run(const AstModule&, const Schema&) -> Result<std::shared_ptr<const AstModule>>`)

- [ ] **Step 1: Write failing test `tests/test_passes.cpp`**

Tests covering:
1. `BindLocalsPass`: resolves `core.control.let` + `core.control.var` and `core.control.for_each` loop variable into dense `local_slot` indices; rejects unbound `core.control.var` with `ErrorCode::UnboundVariable`.
2. `ConstantFoldPass`: folds `core.arith.add(2, 3)` → `core.literal.i64(5)`, folds `core.logic.not(true)` → `false`, folds `core.control.if(true, then, else)` → `then`.
3. `NormalizeInSetsPass`: deduplicates and sorts static `set` `ValueList` attribute on `core.cmp.in` so binary search works cleanly.

- [ ] **Step 2: Run build to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_passes`  
Expected: FAIL.

- [ ] **Step 3: Implement `dialects.hpp`, `std_dialects.cpp`, `pass.hpp`, and `pass.cpp`**
  - Standard ops registered with exact names, categories, child specs, attr specs, and type inference:
    - `core.literal`: `null`, `bool`, `i64`, `f64`, `str`, `bytes`, `list`, `map`
    - `core.logic`: `all_of`, `any_of`, `not`
    - `core.cmp`: `eq`, `neq`, `lt`, `lte`, `gt`, `gte`, `in`, `prefix`, `between`
    - `core.arith`: `add`, `sub`, `mul`, `div`, `neg`
    - `core.control`: `seq`, `if`, `let`, `var`, `for_each`, `return`, `break`, `halt`, `delay`
  - `PassManager` runs transform passes and re-validates/seals the resulting `AstModule`.

- [ ] **Step 4: Build and run `test_passes`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_passes && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_passes --output-on-failure`  
Expected: `100% tests passed`.

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt include/dendron/dialects.hpp src/dialects/std_dialects.cpp include/dendron/pass.hpp src/core/pass.cpp tests/test_passes.cpp
git commit -m "feat(dialects,passes): add core standard dialects and BindLocals/ConstantFold/NormalizeInSets passes"
```

---

### Task 5: Zero-Copy `ExecutionEngine` (`EvalFrame`, `HostContext`, `ExecLimits`, `AsyncScheduler`)

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/engine.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/core/engine.cpp`
- Modify: `/home/darkfell/dev/project_dendron/include/dendron/dialects.hpp` & `src/dialects/std_dialects.cpp` (add `register_core_handlers(ExecutionEngine&, const Schema&)`)
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt`
- Test: `/home/darkfell/dev/project_dendron/tests/test_engine.cpp`
- Test: `/home/darkfell/dev/project_dendron/tests/test_zero_alloc.cpp`

**Interfaces:**
- Consumes: `ast.hpp`, `schema.hpp`, `dialects.hpp`.
- Produces:
  - `EvalFrame` (16 inline `Value` slots + overflow, `slot(uint16_t)`, `materialize()`)
  - `HostContext` (fixed 16-slot `void*` table, `set<T>(uint16_t slot, T*)`, `get<T>(uint16_t slot)`)
  - `ExecLimits { uint32_t max_steps = 100000; uint16_t max_depth = 64; uint32_t max_loop_iterations = 10000; }`
  - `ExecSignal { Continue, Return, Break, Halt, Error }`
  - `AsyncTask` (holds `std::shared_ptr<const AstModule>`, `NodeId body`, materialized `EvalFrame`) & `AsyncScheduler`
  - `ExecContext` (`eval_expr(NodeId)`, `exec_stmt(NodeId)`, `frame`, `host`, `limits`, `scheduler`, `error_code`, `return_value`)
  - `ExecutionEngine` (`bind_expr(OpId, ExprHandler)`, `bind_stmt(OpId, StmtHandler)`, `eval(const AstModule&, NodeId, EvalFrame&, HostContext&, ExecLimits) -> ExecResult`, `exec(...)`)

- [ ] **Step 1: Write failing tests `tests/test_engine.cpp` and `tests/test_zero_alloc.cpp`**

`test_engine.cpp` covers:
- Short-circuiting `all_of`/`any_of` (second child with side-effect counter not evaluated when short-circuited).
- `let`, `var`, `if`, `seq`, `for_each`, `break`, `return`, `halt`.
- `core.cmp.in` O(log N) binary search on normalized sets + dynamic RHS list.
- `ExecLimits` enforcement (`max_steps` and `max_loop_iterations` return `ErrorCode::ExecStepLimitExceeded` / `ExecLoopLimitExceeded`).
- `core.control.delay` materializes `EvalFrame` (verified by mutating the original borrowed string buffer before running the scheduled `AsyncTask`!) and invokes `AsyncScheduler`.

`test_zero_alloc.cpp` overrides global `operator new` with an atomic counter enabled during `engine.eval(...)` and asserts `alloc_count == 0` across 1,000 evaluations of a realistic policy AST reading zero-copy `std::string_view` fields from `HostContext`!

- [ ] **Step 2: Run build to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_engine test_zero_alloc`  
Expected: FAIL.

- [ ] **Step 3: Implement `engine.hpp`, `engine.cpp`, and `register_core_handlers` in `std_dialects.cpp`**
  - Flat `std::vector<ExprHandler>` and `std::vector<StmtHandler>` sized to `schema.op_count()`.
  - Zero allocations in `eval_expr` / `exec_stmt` hot path.

- [ ] **Step 4: Build and run `test_engine` and `test_zero_alloc`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_engine test_zero_alloc && ctest --test-dir /home/darkfell/dev/project_dendron/build -R "test_engine|test_zero_alloc" --output-on-failure`  
Expected: `100% tests passed` with `0` hot-path allocations.

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt include/dendron/engine.hpp src/core/engine.cpp include/dendron/dialects.hpp src/dialects/std_dialects.cpp tests/test_engine.cpp tests/test_zero_alloc.cpp
git commit -m "feat(engine): add zero-copy OpId-dispatched ExecutionEngine with EvalFrame and AsyncScheduler"
```

---

### Task 6: `dendron_codec_lite3` (Binary `lite3cpp::Buffer` + JSON + Schema Export)

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/codec_lite3.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/codec_lite3/codec_lite3.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `LITE3CPP_DIR` option defaulting to `${CMAKE_CURRENT_SOURCE_DIR}/../lib/lite3-cpp`, add `dendron_codec_lite3` target with `-fno-rtti`, add `test_codec_lite3`)
- Test: `/home/darkfell/dev/project_dendron/tests/test_codec_lite3.cpp`

**Interfaces:**
- Consumes: `ast.hpp`, `schema.hpp`, `lite3cpp::Buffer`, `lite3cpp::lite3_json`.
- Produces:
  - `DecodeOptions { bool verify_fingerprint = false; bool validate_on_decode = true; ValidationLimits limits{}; }`
  - `decode_lite3(const lite3cpp::Buffer& buf, const Schema& schema, DecodeOptions opts = {}) -> Result<AstModule>`
  - `encode_lite3(const AstModule& mod, const Schema& schema, lite3cpp::Buffer& out) -> Result<void>`
  - `decode_json(std::string_view json, const Schema& schema, DecodeOptions opts = {}) -> Result<AstModule>`
  - `encode_json(const AstModule& mod, const Schema& schema) -> Result<std::string>`
  - `export_schema_lite3(const Schema& schema, lite3cpp::Buffer& out) -> Result<void>`
  - `export_schema_json(const Schema& schema) -> Result<std::string>`

- [ ] **Step 1: Write failing test `tests/test_codec_lite3.cpp`**

Tests covering:
1. Binary `lite3cpp::Buffer` round-trip (`encode_lite3` → `decode_lite3`) preserving ops, scalar/list/map/`Bytes` attrs, named & positional children, and `"ui"` metadata.
2. JSON round-trip (`decode_json` → `encode_json` → `decode_json`) verifying identical execution results before and after transport.
3. Fingerprint mismatch detection when `verify_fingerprint = true`.
4. Malformed JSON / unknown op / bad child slot returns `Diagnostic` with `ErrorCode::WireDecodeError` or `UnknownOp` (no uncaught exceptions).
5. `export_schema_json(schema)` emits valid JSON containing all registered dialects, op names, child specs, attr specs, and descriptions.

- [ ] **Step 2: Run build to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_codec_lite3`  
Expected: FAIL.

- [ ] **Step 3: Implement `codec_lite3.hpp` and `codec_lite3.cpp`**
  - Direct `lite3cpp::Buffer` traversal using `noexcept` `try_get_*` and `Iterator` wrapped in a `try { ... } catch (const lite3cpp::exception& e)` boundary.
  - Reusable `lite3cpp::Buffer` in `encode_lite3` (`out.clear(); out.init_object();`).
  - `decode_json` uses `lite3cpp::lite3_json::from_json_into(json, tmp_buf)` then calls `decode_lite3`.

- [ ] **Step 4: Build and run `test_codec_lite3`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_codec_lite3 && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_codec_lite3 --output-on-failure`  
Expected: `100% tests passed`.

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt include/dendron/codec_lite3.hpp src/codec_lite3/codec_lite3.cpp tests/test_codec_lite3.cpp
git commit -m "feat(codec): add dendron_codec_lite3 for zero-copy binary and JSON AST/schema transport"
```

---

### Task 7: 3 Reference Dialect Demos (`pep_policy_demo`, `genquery_demo`, `smt_lowering_demo`)

**Files:**
- Create: `/home/darkfell/dev/project_dendron/examples/pep_policy_demo.cpp`
- Create: `/home/darkfell/dev/project_dendron/examples/genquery_demo.cpp`
- Create: `/home/darkfell/dev/project_dendron/examples/smt_lowering_demo.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (register all 3 demos as executables and CTest entries)

**Interfaces:**
- Consumes: `dendron_core`, `dendron_dialects`, `dendron_codec_lite3`.
- Produces: 3 runnable, self-verifying example executables (exit code 0 on pass).

- [ ] **Step 1: Implement `examples/pep_policy_demo.cpp`**
  - Registers `lithos.pep@1` dialect (`req_str`, `principal_avu`, `allow`, `deny`) on top of `core.*` dialects.
  - Decodes a JSON policy with `"ui"` metadata via `decode_json`, validates, runs `BindLocalsPass` + `NormalizeInSetsPass`, transports over binary `lite3cpp::Buffer`, evaluates against a zero-copy `lite3cpp::Buffer` request payload with `0` allocations, triggers `Delay` via `AsyncScheduler`, and prints `export_schema_json`.

- [ ] **Step 2: Implement `examples/genquery_demo.cpp`**
  - Registers `lithos.genquery@1` dialect (`col`, `like`) on top of `core.literal`, `core.logic`, `core.cmp`.
  - Builds a query AST, runs a custom Pass 1 `PushdownHintExtractor` analysis pass to pull out top-level `And` index predicates, then runs Pass 2 residual `ExecutionEngine` evaluation over sample `CandidateRow`s and asserts exact matched rows.

- [ ] **Step 3: Implement `examples/smt_lowering_demo.cpp`**
  - Registers `insight.smt@1` dialect (`ident`) on top of `core.literal`, `core.logic`, `core.cmp`, `core.arith`.
  - Builds a branch condition AST (e.g., `(x + (2 + 3)) > 10 && flag`), validates, runs `ConstantFoldPass` (folding `2 + 3` → `5`), and runs a `LoweringPass` emitting exact SMT-LIB2 `(and (> (+ x 5) 10) flag)` and asserts the output string.

- [ ] **Step 4: Build and run all 3 demos via CTest**

Run: `cmake --build /home/darkfell/dev/project_dendron/build && ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`  
Expected: All unit tests and all 3 demos pass (`100% tests passed`).

- [ ] **Step 5: Commit**

```bash
cd /home/darkfell/dev/project_dendron
git add CMakeLists.txt examples/pep_policy_demo.cpp examples/genquery_demo.cpp examples/smt_lowering_demo.cpp
git commit -m "feat(examples): add PEP policy, GenQuery pushdown, and SMT lowering dialect demos"
```

---

### Task 8: Final Verification, Documentation & Push

**Files:**
- Modify: `/home/darkfell/dev/project_dendron/README.md` (add build instructions, CMake targets, zero-copy guarantees, and example commands)

- [ ] **Step 1: Update `README.md` with build, test, and usage instructions**
- [ ] **Step 2: Run full clean Release build & full CTest suite**

Run: `cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build_rel -DCMAKE_BUILD_TYPE=Release && cmake --build /home/darkfell/dev/project_dendron/build_rel -j && ctest --test-dir /home/darkfell/dev/project_dendron/build_rel --output-on-failure`  
Expected: Zero compiler warnings on `dendron_*`, `100% tests passed` including `test_zero_alloc`.

- [ ] **Step 3: Commit and push to `origin/main`**

```bash
cd /home/darkfell/dev/project_dendron
git add README.md
git commit -m "docs: add build, architecture, and example usage guide to README"
git push origin main
```
