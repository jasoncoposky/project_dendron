# Direction #2: Zero-Copy Active Objects Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the cross-ecosystem Zero-Copy Active Objects engine (`dendron_active_lite3` + optional Z3 `dendron_active_z3`), striped-lock storage enforcement and `ACTIVE_CALL` wire protocol in `l3kvg`, and built-in governance types (`lithos.Branch@1`, `lithos.Replica@1`) plus runtime `/admin/types` management in `project_lithos`.

**Architecture:** `project_dendron` provides a zero-dependency `lite3.active@1` dialect layered over `core.*` + `lite3.lens@1`, compiling `ActiveTypeDef` (with compile-time mixin flattening and computed-property AST inlining) into pre-hashed field validators and `BytecodeVM` programs with 0 hot-path allocations, plus an optional `dendron_active_z3` formal verifier. `l3kvg` embeds `ActiveTypeRegistry` and an atomic `has_active_prefixes_` fast path on `Engine` for striped-lock atomic transitions, strict interception on bound prefixes, `ShardPushdown` computed-property bridging, and the `ACTIVE_CALL` wire opcode. `project_lithos` registers built-in `lithos.Branch@1` / `lithos.Replica@1` directly on existing on-disk Lite3 layouts and exposes BLAKE3-sealed runtime user-defined types via `/admin/types` with pre-publish Z3 verification gates.

**Architecture Diagram:**

```mermaid
graph TD
    subgraph Dendron["project_dendron"]
        D1["lite3.active@1 Dialect & Property Inliner"] --> D2["ActiveType & Mixin Flattening"]
        D2 --> D3["create_object / invoke_method / migrate"]
        D3 --> D4["JSON/Lite3 Codec, ActiveTypeRegistry & ActiveEnvelope"]
        D2 --> D5["dendron_active_z3: ActiveTypeVerifier"]
    end

    subgraph L3KVG["l3kvg"]
        L1["Engine::put_active / invoke_active_method + Prefix Binding"]
        L2["ShardPushdown Computed-Property Bridge + ACTIVE_CALL RPC"]
        D4 --> L1
        D4 --> L2
        L1 --> L2
    end

    subgraph Lithos["project_lithos"]
        P1["Built-In lithos.Branch@1 & lithos.Replica@1"]
        P2["MetaStore active_type:* + /admin/types HTTP + lithos-cli"]
        D5 --> P1
        D5 --> P2
        L1 --> P1
        L1 --> P2
    end
```

**Tech Stack:** C++20, CMake, Ninja/Make, `lite3-cpp` (`BufferView::try_get_value`), `project_dendron` (`dendron_core`, `dendron_dialects`, `dendron_codec_lite3`, `dendron_lens_lite3`, `dendron_smt_z3`), Z3 4.8.12 (`z3++.h`), `l3kvg`, `project_lithos`, GoogleTest (in `l3kvg`/`project_lithos`) & `test_main.hpp` (in `project_dendron`).

## Global Constraints

- `dendron_active_lite3` MUST compile with `-fno-rtti -Wall -Wextra` and depend ONLY on `dendron_lens_lite3` (zero dependency on `L3KV`, `l3kvg`, `project_lithos`, or `libz3`).
- `dendron_active_z3` MUST build conditionally only when `TARGET dendron_smt_z3` exists (omitting `-fno-exceptions` for `z3++.h`, keeping `-fno-rtti -Wall -Wextra`).
- Z3 4.8.12 compatibility: use `Z3_is_string_sort(e.ctx(), e.get_sort())` (never `.is_string()`), non-const `z3::sort&` for `re_sort`, and `z3::prefixof(prefix, str)`.
- Hot-path `validate_shape`, `validate`, `eval_property`, and `can_transition` MUST execute with **0 heap allocations** in steady state when given a reusable `dendron::EvalFrame`.
- Fail-closed everywhere: any error, aliasing overlap, shape/invariant/guard failure, or `ExecLimits` exhaustion clears `out` and leaves storage untouched.
- Zero on-disk format break for existing Lithos `RefRecord` (`head`, `ovl`, `epoch`, `imm`, `worm`, `repl`, `avu`) and `ReplicaRecord` (`st`, `upd`, `ver`, `cost`, `rsn`) buffers.
- In `project_lithos`, preserve all pre-existing uncommitted working-tree changes when staging commits (add new HTTP routes in a dedicated `src/http_routes_active_types.cpp` file).

---

### Task 1: `lite3.active@1` Dialect, Host Handlers & Property Inlining Pass

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/active_lite3.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt:78-188`
- Test: `/home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp`

**Interfaces:**
- Consumes: `dendron::default_lens_schema()`, `dendron::bind_lite3_lens_handlers()`, `dendron::kLensContextHostSlot`, `lite3cpp::BufferView::try_get_value()`
- Produces:
  - `inline constexpr uint16_t kActiveContextHostSlot = 1;`
  - `struct ActiveContext { lite3cpp::BufferView old_in; lite3cpp::BufferView new_in; };`
  - `void register_lite3_active_dialect(SchemaRegistry& reg);`
  - `std::shared_ptr<const Schema> default_active_schema();`
  - `void bind_lite3_active_handlers(ExecutionEngine& engine, const Schema& schema);`
  - `Result<AstModule> inline_active_properties(const AstModule& mod, const Schema& schema, const std::unordered_map<std::string, std::shared_ptr<const AstModule>>& props);`

- [ ] **Step 1: Write the failing test**

Create [test_active_lite3.cpp](file:///home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp):

```cpp
#include "dendron/active_lite3.hpp"
#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "test_main.hpp"

#include "buffer.hpp"
#include "utils/hash.hpp"

#include <unordered_map>

using namespace dendron;

namespace {
lite3cpp::HashedKey hk(std::string_view s) { return lite3cpp::HashedKey(s); }
}  // namespace

TEST(active_dialect_old_new_get_and_property_inlining) {
    auto schema = default_active_schema();
    ASSERT_TRUE(schema != nullptr);
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ASSERT_TRUE(schema->find_op("lite3.active.old_get").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.old_has").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.new_get").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.new_has").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.prop").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.old_prop").has_value());
    ASSERT_TRUE(schema->find_op("lite3.active.new_prop").has_value());

    // Property: is_locked := get("worm") > ctx_get("now_us")
    AstBuilder pb;
    NodeId p_worm = pb.node(op("lite3.lens.get"), NodeCategory::Expr)
                        .attr("path", Value::from_string("worm"))
                        .build();
    NodeId p_now = pb.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                       .attr("path", Value::from_string("now_us"))
                       .build();
    NodeId p_root = pb.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(p_worm)
                        .child(p_now)
                        .build();
    pb.add_root(p_root);
    auto prop_mod = std::make_shared<AstModule>(pb.build_mutable());

    // Guard: (!old_prop("is_locked")) || (new_get("worm") >= old_get("worm"))
    AstBuilder gb;
    NodeId old_locked = gb.node(op("lite3.active.old_prop"), NodeCategory::Expr)
                            .attr("name", Value::from_string("is_locked"))
                            .build();
    NodeId not_locked = gb.node(op("core.logic.not"), NodeCategory::Expr)
                            .child(old_locked)
                            .build();
    NodeId new_w = gb.node(op("lite3.active.new_get"), NodeCategory::Expr)
                       .attr("path", Value::from_string("worm"))
                       .build();
    NodeId old_w = gb.node(op("lite3.active.old_get"), NodeCategory::Expr)
                       .attr("path", Value::from_string("worm"))
                       .build();
    NodeId gte = gb.node(op("core.cmp.gte"), NodeCategory::Expr)
                     .child(new_w)
                     .child(old_w)
                     .build();
    NodeId g_root = gb.node(op("core.logic.any_of"), NodeCategory::Expr)
                        .child(not_locked)
                        .child(gte)
                        .build();
    gb.add_root(g_root);

    std::unordered_map<std::string, std::shared_ptr<const AstModule>> props;
    props["is_locked"] = prop_mod;

    auto inlined = inline_active_properties(gb.build_mutable(), *schema, props);
    ASSERT_TRUE(inlined.ok());

    PassManager pm;
    pm.add_transform(&constant_fold);
    auto sealed = pm.run(inlined.value(), *schema);
    ASSERT_TRUE(sealed.ok());

    ExecutionEngine engine(*schema);
    bind_lite3_active_handlers(engine, *schema);
    auto prog = compile_bytecode(sealed.value(), sealed.value()->roots[0], *schema, engine);
    ASSERT_TRUE(prog.ok());

    lite3cpp::Buffer old_b(128), new_b(128), ctx_b(128);
    old_b.init_object(); old_b.set_i64(0, hk("worm"), 5000);
    new_b.init_object(); new_b.set_i64(0, hk("worm"), 4000);
    ctx_b.init_object(); ctx_b.set_i64(0, hk("now_us"), 1000);

    LensContext lctx{old_b.view(), nullptr, ctx_b.view()};
    ActiveContext actx{old_b.view(), new_b.view()};
    HostContext host;
    host.set(kLensContextHostSlot, &lctx);
    host.set(kActiveContextHostSlot, &actx);
    EvalFrame frame;

    // Locked (5000 > 1000) and shortened (4000 < 5000) -> false
    ExecResult r1 = BytecodeVM::run(*prog.value(), frame, host);
    ASSERT_TRUE(r1.ok());
    ASSERT_EQ(r1.value.as_bool(), false);

    // Extend (6000 >= 5000) -> true
    new_b.set_i64(0, hk("worm"), 6000);
    actx.new_in = new_b.view();
    frame.reset();
    ExecResult r2 = BytecodeVM::run(*prog.value(), frame, host);
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(r2.value.as_bool(), true);
}

TEST(active_property_inlining_rejects_cycles) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    auto make_prop_ref = [&](std::string_view target) {
        AstBuilder b;
        NodeId r = b.node(op("lite3.active.prop"), NodeCategory::Expr)
                       .attr("name", Value::from_string(target))
                       .build();
        b.add_root(r);
        return std::make_shared<AstModule>(b.build_mutable());
    };

    std::unordered_map<std::string, std::shared_ptr<const AstModule>> props;
    props["a"] = make_prop_ref("b");
    props["b"] = make_prop_ref("a");

    auto res = inline_active_properties(*props["a"], *schema, props);
    ASSERT_FALSE(res.ok());
    ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::CycleDetected);
}
```

- [ ] **Step 2: Wire `dendron_active_lite3` and `test_active_lite3` into `CMakeLists.txt` and run to confirm failure**

Edit [CMakeLists.txt](file:///home/darkfell/dev/project_dendron/CMakeLists.txt):

```diff
 add_library(dendron_lens_lite3 STATIC
     src/lens_lite3/lens_lite3.cpp
 )
@@
 target_compile_options(dendron_lens_lite3 PRIVATE
     -fno-rtti
     -Wall
     -Wextra
 )
+
+add_library(dendron_active_lite3 STATIC
+    src/active_lite3/active_lite3.cpp
+)
+
+target_link_libraries(dendron_active_lite3 PUBLIC dendron_lens_lite3)
+
+target_compile_options(dendron_active_lite3 PRIVATE
+    -fno-rtti
+    -Wall
+    -Wextra
+)
```

And in the `if(DENDRON_BUILD_TESTS)` block:

```diff
     add_test(NAME test_lens_lite3 COMMAND test_lens_lite3)
+
+    add_executable(test_active_lite3 tests/test_active_lite3.cpp)
+    target_link_libraries(test_active_lite3 PRIVATE dendron_active_lite3)
+    target_include_directories(test_active_lite3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
+    target_compile_options(test_active_lite3 PRIVATE
+        -fno-rtti
+        -Wall
+        -Wextra
+    )
+    add_test(NAME test_active_lite3 COMMAND test_active_lite3)
```

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_active_lite3`
Expected: FAIL (missing `include/dendron/active_lite3.hpp` and `src/active_lite3/active_lite3.cpp`).

- [ ] **Step 3: Implement `include/dendron/active_lite3.hpp` and Task 1 implementation in `src/active_lite3/active_lite3.cpp`**

Create [active_lite3.hpp](file:///home/darkfell/dev/project_dendron/include/dendron/active_lite3.hpp) declaring all Layer 1 data structures (`ActiveContext`, `FieldSpec`, `ActiveMethodDef`, `ActiveTypeDef`, `ActiveValidationResult`, `ActiveType`, `ActiveTypeRegistry`, `UnpackedEnvelope`, `ActiveEnvelope`) and dialect/inlining functions (`register_lite3_active_dialect`, `default_active_schema`, `bind_lite3_active_handlers`, `inline_active_properties`).

In [active_lite3.cpp](file:///home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp):
- Register all 7 `lite3.active.*` ops (`old_get`, `old_has`, `new_get`, `new_has`, `prop`, `old_prop`, `new_prop`).
- Implement `default_active_schema()` (memoized `static const std::shared_ptr<const Schema>` registering `register_all_core_dialects`, `register_lite3_lens_dialect`, and `register_lite3_active_dialect`).
- Implement `bind_lite3_active_handlers(ExecutionEngine&, const Schema&)` calling `bind_lite3_lens_handlers` and binding `old_get`, `old_has`, `new_get`, `new_has` using `BufferView::try_get_value` and an ABA-free content-verified 32-slot `thread_local` single-segment `HashedKey` cache (matching `lens_lite3.cpp`).
- Implement `inline_active_properties(...)`: recursive AST cloner with `TargetView { Self, Old, New }` mode and an active-recursion `std::vector<std::string>` stack that returns `ErrorCode::CycleDetected` on cycles and `ErrorCode::DomainValidationFailed` on missing properties; when cloning inside `Old` or `New` mode, rewrites `lite3.lens.get` -> `lite3.active.old_get`/`new_get` and `lite3.lens.has` -> `lite3.active.old_has`/`new_has`, while keeping `lite3.lens.ctx_get` untouched.

- [ ] **Step 4: Build and run `test_active_lite3`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_active_lite3 --output-on-failure`
Expected: PASS (2/2 tests).

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/project_dendron add CMakeLists.txt include/dendron/active_lite3.hpp src/active_lite3/active_lite3.cpp tests/test_active_lite3.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(active): add lite3.active@1 dialect, handlers, and property inlining pass"
```

---

### Task 2: `ActiveType` Compilation, Mixin Flattening, Shape Validation & Computed Properties (Zero-Alloc Proof)

**Files:**
- Modify: `/home/darkfell/dev/project_dendron/include/dendron/active_lite3.hpp`
- Modify: `/home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp`
- Test: `/home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp`

**Interfaces:**
- Consumes: Task 1 (`default_active_schema`, `bind_lite3_active_handlers`, `inline_active_properties`)
- Produces:
  - `Result<std::shared_ptr<const ActiveType>> ActiveType::compile(const ActiveTypeDef& def, const ActiveTypeRegistry* mixin_registry = nullptr, std::shared_ptr<const Schema> schema = nullptr, ExecLimits limits = {})`
  - `uint64_t ActiveType::type_fingerprint() const noexcept`
  - `ActiveValidationResult ActiveType::validate_shape(lite3cpp::BufferView view) const noexcept`
  - `ActiveValidationResult ActiveType::validate(lite3cpp::BufferView view, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept`
  - `ExecResult ActiveType::eval_property(lite3cpp::BufferView view, std::string_view prop_name, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept`

- [ ] **Step 1: Write failing tests for shape validation, invariants, mixins, computed properties, and 0-alloc hot path**

Append to [test_active_lite3.cpp](file:///home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp):

```cpp
TEST(active_type_shape_invariants_properties_and_mixins) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    // Mixin trait: traits.Auditable@1 adds required `owner: str` and property `has_owner`
    ActiveTypeDef trait;
    trait.name = "traits.Auditable";
    trait.version = "1";
    trait.fields.push_back(FieldSpec{"owner", kTypeString, true, {}, {}, {}, {}, {}});
    {
        AstBuilder b;
        NodeId r = b.node(op("lite3.lens.has"), NodeCategory::Expr)
                       .attr("path", Value::from_string("owner"))
                       .build();
        b.add_root(r);
        trait.properties.emplace_back("has_owner", std::make_shared<AstModule>(b.build_mutable()));
    }
    auto compiled_trait = ActiveType::compile(trait);
    ASSERT_TRUE(compiled_trait.ok());

    ActiveTypeRegistry reg;
    ASSERT_TRUE(reg.register_type(compiled_trait.value()));

    // Concrete type mixing in traits.Auditable@1
    ActiveTypeDef def;
    def.name = "demo.Sample";
    def.version = "1";
    def.mixins.push_back("traits.Auditable@1");
    def.fields.push_back(FieldSpec{"status", kTypeString, true, {"draft", "approved", "archived"}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"score", kTypeInt64, true, {}, int64_t{0}, int64_t{100}, {}, {}});
    def.fields.push_back(FieldSpec{"meta.region", kTypeString, false, {}, {}, {}, {}, {}});
    // Invariant: status != "approved" || score >= 50
    {
        AstBuilder b;
        NodeId st = b.node(op("lite3.lens.get"), NodeCategory::Expr).attr("path", Value::from_string("status")).build();
        NodeId neq = b.node(op("core.cmp.neq"), NodeCategory::Expr)
                         .child(st)
                         .child(b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string("approved")).build())
                         .build();
        NodeId sc = b.node(op("lite3.lens.get"), NodeCategory::Expr).attr("path", Value::from_string("score")).build();
        NodeId gte = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                         .child(sc)
                         .child(b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(50)).build())
                         .build();
        NodeId root = b.node(op("core.logic.any_of"), NodeCategory::Expr).child(neq).child(gte).build();
        b.add_root(root);
        def.invariants.emplace_back("approved_min_score", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Computed property: tier := ite(score >= 80, "gold", "standard")
    {
        AstBuilder b;
        NodeId sc = b.node(op("lite3.lens.get"), NodeCategory::Expr).attr("path", Value::from_string("score")).build();
        NodeId gt = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                        .child(sc)
                        .child(b.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(80)).build())
                        .build();
        NodeId ite = b.node(op("core.logic.ite"), NodeCategory::Expr)
                         .child(gt)
                         .child(b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string("gold")).build())
                         .child(b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string("standard")).build())
                         .build();
        b.add_root(ite);
        def.properties.emplace_back("tier", std::make_shared<AstModule>(b.build_mutable()));
    }

    auto compiled = ActiveType::compile(def, &reg);
    ASSERT_TRUE(compiled.ok());
    const auto& ty = *compiled.value();
    ASSERT_NE(ty.type_fingerprint(), 0u);

    lite3cpp::Buffer ok_buf(256);
    ok_buf.init_object();
    ok_buf.set_str(0, hk("owner"), "alice");
    ok_buf.set_str(0, hk("status"), "approved");
    ok_buf.set_i64(0, hk("score"), 85);

    EvalFrame frame;
    auto vr = ty.validate(ok_buf.view(), frame);
    ASSERT_TRUE(vr.ok);

    auto pr = ty.eval_property(ok_buf.view(), "tier", frame);
    ASSERT_TRUE(pr.ok());
    ASSERT_EQ(pr.value.as_string_view(), "gold");

    auto inherited_pr = ty.eval_property(ok_buf.view(), "has_owner", frame);
    ASSERT_TRUE(inherited_pr.ok());
    ASSERT_EQ(inherited_pr.value.as_bool(), true);

    // Shape failure: enum violation
    ok_buf.set_str(0, hk("status"), "bogus");
    auto bad_enum = ty.validate(ok_buf.view(), frame);
    ASSERT_FALSE(bad_enum.ok);
    ASSERT_EQ(bad_enum.check_name, "status");

    // Invariant failure: approved with score 20
    ok_buf.set_str(0, hk("status"), "approved");
    ok_buf.set_i64(0, hk("score"), 20);
    auto bad_inv = ty.validate(ok_buf.view(), frame);
    ASSERT_FALSE(bad_inv.ok);
    ASSERT_EQ(bad_inv.check_name, "approved_min_score");
}
```

Also add a dedicated zero-allocation test target `test_active_zero_alloc` (or global `operator new` counter inside `test_active_lite3.cpp` with `g_counting` atomic guard, matching [test_bytecode.cpp](file:///home/darkfell/dev/project_dendron/tests/test_bytecode.cpp#L24-L47)) verifying **0 heap allocations** across 10,000 `validate` + `eval_property` + `can_transition` calls!

- [ ] **Step 2: Run test to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_active_lite3`
Expected: FAIL (unimplemented `ActiveType::compile`, `validate_shape`, `validate`, `eval_property`).

- [ ] **Step 3: Implement `ActiveType::compile`, mixin flattening, pre-hashed `CompiledFieldSpec`, deterministic 64-bit `type_fingerprint`, `validate_shape`, `validate`, and `eval_property`**

In [active_lite3.cpp](file:///home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp):
- Flatten `def.mixins` recursively from `mixin_registry` (detecting missing mixin → `DomainValidationFailed`, cyclic mixin → `CycleDetected`, conflicting field type → `TypeMismatch`), then overlay `def`'s own fields/invariants/properties/guards/methods/migrations.
- Pre-split each `FieldSpec::name` into `std::vector<std::string>` + `std::vector<lite3cpp::HashedKey>` segments at compile time (`CompiledFieldSpec`).
- Inline all properties in every invariant, property, transition guard, constructor, and method AST using `inline_active_properties`, run `PassManager` (`constant_fold`, `normalize_in_sets`, `bind_locals`), and compile each into an immutable `BytecodeProgram`.
- Compute deterministic FNV-1a 64-bit `type_fingerprint_` over `name`, `version`, canonicalized field specs, and compiled AST/bytecode metadata.
- Implement `validate_shape(BufferView)` using single-probe `BufferView::try_get_value` on each pre-hashed `CompiledFieldSpec` (0 allocations on valid path!).
- Implement `validate(BufferView, EvalFrame&, BufferView)` running `validate_shape` then each compiled invariant `BytecodeProgram`.
- Implement `eval_property(BufferView, std::string_view, EvalFrame&, BufferView)` with heterogeneous `std::string_view` lookup (`TransparentStringHash`) and `BytecodeVM::run`.

- [ ] **Step 4: Build and run `test_active_lite3`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_active_lite3 --output-on-failure`
Expected: PASS (including 0 heap allocations across 10,000 hot-path calls).

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/project_dendron add include/dendron/active_lite3.hpp src/active_lite3/active_lite3.cpp tests/test_active_lite3.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(active): implement ActiveType compile, mixins, shape validation, and zero-alloc properties"
```

---

### Task 3: `ActiveType` Constructor (`create_object`), Transition Guards, `invoke_method` & `migrate`

**Files:**
- Modify: `/home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp`
- Test: `/home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp`

**Interfaces:**
- Consumes: Task 2 (`ActiveType::compile`, `validate`, `eval_property`)
- Produces:
  - `ActiveValidationResult ActiveType::create_object(lite3cpp::Buffer& out, EvalFrame& frame, lite3cpp::BufferView args_ctx = {}, bool stamp_type_tags = true) const noexcept`
  - `ActiveValidationResult ActiveType::can_transition(lite3cpp::BufferView old_view, lite3cpp::BufferView new_view, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept`
  - `ActiveValidationResult ActiveType::invoke_method(lite3cpp::BufferView old_view, std::string_view method_name, lite3cpp::Buffer& out, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept`
  - `ActiveValidationResult ActiveType::migrate(lite3cpp::BufferView old_view, std::string_view from_version, lite3cpp::Buffer& out, EvalFrame& frame, lite3cpp::BufferView ctx = {}) const noexcept`

- [ ] **Step 1: Write failing tests for `create_object`, `can_transition`, `invoke_method` (success + fail-closed), and `v1 -> v2` `migrate`**

Append to [test_active_lite3.cpp](file:///home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp):

```cpp
TEST(active_type_constructor_methods_guards_and_migration) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    // Build v1 type with constructor, worm_monotonic guard, extend_worm method, and buggy_shorten method
    ActiveTypeDef v1;
    v1.name = "test.Lock";
    v1.version = "1";
    v1.fields.push_back(FieldSpec{"worm", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});

    // Constructor: sets worm = ctx_get("initial_worm")
    {
        AstBuilder b;
        NodeId s = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                       .attr("key", Value::from_string("worm"))
                       .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                  .attr("path", Value::from_string("initial_worm"))
                                  .build())
                       .build();
        b.add_root(s);
        v1.constructor = ActiveMethodDef{"constructor", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""};
    }
    // Transition guard: new_get("worm") >= old_get("worm")
    {
        AstBuilder b;
        NodeId g = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                       .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr).attr("path", Value::from_string("worm")).build())
                       .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr).attr("path", Value::from_string("worm")).build())
                       .build();
        b.add_root(g);
        v1.transition_guards.emplace_back("worm_monotonic", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Method extend: body copy_all + set("worm", ctx_get("target"))
    {
        AstBuilder b;
        NodeId c_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId set_w = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("worm"))
                           .child(b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                                      .attr("path", Value::from_string("target"))
                                      .build())
                           .build();
        NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt).child(c_all).child(set_w).build();
        b.add_root(seq);
        v1.methods.push_back(ActiveMethodDef{"set_worm", nullptr, std::make_shared<AstModule>(b.build_mutable()), ""});
    }

    auto compiled_v1 = ActiveType::compile(v1);
    ASSERT_TRUE(compiled_v1.ok());

    EvalFrame frame;
    lite3cpp::Buffer args(128), obj(256), out(256);
    args.init_object();
    args.set_i64(0, hk("initial_worm"), 100);

    auto cr = compiled_v1.value()->create_object(obj, frame, args.view(), /*stamp_type_tags=*/true);
    ASSERT_TRUE(cr.ok);
    ASSERT_EQ(*obj.try_get_i64(0, hk("worm")), 100);
    ASSERT_EQ(*obj.try_get_str(0, hk("__type")), "test.Lock@1");
    ASSERT_EQ(*obj.try_get_i64(0, hk("__fp")), static_cast<int64_t>(compiled_v1.value()->type_fingerprint()));

    // Valid transition: 100 -> 200
    lite3cpp::Buffer ctx(128);
    ctx.init_object();
    ctx.set_i64(0, hk("target"), 200);
    auto m_ok = compiled_v1.value()->invoke_method(obj.view(), "set_worm", out, frame, ctx.view());
    ASSERT_TRUE(m_ok.ok);
    ASSERT_EQ(*out.try_get_i64(0, hk("worm")), 200);

    // Illegal transition: 100 -> 50 rejected fail-closed and clears `out`
    ctx.set_i64(0, hk("target"), 50);
    auto m_bad = compiled_v1.value()->invoke_method(obj.view(), "set_worm", out, frame, ctx.view());
    ASSERT_FALSE(m_bad.ok);
    ASSERT_EQ(m_bad.check_name, "worm_monotonic");
    ASSERT_EQ(out.size(), 0u);

    // Build v2 requiring new field `tier: str` with migration lens from "1"
    ActiveTypeDef v2 = v1;
    v2.version = "2";
    v2.fields.push_back(FieldSpec{"tier", kTypeString, true, {"standard", "gold"}, {}, {}, {}, {}});
    {
        AstBuilder b;
        NodeId c_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId set_t = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("tier"))
                           .child(b.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string("standard")).build())
                           .build();
        NodeId seq = b.node(op("core.control.seq"), NodeCategory::Stmt).child(c_all).child(set_t).build();
        b.add_root(seq);
        v2.migrations.emplace_back("1", std::make_shared<AstModule>(b.build_mutable()));
    }
    auto compiled_v2 = ActiveType::compile(v2);
    ASSERT_TRUE(compiled_v2.ok());

    lite3cpp::Buffer migrated(256);
    auto mig = compiled_v2.value()->migrate(obj.view(), "1", migrated, frame);
    ASSERT_TRUE(mig.ok);
    ASSERT_EQ(*migrated.try_get_str(0, hk("tier")), "standard");
    ASSERT_EQ(*migrated.try_get_str(0, hk("__type")), "test.Lock@2");
    ASSERT_EQ(*migrated.try_get_i64(0, hk("__fp")), static_cast<int64_t>(compiled_v2.value()->type_fingerprint()));
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_active_lite3`
Expected: FAIL.

- [ ] **Step 3: Implement `create_object`, `can_transition`, `invoke_method`, and `migrate`**

In [active_lite3.cpp](file:///home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp):
- Add pointer-range overlap guard `views_overlap(BufferView v, const Buffer& out)` checking `v.data() < out.data() + out.capacity() && out.data() < v.data() + v.size()`.
- `create_object`: checks `args_ctx` doesn't alias `out`, initializes `out` as empty object, runs constructor precondition + body lens (or leaves empty object if no constructor), stamps `"__type"` = `name + "@" + version` and `"__fp"` = `static_cast<int64_t>(type_fingerprint_)` when `stamp_type_tags == true`, validates `validate(out.view(), frame, args_ctx)`, clears `out` fail-closed on failure.
- `can_transition`: sets `LensContext{new_view, nullptr, ctx}` + `ActiveContext{old_view, new_view}`, evaluates every compiled transition guard in order, returning the first failing guard name or `ok = true`.
- `invoke_method`: checks aliasing (`old_view`/`ctx` vs `out`), looks up method by name, evaluates optional precondition on `(old_view, ctx)`, executes body lens `old_view -> out`, preserves/stamps `"__type"`/`"__fp"` if `old_view` carried them, validates `validate(out.view(), frame, ctx)`, evaluates `can_transition(old_view, out.view(), frame, ctx)`. Any failure clears `out` and returns the failing `ActiveValidationResult`.
- `migrate`: looks up `from_version` migration lens, executes `old_view -> out`, updates `"__type"` and `"__fp"` if `old_view` had either tag, runs `validate(out.view(), frame, ctx)`, clears `out` on failure.

- [ ] **Step 4: Build and run `test_active_lite3`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_active_lite3 --output-on-failure`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/project_dendron add src/active_lite3/active_lite3.cpp tests/test_active_lite3.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(active): implement create_object, transition guards, invoke_method, and v1->v2 migrate"
```

---

### Task 4: `ActiveTypeDef` JSON/Lite3 Serialization, `ActiveTypeRegistry` & `ActiveEnvelope`

**Files:**
- Modify: `/home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp`
- Test: `/home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp`

**Interfaces:**
- Consumes: Task 3 (`ActiveType`), `dendron::encode_json`/`decode_json`, `dendron::encode_lite3`/`decode_lite3`
- Produces:
  - `Result<std::string> ActiveType::encode_json() const` / `Result<void> ActiveType::encode_lite3(lite3cpp::Buffer& out) const`
  - `std::string ActiveType::export_schema_json() const`
  - `Result<std::shared_ptr<const ActiveType>> ActiveType::compile_json(std::string_view json, const ActiveTypeRegistry* mixin_registry = nullptr, ...)`
  - `Result<std::shared_ptr<const ActiveType>> ActiveType::compile_lite3(const lite3cpp::Buffer& buf, const ActiveTypeRegistry* mixin_registry = nullptr, ...)`
  - `ActiveTypeRegistry`: `register_type`, `unregister_type`, `find_by_name_version`, `find_latest`, `find_by_fingerprint`, `resolve_from_buffer`, `list_types`
  - `ActiveEnvelope::pack_single`, `pack_batch`, `unpack` (with tampered-fingerprint rejection!)

- [ ] **Step 1: Write failing tests for JSON/Lite3 round-trip, `ActiveTypeRegistry`, and `ActiveEnvelope` (single, batch, fast-path hit, tampered fingerprint)**

Append to [test_active_lite3.cpp](file:///home/darkfell/dev/project_dendron/tests/test_active_lite3.cpp):

```cpp
TEST(active_type_json_lite3_roundtrip_registry_and_envelope) {
    ActiveTypeDef def;
    def.name = "clinical.Study";
    def.version = "1";
    def.description = "Clinical trial study object";
    def.fields.push_back(FieldSpec{"study_id", kTypeString, true, {}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"phase", kTypeString, true, {"phase1", "phase2", "phase3"}, {}, {}, {}, {}});
    def.fields.push_back(FieldSpec{"enrolled", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});

    auto compiled = ActiveType::compile(def);
    ASSERT_TRUE(compiled.ok());

    // JSON round-trip preserves identical fingerprint
    auto json_res = compiled.value()->encode_json();
    ASSERT_TRUE(json_res.ok());
    auto from_json = ActiveType::compile_json(json_res.value());
    ASSERT_TRUE(from_json.ok());
    ASSERT_EQ(from_json.value()->type_fingerprint(), compiled.value()->type_fingerprint());

    // Lite3 binary round-trip preserves identical fingerprint
    lite3cpp::Buffer bin_def(1024);
    ASSERT_TRUE(compiled.value()->encode_lite3(bin_def).ok());
    auto from_bin = ActiveType::compile_lite3(bin_def);
    ASSERT_TRUE(from_bin.ok());
    ASSERT_EQ(from_bin.value()->type_fingerprint(), compiled.value()->type_fingerprint());

    // ActiveEnvelope single & batch pack/unpack into fresh receiver registry
    lite3cpp::Buffer rec1(128), rec2(128);
    rec1.init_object(); rec1.set_str(0, hk("study_id"), "S-1"); rec1.set_str(0, hk("phase"), "phase1"); rec1.set_i64(0, hk("enrolled"), 10);
    rec2.init_object(); rec2.set_str(0, hk("study_id"), "S-2"); rec2.set_str(0, hk("phase"), "phase2"); rec2.set_i64(0, hk("enrolled"), 42);

    lite3cpp::Buffer env_buf(2048);
    const std::array<lite3cpp::BufferView, 2> items = {rec1.view(), rec2.view()};
    ASSERT_TRUE(ActiveEnvelope::pack_batch(*compiled.value(), items, env_buf).ok());

    ActiveTypeRegistry receiver_reg;
    UnpackedEnvelope unpacked;
    ASSERT_TRUE(ActiveEnvelope::unpack(env_buf.view(), receiver_reg, unpacked).ok());
    ASSERT_EQ(unpacked.items.size(), 2u);
    ASSERT_EQ(unpacked.type->type_fingerprint(), compiled.value()->type_fingerprint());
    ASSERT_TRUE(receiver_reg.find_by_fingerprint(compiled.value()->type_fingerprint()) != nullptr);

    // Tampered fingerprint must fail closed
    env_buf.set_i64(0, hk("type_fp"), static_cast<int64_t>(compiled.value()->type_fingerprint() ^ 0xFFu));
    ActiveTypeRegistry clean_reg;
    UnpackedEnvelope bad_out;
    auto bad_res = ActiveEnvelope::unpack(env_buf.view(), clean_reg, bad_out);
    ASSERT_FALSE(bad_res.ok());
    ASSERT_EQ(bad_res.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
}
```

- [ ] **Step 2: Run test to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_active_lite3`
Expected: FAIL.

- [ ] **Step 3: Implement `encode_json`, `encode_lite3`, `compile_json`, `compile_lite3`, `export_schema_json`, `ActiveTypeRegistry`, and `ActiveEnvelope`**

In [active_lite3.cpp](file:///home/darkfell/dev/project_dendron/src/active_lite3/active_lite3.cpp):
- Store the original canonical `ActiveTypeDef` inside `ActiveType` so `encode_json()` / `encode_lite3()` / `export_schema_json()` serialize `name`, `version`, `description`, `mixins`, `fields`, `invariants`, `properties`, `transition_guards`, `constructor`, `methods`, and `migrations` (encoding each `AstModule` via `dendron::encode_json` / `dendron::encode_lite3`).
- Implement `ActiveTypeRegistry` with `std::shared_mutex` and transparent `std::string_view` lookups (`by_name_ver_`, `by_fp_`, `latest_by_name_`). `resolve_from_buffer(BufferView)` checks `"__fp"` (`Int64`) first, then `"__type"` (`String`).
- Implement `ActiveEnvelope::pack_single` / `pack_batch` / `unpack` using binary Lite3 object `{ "__envelope": 1, "type_name", "type_version", "type_fp", "type_def": <bytes>, "data" | "batch" }`. On `unpack`, check `registry.find_by_fingerprint(type_fp)` first (O(1) zero-compile fast path); on cache miss, compile `type_def`, assert `compiled->type_fingerprint() == type_fp` (failing closed with `SchemaFingerprintMismatch` otherwise), and register into `registry`.

- [ ] **Step 4: Build and run full `project_dendron` `ctest`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`
Expected: 14/14 tests PASS.

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/project_dendron add src/active_lite3/active_lite3.cpp tests/test_active_lite3.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(active): add JSON/Lite3 codec, ActiveTypeRegistry, and ActiveEnvelope"
```

---

### Task 5: Optional Z3 Formal Verifier (`dendron_active_z3`)

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/active_z3.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/active_lite3/active_z3.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt:90-188`
- Test: `/home/darkfell/dev/project_dendron/tests/test_active_z3.cpp`

**Interfaces:**
- Consumes: `dendron_active_lite3` (`ActiveType`), `dendron_smt_z3` (`SmtZ3Lowerer`)
- Produces:
  - `enum class ActiveProofStatus : uint8_t { Proven, Counterexample, Unknown, Error };`
  - `struct ActiveCounterexample { std::map<std::string, std::string> assignments; };`
  - `struct ActiveProofResult { ActiveProofStatus status; std::optional<ActiveCounterexample> counterexample; std::string message; bool exact{true}; bool is_proven() const noexcept; };`
  - `class SymbolicActiveEnv` (`z3_ctx()`, `field(name)`, `old_field(name)`, `new_field(name)`, `ctx_field(name, type)`, `has_field(name)`, `old_has(name)`, `new_has(name)`)
  - `class ActiveTypeVerifier`:
    - `ActiveProofResult check_satisfiable(const ActiveType& type) const`
    - `ActiveProofResult prove_invariant_implies(const ActiveType& type, PropertyFn prop_fn) const`
    - `ActiveProofResult prove_transition_property(const ActiveType& type, PropertyFn prop_fn) const`
    - `ActiveProofResult prove_method_preserves_invariants(const ActiveType& type, std::string_view method_name) const`
    - `ActiveProofResult prove_migration_soundness(const ActiveType& v1, const ActiveType& v2) const`

- [ ] **Step 1: Write failing Z3 tests in `tests/test_active_z3.cpp` and wire `dendron_active_z3` into `CMakeLists.txt`**

Create [test_active_z3.cpp](file:///home/darkfell/dev/project_dendron/tests/test_active_z3.cpp):

```cpp
#include "dendron/active_z3.hpp"
#include "test_main.hpp"

using namespace dendron;

TEST(active_z3_sat_inductive_preservation_counterexample_and_migration) {
    auto schema = default_active_schema();
    const auto op = [&](std::string_view n) { return *schema->find_op(n); };

    ActiveTypeDef v1;
    v1.name = "z3.Vault";
    v1.version = "1";
    v1.fields.push_back(FieldSpec{"worm", kTypeInt64, true, {}, int64_t{0}, {}, {}, {}});
    v1.fields.push_back(FieldSpec{"imm", kTypeBool, true, {}, {}, {}, {}, {}});

    // Guard: new.worm >= old.worm
    {
        AstBuilder b;
        NodeId g = b.node(op("core.cmp.gte"), NodeCategory::Expr)
                       .child(b.node(op("lite3.active.new_get"), NodeCategory::Expr).attr("path", Value::from_string("worm")).build())
                       .child(b.node(op("lite3.active.old_get"), NodeCategory::Expr).attr("path", Value::from_string("worm")).build())
                       .build();
        b.add_root(g);
        v1.transition_guards.emplace_back("worm_monotonic", std::make_shared<AstModule>(b.build_mutable()));
    }
    // Safe method `extend`: pre ctx.delta >= 0; body copy_all + set("worm", get("worm") + ctx_get("delta"))
    {
        AstBuilder pre;
        NodeId pr = pre.node(op("core.cmp.gte"), NodeCategory::Expr)
                        .child(pre.node(op("lite3.lens.ctx_get"), NodeCategory::Expr).attr("path", Value::from_string("delta")).build())
                        .child(pre.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(0)).build())
                        .build();
        pre.add_root(pr);

        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId sum = body.node(op("core.arith.add"), NodeCategory::Expr)
                         .child(body.node(op("lite3.lens.get"), NodeCategory::Expr).attr("path", Value::from_string("worm")).build())
                         .child(body.node(op("lite3.lens.ctx_get"), NodeCategory::Expr).attr("path", Value::from_string("delta")).build())
                         .build();
        NodeId set_w = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("worm"))
                           .child(sum)
                           .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt).child(c_all).child(set_w).build();
        body.add_root(seq);
        v1.methods.push_back(ActiveMethodDef{
            "extend", std::make_shared<AstModule>(pre.build_mutable()),
            std::make_shared<AstModule>(body.build_mutable()), ""});
    }
    // Buggy method `shrink_bug`: no precondition, sets worm = get("worm") - 1
    {
        AstBuilder body;
        NodeId c_all = body.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId sub = body.node(op("core.arith.sub"), NodeCategory::Expr)
                         .child(body.node(op("lite3.lens.get"), NodeCategory::Expr).attr("path", Value::from_string("worm")).build())
                         .child(body.node(op("core.literal.i64"), NodeCategory::Expr).attr("value", Value::from_i64(1)).build())
                         .build();
        NodeId set_w = body.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("worm"))
                           .child(sub)
                           .build();
        NodeId seq = body.node(op("core.control.seq"), NodeCategory::Stmt).child(c_all).child(set_w).build();
        body.add_root(seq);
        v1.methods.push_back(ActiveMethodDef{"shrink_bug", nullptr, std::make_shared<AstModule>(body.build_mutable()), ""});
    }

    auto compiled_v1 = ActiveType::compile(v1);
    ASSERT_TRUE(compiled_v1.ok());

    ActiveTypeVerifier verifier;
    ASSERT_TRUE(verifier.check_satisfiable(*compiled_v1.value()).is_proven());
    ASSERT_TRUE(verifier.prove_method_preserves_invariants(*compiled_v1.value(), "extend").is_proven());

    auto bug_res = verifier.prove_method_preserves_invariants(*compiled_v1.value(), "shrink_bug");
    ASSERT_EQ(bug_res.status, ActiveProofStatus::Counterexample);
    ASSERT_TRUE(bug_res.counterexample.has_value());
    ASSERT_TRUE(bug_res.counterexample->assignments.count("old.worm") == 1u);

    // Sound v1 -> v2 migration proof
    ActiveTypeDef v2 = v1;
    v2.version = "2";
    v2.fields.push_back(FieldSpec{"tier", kTypeString, true, {"hot", "cold"}, {}, {}, {}, {}});
    {
        AstBuilder mig;
        NodeId c_all = mig.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId set_t = mig.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string("tier"))
                           .child(mig.node(op("core.literal.str"), NodeCategory::Expr).attr("value", Value::from_string("hot")).build())
                           .build();
        NodeId seq = mig.node(op("core.control.seq"), NodeCategory::Stmt).child(c_all).child(set_t).build();
        mig.add_root(seq);
        v2.migrations.emplace_back("1", std::make_shared<AstModule>(mig.build_mutable()));
    }
    auto compiled_v2 = ActiveType::compile(v2);
    ASSERT_TRUE(compiled_v2.ok());
    ASSERT_TRUE(verifier.prove_migration_soundness(*compiled_v1.value(), *compiled_v2.value()).is_proven());
}
```

Add `dendron_active_z3` and `test_active_z3` under `if(TARGET dendron_smt_z3)` in [CMakeLists.txt](file:///home/darkfell/dev/project_dendron/CMakeLists.txt).

- [ ] **Step 2: Run build to confirm failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_active_z3`
Expected: FAIL (missing `include/dendron/active_z3.hpp` and `src/active_lite3/active_z3.cpp`).

- [ ] **Step 3: Implement `include/dendron/active_z3.hpp` and `src/active_lite3/active_z3.cpp`**

In [active_z3.cpp](file:///home/darkfell/dev/project_dendron/src/active_lite3/active_z3.cpp):
- Use `SmtZ3Lowerer` with a custom domain-op callback handling `lite3.lens.get`, `lite3.lens.has`, `lite3.lens.ctx_get`, `lite3.active.old_get`, `lite3.active.old_has`, `lite3.active.new_get`, `lite3.active.new_has` (inferring sort from `FieldSpec` or expression context; defaulting `ctx` fields to `int_const` when compared numerically and `string_const` when compared to strings, using `Z3_is_string_sort`).
- Build `emit_shape_axioms(z3::solver&, prefix, ActiveType)`: for each `FieldSpec`, assert `has_<field>` if `required`, enum disjunction `OR(f == v)` if `!enum_values.empty()`, and `min_i64`/`max_i64`/`min_f64`/`max_f64` bounds.
- Implement `SymbolicLensState` executing `lite3.lens.copy_all`, `copy_all_except`, `copy_field`, `set`, `set_if_missing`, `drop`, `mask`, `rename`, `core.control.seq`, and `core.control.if` (merging `then`/`else` maps via `z3::ite`!). Mark `exact = false` if `for_each_field` is encountered.
- Implement all 5 proof queries (`check_satisfiable`, `prove_invariant_implies`, `prove_transition_property`, `prove_method_preserves_invariants`, `prove_migration_soundness`) with counterexample extraction from `solver.get_model()`.

- [ ] **Step 4: Build and run full `project_dendron` `ctest`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`
Expected: 15/15 tests PASS.

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/project_dendron add CMakeLists.txt include/dendron/active_z3.hpp src/active_lite3/active_z3.cpp tests/test_active_z3.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(active): add optional dendron_active_z3 Z3 formal verifier"
```

---

### Task 6: `l3kvg` Active Type Registry, Striped-Lock Mutations & Strict Prefix Interception

**Files:**
- Modify: `/home/darkfell/dev/l3kvg/CMakeLists.txt:80-136`
- Modify: `/home/darkfell/dev/l3kvg/include/L3KVG/Engine.hpp:130-196`
- Modify: `/home/darkfell/dev/l3kvg/src/Engine.cpp` (constructor, `put_node`, `transform_blob`, new active methods)
- Test: `/home/darkfell/dev/l3kvg/tests/test_active_objects.cpp`

**Interfaces:**
- Consumes: `dendron::ActiveType`, `dendron::ActiveTypeRegistry`, `Engine::node_rmw_locks_`
- Produces:
  - `dendron::ActiveTypeRegistry& Engine::active_type_registry()`
  - `void Engine::bind_active_type_prefix(std::string prefix, std::shared_ptr<const dendron::ActiveType> type)`
  - `bool Engine::unbind_active_type_prefix(std::string_view prefix)`
  - `std::shared_ptr<const dendron::ActiveType> Engine::resolve_active_type(std::string_view key, lite3cpp::BufferView payload = {}) const`
  - `dendron::ActiveValidationResult Engine::put_active(std::string_view key, lite3cpp::BufferView payload, std::shared_ptr<const dendron::ActiveType> explicit_type = nullptr, uint32_t principal_id = INTERNAL_UID, lite3cpp::BufferView ctx = {})`
  - `dendron::ActiveValidationResult Engine::invoke_active_method(std::string_view key, std::string_view method_name, lite3cpp::Buffer& out, std::shared_ptr<const dendron::ActiveType> explicit_type = nullptr, uint32_t principal_id = INTERNAL_UID, lite3cpp::BufferView ctx = {})`

- [ ] **Step 1: Link `dendron_active_lite3` in `l3kvg/CMakeLists.txt` and write failing test `tests/test_active_objects.cpp`**

Update [CMakeLists.txt](file:///home/darkfell/dev/l3kvg/CMakeLists.txt):
```diff
 target_link_libraries(l3kvg_engine PUBLIC
     l3kv_engine
     lite3-cpp
     l3std
     dendron_lens_lite3
+    dendron_active_lite3
     libzmq
```
And add `test_active_objects` executable + `add_test(NAME test_active_objects COMMAND test_active_objects)`.

Create [test_active_objects.cpp](file:///home/darkfell/dev/l3kvg/tests/test_active_objects.cpp) testing:
1. `PutActiveAndInvokeMethodWithTransitionGuard`: creates an active object under `"locks:a"`, extends `worm` (`100 -> 200`, succeeds), tries to shorten (`200 -> 50`, rejected and storage unchanged).
2. `StrictPrefixInterceptionBlocksBadPutNodeAndTransformBlob`: binds `"n:"` (or specific node prefix) to `ActiveType`, asserts invalid `put_node` / `transform_blob` fails closed without modifying storage, while unbound prefixes are unaffected.
3. `LazyV1ToV2MigrationOnUpdate`: writes a v1 record with `"__type": "demo.Item@1"`, binds `"items:"` to `demo.Item@2` (with migration lens from `"1"`), invokes a v2 method on `"items:1"` and verifies seamless auto-migration + persistence.
4. `ConcurrentStripedLockTransitions`: spawns 8 threads performing 50 `invoke_active_method("increment")` calls on the same key and verifies exact final counter `400` with zero lost updates.

- [ ] **Step 2: Run build to confirm failure**

Run: `cmake --build /home/darkfell/dev/l3kvg/build_ninja --target test_active_objects`
Expected: FAIL (missing `Engine` active methods).

- [ ] **Step 3: Implement `Engine` active type registry, prefix binding, `put_active`, `invoke_active_method`, and strict interception**

In [Engine.hpp](file:///home/darkfell/dev/l3kvg/include/L3KVG/Engine.hpp) and [Engine.cpp](file:///home/darkfell/dev/l3kvg/src/Engine.cpp):
- Add members: `dendron::ActiveTypeRegistry active_types_;`, `mutable std::shared_mutex active_prefix_mu_;`, `std::vector<std::pair<std::string, std::shared_ptr<const dendron::ActiveType>>> active_prefixes_;` (kept sorted by descending prefix length for O(k) longest-prefix match), `std::atomic<bool> has_active_prefixes_{false};`.
- `put_active`: under `node_rmw_locks_[stripe]`, resolves `ActiveType`, validates `payload`, checks existing `old_view` (if present and tagged with an older version that has a migration lens on `type`, runs `migrate` to bring `old_view` up to date before `can_transition`), checks `can_transition(old_view, payload, frame, ctx)`, writes to `store_`, and invalidates node cache if `n:{hex}`.
- `invoke_active_method`: under `node_rmw_locks_[stripe]`, fetches `old_view` (error if absent), resolves `ActiveType`, runs lazy migration if `old_view` has an older `"__type"` version and a migration lens exists, runs `type->invoke_method(cur_view, method_name, out, frame, ctx)`, persists `out`, invalidates node cache if `n:{hex}`.
- In `put_node` and `transform_blob`: add `if (has_active_prefixes_.load(std::memory_order_relaxed)) [[unlikely]]` check; if `resolve_active_type(key, new_view)` returns a type, validate `new_view` and check `can_transition(old_view, new_view)` under the stripe lock before calling `store_->put(...)` (clearing `out` and returning `false` on rejection).

- [ ] **Step 4: Build and run `test_active_objects` + `test_dendron_lens`**

Run: `cmake --build /home/darkfell/dev/l3kvg/build_ninja --target test_active_objects test_dendron_lens -j$(nproc) && /home/darkfell/dev/l3kvg/build_ninja/test_active_objects && /home/darkfell/dev/l3kvg/build_ninja/test_dendron_lens`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/l3kvg add CMakeLists.txt include/L3KVG/Engine.hpp src/Engine.cpp tests/test_active_objects.cpp
git -C /home/darkfell/dev/l3kvg commit -m "feat(active): add Engine active type registry, striped-lock mutations, and strict prefix enforcement"
```

---

### Task 7: `ShardPushdown` Computed-Property Bridge & `ACTIVE_CALL` Wire Opcode

**Files:**
- Modify: `/home/darkfell/dev/l3kvg/include/L3KVG/ShardPushdown.hpp`
- Modify: `/home/darkfell/dev/l3kvg/src/ShardPushdown.cpp`
- Modify: `/home/darkfell/dev/l3kvg/src/server/main.cpp:335-355`
- Modify: `/home/darkfell/dev/l3kvg/include/L3KVG/RemoteL3KVClient.hpp`
- Modify: `/home/darkfell/dev/l3kvg/src/RemoteL3KVClient.cpp`
- Test: `/home/darkfell/dev/l3kvg/tests/test_active_objects.cpp`

**Interfaces:**
- Consumes: Task 6 (`Engine::put_active`, `Engine::invoke_active_method`, `Engine::active_type_registry()`), `dendron::inline_active_properties`, `dendron::ActiveEnvelope`
- Produces:
  - `CompiledShardPredicate::compile(..., const dendron::ActiveType* active_type = nullptr)` (supports `lite3.active.prop` inlined at compile time!)
  - `lite3cpp::Buffer execute_wire_active_call(Engine& engine, lite3cpp::BufferView req_env, uint32_t principal_id = l3kv::INTERNAL_UID)`
  - `l3kvg_server` `ACTIVE_CALL` opcode
  - `RemoteL3KVClient::active_call_remote(lite3::NodeID owner_id, lite3cpp::BufferView request_envelope, uint32_t principal_id = l3kv::INTERNAL_UID)`

- [ ] **Step 1: Write failing tests for `ShardPushdown` computed-property filtering and `execute_wire_active_call` (with self-carrying `ActiveEnvelope`)**

Append to [test_active_objects.cpp](file:///home/darkfell/dev/l3kvg/tests/test_active_objects.cpp):
- `ShardPushdownPredicateUsesActiveComputedProperty`: populates 20 `lithos`-style branch records with varying `worm` timestamps, compiles a `CompiledShardPredicate` whose AST is `lite3.active.prop("is_worm_locked")` against the compiled `ActiveType`, runs `engine.pushdown_scan` / `engine.pushdown_aggregate` with `ctx = {"now_us": 500}`, and asserts exact locked count with 0 hot-path allocations.
- `WireActiveCallPutInvokeAndSelfCarryingEnvelope`: packs an `ActiveEnvelope` for a type NOT yet in `engine.active_type_registry()`, sends `"op": "put"` with `"envelope"` through `execute_wire_active_call`, verifies type auto-registration + object storage, then sends `"op": "invoke"` and verifies the transformed binary buffer response (and structured `{"error", "check_name", "detail"}` on guard rejection).

- [ ] **Step 2: Run build to confirm failure**

Run: `cmake --build /home/darkfell/dev/l3kvg/build_ninja --target test_active_objects`
Expected: FAIL.

- [ ] **Step 3: Implement `ShardPushdown` property bridge, `execute_wire_active_call`, `l3kvg_server` `ACTIVE_CALL`, and `RemoteL3KVClient::active_call_remote`**

- In [ShardPushdown.hpp](file:///home/darkfell/dev/l3kvg/include/L3KVG/ShardPushdown.hpp) / [ShardPushdown.cpp](file:///home/darkfell/dev/l3kvg/src/ShardPushdown.cpp):
  - Add optional `const dendron::ActiveType* active_type = nullptr` parameter to `CompiledShardPredicate::compile(...)` (defaulting to `nullptr` for 100% backward compatibility). When non-null, use `default_active_schema()`, call `active_type->inline_properties(raw_ast)` before `PassManager`, and bind handlers with `bind_lite3_active_handlers`.
  - Implement `execute_wire_active_call(Engine&, BufferView req_env, uint32_t principal_id)`: handles optional `"envelope"` (via `ActiveEnvelope::unpack` into `engine.active_type_registry()`), `"op": "put"` → `engine.put_active(...)`, `"op": "invoke"` → `engine.invoke_active_method(...)`, returning result bytes or structured error Lite3 buffer `{error, check_name, detail}`.
- In [main.cpp](file:///home/darkfell/dev/l3kvg/src/server/main.cpp): handle `if (opcode == "ACTIVE_CALL")` calling `l3kvg::execute_wire_active_call(*engine, env_view, principal_id)`.
- In [RemoteL3KVClient.hpp](file:///home/darkfell/dev/l3kvg/include/L3KVG/RemoteL3KVClient.hpp) / [RemoteL3KVClient.cpp](file:///home/darkfell/dev/l3kvg/src/RemoteL3KVClient.cpp): add `active_call_remote` and `active_call_remote_async` sending `"ACTIVE_CALL"`.

- [ ] **Step 4: Build and run `test_active_objects`, `test_shard_pushdown`, and `l3kvg_server`**

Run: `cmake --build /home/darkfell/dev/l3kvg/build_ninja --target test_active_objects test_shard_pushdown l3kvg_server -j$(nproc) && /home/darkfell/dev/l3kvg/build_ninja/test_active_objects && /home/darkfell/dev/l3kvg/build_ninja/test_shard_pushdown`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git -C /home/darkfell/dev/l3kvg add include/L3KVG/ShardPushdown.hpp src/ShardPushdown.cpp src/server/main.cpp include/L3KVG/RemoteL3KVClient.hpp src/RemoteL3KVClient.cpp tests/test_active_objects.cpp
git -C /home/darkfell/dev/l3kvg commit -m "feat(active): add ShardPushdown property bridge, ACTIVE_CALL wire opcode, and RemoteL3KVClient RPC"
```

---

### Task 8: `project_lithos` Built-In Governance Active Types (`lithos.Branch@1`, `lithos.Replica@1`)

**Files:**
- Create: `/home/darkfell/dev/project_lithos/include/lithos/active_types.hpp`
- Create: `/home/darkfell/dev/project_lithos/src/active_types.cpp`
- Modify: `/home/darkfell/dev/project_lithos/CMakeLists.txt:120-165` (add `src/active_types.cpp`, link `dendron_active_lite3` and optionally `dendron_active_z3`)
- Test: `/home/darkfell/dev/project_lithos/tests/test_lithos_active_types.cpp`

**Interfaces:**
- Consumes: `dendron::ActiveType`, `dendron::ActiveTypeRegistry`, `dendron::ActiveTypeVerifier` (when `LITHOS_HAS_FORMAL_VERIFIER`), `RefRecord::serialize()`, `ReplicaRecord::serialize()`
- Produces:
  - `std::shared_ptr<const dendron::ActiveType> lithos::make_branch_active_type();`
  - `std::shared_ptr<const dendron::ActiveType> lithos::make_replica_active_type();`
  - `void lithos::register_builtin_active_types(dendron::ActiveTypeRegistry& reg);`
  - `dendron::ExecResult lithos::eval_entity_active_property(const dendron::ActiveTypeRegistry& reg, std::string_view type_ref, lite3cpp::BufferView entity_view, std::string_view prop_name, dendron::EvalFrame& frame, lite3cpp::BufferView ctx = {});` (bridge callable from `PepEngine` / PEP microservices over zero-copy entity buffers)

- [ ] **Step 1: Write failing test `tests/test_lithos_active_types.cpp` and wire into `CMakeLists.txt`**

Create [test_lithos_active_types.cpp](file:///home/darkfell/dev/project_lithos/tests/test_lithos_active_types.cpp):
1. `BranchActiveTypeOverRealRefRecord`: serializes a real `RefRecord` (`worm_until_us = 1000`, `immutable = false`, `epoch = 1`, `min_replicas = 2`), validates it zero-copy with `lithos.Branch@1`, evaluates `is_worm_locked` and `worm_years_remaining`, invokes `extend_worm` (`1000 -> 5000`, succeeds), rejects shortening (`5000 -> 2000` when `now_us = 500`), and verifies `immutable_ratchet` rejects unlocking `imm: true -> false`.
2. `ReplicaActiveTypeOverRealReplicaRecord`: serializes a real `ReplicaRecord` (`state = ReplicaState::Nearline`, `verified_at_us = 100`, `updated_at_us = 100`, `tier_cost = 0.25`), verifies `is_readable == false` & `is_durable == true`, invokes `begin_recall` (`Nearline -> Staging`), `mark_quarantined` (`-> Quarantined`, `is_readable == false`, `is_durable == false`), rejects direct `Quarantined -> Nearline`, and invokes `mark_verified_good` (`now_us = 200 > ver`, succeeds with `is_readable == true`).
3. `Z3FormalProofsForBranchAndReplica` (`#ifdef LITHOS_HAS_FORMAL_VERIFIER`):
   - `check_satisfiable` passes on both types.
   - `prove_method_preserves_invariants("extend_worm")` passes (`Proven`).
   - `prove_transition_property` proves active WORM lock monotonicity on `lithos.Branch@1`.
   - `prove_invariant_implies` proves `st == 3 => !is_readable` and `st == 1 => is_durable` on `lithos.Replica@1`.
   - `prove_method_preserves_invariants` passes for `mark_quarantined`, `mark_verified_good`, and `begin_recall`.

- [ ] **Step 2: Run build to confirm failure**

Run: `cmake --build /home/darkfell/dev/project_lithos/build --target test_lithos_active_types`
Expected: FAIL.

- [ ] **Step 3: Implement `include/lithos/active_types.hpp` and `src/active_types.cpp`**

Implement `make_branch_active_type()` and `make_replica_active_type()` matching the exact field specs, invariants, computed properties, transition guards, and active methods in Section 5.1 of [2026-12-20-active-objects-design.md](file:///home/darkfell/dev/project_dendron/docs/superpowers/specs/2026-12-20-active-objects-design.md#L237-L266).

- [ ] **Step 4: Build and run `test_lithos_active_types`**

Run: `cmake --build /home/darkfell/dev/project_lithos/build --target test_lithos_active_types -j$(nproc) && /home/darkfell/dev/project_lithos/build/test_lithos_active_types`
Expected: PASS (all runtime + Z3 proof tests green).

- [ ] **Step 5: Commit (selectively staging only our files)**

```bash
git -C /home/darkfell/dev/project_lithos add include/lithos/active_types.hpp src/active_types.cpp tests/test_lithos_active_types.cpp
# Selectively stage only our CMakeLists.txt lines (leaving pre-existing policy_catalog.cpp hunk unstaged)
```

---

### Task 9: `project_lithos` Persistent `/admin/types` API, Z3 Publish Gate & `lithos-cli type`

**Files:**
- Modify: `/home/darkfell/dev/project_lithos/include/lithos/metastore.hpp` (add `ActiveTypeRecord`, `publish_active_type`, `get_active_type`, `list_active_types`)
- Modify: `/home/darkfell/dev/project_lithos/src/metastore.cpp` (implement `active_type:{zone}:{name}:{version}` BLAKE3-sealed immutable storage)
- Create: `/home/darkfell/dev/project_lithos/src/http_routes_active_types.cpp` (dedicated route file for `POST /admin/types`, `GET /admin/types`, `POST /admin/types/verify`, `POST /admin/types/invoke`)
- Modify: `/home/darkfell/dev/project_lithos/include/lithos/http_server.hpp` & `/home/darkfell/dev/project_lithos/src/http_server.cpp` (register built-in types on startup + call `register_active_type_routes()`)
- Modify: `/home/darkfell/dev/project_lithos/include/lithos/cli_client.hpp`, `/home/darkfell/dev/project_lithos/src/cli_client.cpp`, `/home/darkfell/dev/project_lithos/src/cli_main.cpp`
- Modify: `/home/darkfell/dev/project_lithos/CMakeLists.txt` (add `src/http_routes_active_types.cpp`)
- Test: `/home/darkfell/dev/project_lithos/tests/test_lithos_active_types.cpp`

**Interfaces:**
- Consumes: Task 8 (`register_builtin_active_types`), `Engine::active_type_registry()`, `Engine::bind_active_type_prefix()`, `Engine::invoke_active_method()`, `dendron::ActiveTypeVerifier`
- Produces:
  - `POST /admin/types?zone=z` (compile + optional Z3 verify gate + BLAKE3-sealed `MetaStore` persist + register + optional `bind_prefix`; `409 Conflict` on overwrite; `400 Bad Request` + counterexample on Z3 violation)
  - `GET /admin/types?zone=z[&name=n][&version=v]`
  - `POST /admin/types/verify?zone=z` (dry-run Z3 verification + optional `v1 -> v2` migration soundness)
  - `POST /admin/types/invoke?zone=z` (atomic active method invocation via `Engine::invoke_active_method`)
  - `lithos-cli type {ls|publish|verify|invoke}`

- [ ] **Step 1: Write failing live HTTP + CLI test in `tests/test_lithos_active_types.cpp`**

Add `HttpAndCliUserDefinedActiveTypesWithZ3Gate`:
1. Spins up `LithosHttpServer` on ephemeral port (`AuthMode::DisabledDev`), verifies `GET /admin/types` already lists built-in `lithos.Branch@1` and `lithos.Replica@1`.
2. Publishes a buggy `clinical.Study@1` whose `drop_enrollment` method violates `enrolled >= 0` → asserts `POST /admin/types` rejects with `400 Bad Request` and returns a concrete `"counterexample"`!
3. Publishes fixed `clinical.Study@1` (with precondition `enrolled >= delta`, bound to prefix `"study:"`) → asserts `201 Created`, duplicate publish returns `409 Conflict`.
4. Writes initial study object, invokes `enroll` via `POST /admin/types/invoke` (`LithosCliClient::invoke_active_type`) → asserts `200 OK` and updated `enrolled` count; attempts illegal transition → asserts `409 Conflict` with structured `check_name` and unchanged storage!

- [ ] **Step 2: Run build to confirm failure**

Run: `cmake --build /home/darkfell/dev/project_lithos/build --target test_lithos_active_types`
Expected: FAIL.

- [ ] **Step 3: Implement `MetaStore` persistence, `src/http_routes_active_types.cpp`, server wiring, and `lithos-cli type` commands**

- `MetaStore`: persist `active_type:{zone}:{name}:{version}` with `{name, version, digest (BLAKE3), def_json, bind_prefix, created_at_us}` using `store_->cas_put` / existence check returning `false` on duplicate (`409 Conflict`).
- `http_routes_active_types.cpp`:
  - `POST /admin/types` (`ActionBit::PolicyWrite`): compiles `ActiveType::compile_json(...)` with `&store_.engine().active_type_registry()` for mixin resolution; when `verify` is true (default true if `LITHOS_HAS_FORMAL_VERIFIER`), runs `ActiveTypeVerifier::check_satisfiable` + `prove_method_preserves_invariants` for every declared method; persists in `MetaStore`, registers into `store_.engine().active_type_registry()`, and binds `bind_prefix` if provided.
  - `GET /admin/types` (`ActionBit::PolicyRead`): returns all registered types or `export_schema_json()` when `name` + `version` are specified.
  - `POST /admin/types/verify` (`ActionBit::PolicyRead`): dry-run Z3 verification (plus optional `compare_from_version` migration soundness).
  - `POST /admin/types/invoke` (`ActionBit::MetaAvuWrite`): parses `{key, method, type?, ctx?}`, calls `store_.engine().invoke_active_method(...)`, returns transformed JSON or `409 Conflict` `{error, check_name, detail}`.
- `LithosCliClient` + `cli_main.cpp`: wire `publish_active_type`, `list_active_types`, `verify_active_type`, `invoke_active_type` under `lithos-cli type {ls|publish|verify|invoke}`.

- [ ] **Step 4: Build and run Lithos test suites + `lithos-cli`**

Run: `cmake --build /home/darkfell/dev/project_lithos/build --target test_lithos_active_types test_pep_formal_verifier test_pep_response_lens test_pep_dendron_v2 lithos-cli -j$(nproc) && /home/darkfell/dev/project_lithos/build/test_lithos_active_types && /home/darkfell/dev/project_lithos/build/test_pep_formal_verifier && /home/darkfell/dev/project_lithos/build/test_pep_response_lens && /home/darkfell/dev/project_lithos/build/test_pep_dendron_v2`
Expected: PASS.

- [ ] **Step 5: Commit (selectively staging only our files/hunks)**

Selectively stage our files and hunks in `project_lithos` without disturbing any pre-existing uncommitted user work, commit, and push `feat/dendron-pep-v2`.

---

### Task 10: Cross-Repo Documentation Sync & End-to-End Verification Pass

**Files:**
- Modify: `/home/darkfell/dev/project_dendron/README.md`
- Modify: `/home/darkfell/dev/project_dendron/docs/research/2026-12-18-active-data-substrate-vision.md`
- Modify: `/home/darkfell/dev/l3kvg/README.md`
- Modify: `/home/darkfell/dev/project_lithos/README.md`
- Modify: `/home/darkfell/dev/project_lithos/docs/ROADMAP.md`
- Modify: `/home/darkfell/dev/project_lithos/docs/user/s3_and_http_api.md`
- Modify: `/home/darkfell/dev/project_lithos/docs/user/cli_reference.md`

- [ ] **Step 1: Update documentation across all 3 repos**
  - Mark Direction #2 **Complete** in [2026-12-18-active-data-substrate-vision.md](file:///home/darkfell/dev/project_dendron/docs/research/2026-12-18-active-data-substrate-vision.md).
  - Document `dendron_active_lite3` and `dendron_active_z3` in `project_dendron/README.md`.
  - Document `put_active`, `invoke_active_method`, prefix binding, `ACTIVE_CALL`, and `RemoteL3KVClient::active_call_remote` in `l3kvg/README.md`.
  - Document `lithos.Branch@1`, `lithos.Replica@1`, `/admin/types` HTTP endpoints, and `lithos-cli type` commands in `project_lithos` docs.

- [ ] **Step 2: Run fresh end-to-end verification across all repos**
  - `project_dendron`: `ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure` (all 15/15 passing).
  - `l3kvg`: `test_active_objects`, `test_shard_pushdown`, `test_dendron_lens`, `test_property_index`, `l3kvg_server`.
  - `project_lithos`: `test_lithos_active_types`, `test_pep_formal_verifier`, `test_pep_response_lens`, `test_pep_dendron_v2`, `test_policy_sets_compliance`, `lithos-cli`.
  - `project_insight`: `insight_tests "[smt],[lens]"` (confirm zero regression).

- [ ] **Step 3: Commit & push documentation updates across all 3 repos**
