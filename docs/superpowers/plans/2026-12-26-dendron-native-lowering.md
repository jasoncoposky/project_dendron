# Native Dendron AST-to-Binary Lowering (`dendron_native`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lower validated, pass-optimized Dendron ASTs (`core.*` + extensible host-call bridge + `DialectTelosLowerer` hook) into Z3-verified Telos IR v7 modules compiled to native LLVM `-O3` `.so` shared libraries via `telos build --emit-shared`, with a content-addressed `dlopen` disk cache, lock-free `AsyncNativeHandle`, and `BytecodeVM` fallback.

**Architecture:** A new optional CMake static library `dendron_native` (linking only `dendron_dialects`, `${CMAKE_DL_LIBS}`, and `Threads::Threads`) translates `AstModule` nodes into type-specialized, unboxed Telos IR (`i64`/`f64`/`bool` SSA registers + structured `if`/`while`, plus a single borrow-safe `(stack_buf u8 ...)` scratch buffer for `BoxedVal` / `kTypeAny` values and `fn_ptr` host callbacks). `NativeCompiler` hashes the generated IR + schema fingerprint + ABI version with SHA-256, invokes `telos build --emit-shared` via `fork()`+`execvp()` on cold misses, atomically installs `<hash>.so` into a `0700` cache directory, deduplicates `dlopen` handles, and exposes both synchronous `compile()` and lock-free `AsyncNativeHandle` (`compile_async()`).

**Architecture Diagram:**

```mermaid
flowchart LR
    AST["Validated AstModule + Schema"] --> L["TelosLowerer<br/>(src/native/telos_lowerer.cpp)"]
    L -->|"Telos IR v7 S-expr"| C["NativeCompiler<br/>(src/native/native_compiler.cpp)"]
    C -->|"SHA-256 Cache Hit (<1ms)"| DL["LoadedSharedLib<br/>dlopen / dlclose"]
    C -->|"Cache Miss: execvp(telos build --emit-shared)"| DL
    DL --> RT["NativeProgram::run()<br/>(src/native/native_runtime.cpp)"]
    AST -->|"Cold Start / Fallback"| VM["BytecodeVM::run()"]
    RT -.->|"Atomic Hot Swap"| AH["AsyncNativeHandle"]
    VM -.->|"Initial Serving"| AH
```

**Tech Stack:** C++20 (`-fno-rtti`), POSIX `dlopen`/`fork`/`execvp`/`poll`/`rename`, Telos IR v7 (`telos build --emit-shared -O3 --allow-unkeyed`), Z3 SMT verification (via `telos`), `dendron_dialects` (`BytecodeVM` fallback + parity oracle).

## Global Constraints

- **Zero LLVM/Z3/Lite3 linkage in `dendron_native`**: links ONLY `dendron_dialects`, `${CMAKE_DL_LIBS}`, `Threads::Threads`.
- **Zero unresolved symbols in generated `.so`s**: all host callbacks passed as Telos `fn_ptr` arguments to `dendron_native_entry`; no `-rdynamic` required.
- **Borrow-safe & `noalias`-safe scratch**: single local `(stack_buf u8 N)` per generated entry function; every callback borrows `scratch` (`mut_slice u8`) at most once with byte offsets.
- **Exact `ErrorCode` & `ExecSignal` parity with `BytecodeVM`**: overflow/div-by-zero → `ErrorCode::DomainValidationFailed`; wrong operand type → `ErrorCode::TypeMismatch`; step limit → `ErrorCode::ExecStepLimitExceeded`; loop limit → `ErrorCode::ExecLoopLimitExceeded`.
- **Zero hot-path heap allocations**: steady-state `NativeProgram::run()` and `AsyncNativeHandle::run()` allocate `0` bytes on the heap.
- **No shell invocation**: subprocesses spawned strictly with `fork()` + `execvp()` and `poll()` timeout enforcement.
- **Portable default codegen**: `"cpu": "generic"`, `-O3`, `0700` cache dir, atomic `.tmp` → `rename()`.

---

## File Structure

| File | Responsibility |
|---|---|
| [include/dendron/native.hpp](file:///home/darkfell/dev/project_dendron/include/dendron/native.hpp) | Public C++ API: `NativeBackend`, `NativeCompilerOptions`, `NativeKind`, `LoweredValue`, `TelosLowerContext`, `DialectTelosLowerer`, `NativeProgram`, `AsyncNativeHandle`, `NativeCompiler`, plus `lower_to_telos_ir()` inspection helper |
| [src/native/native_abi.hpp](file:///home/darkfell/dev/project_dendron/src/native/native_abi.hpp) | Internal C ABI struct/callback typedefs (`kDendronNativeAbiVersion`, `TelosMutSliceU8`, `DendronHostExprCb`, `DendronHostStmtCb`, `DendronValueOpCb`, `NativeValueOp`, `NativeRuntimeCtx`, `LoweredProgramData`) |
| [src/native/native_runtime.cpp](file:///home/darkfell/dev/project_dendron/src/native/native_runtime.cpp) | C ABI host callback trampolines, dynamic `Value` ops (`LoadConst`, `Cmp`, `Arith`, `PrefixConst`, `InConstSet`, `InList`, `ListLen`, `ListGet`, `StoreFrame*`, `SetError`), `owned_temps` RAII lifetime management, `NativeProgram::run()` |
| [src/native/telos_lowerer.cpp](file:///home/darkfell/dev/project_dendron/src/native/telos_lowerer.cpp) | Type-specialized `AstModule` → Telos IR v7 S-expression emitter (`I64`, `F64`, `Bool`, `BoxedVal`), checked arithmetic, short-circuit logic, constant-list unboxed `for_each`, dynamic `for_each`, `EvalFrame` sync for non-leaf host ops, `DialectTelosLowerer` dispatch |
| [src/native/native_compiler.cpp](file:///home/darkfell/dev/project_dendron/src/native/native_compiler.cpp) | SHA-256 content-addressed disk cache (`0700`), `fork`+`execvp`+`poll` `telos build --emit-shared` driver, atomic `rename`, `dlopen`/`dlclose` deduplication registry, `AsyncNativeHandle` lock-free hot swap & worker thread |
| [CMakeLists.txt](file:///home/darkfell/dev/project_dendron/CMakeLists.txt) | Add `DENDRON_BUILD_NATIVE` option, `dendron_native` target, `test_native_lowering` CTest, and link `dendron_native` into `bench_dendron` |
| [tests/test_native_lowering.cpp](file:///home/darkfell/dev/project_dendron/tests/test_native_lowering.cpp) | Full differential parity (`BytecodeVM` + `ExecutionEngine`), host callbacks, `DialectTelosLowerer`, zero-alloc, cache hit, fallback/fail-closed, and concurrent `AsyncNativeHandle` tests |
| [benchmarks/bench_dendron.cpp](file:///home/darkfell/dev/project_dendron/benchmarks/bench_dendron.cpp) | Side-by-side `NativeProgram (.so -O3)` timings for `bench_arith_loop_64_native`, `bench_pep_policy_native`, and `bench_genquery_rows_native` |
| [README.md](file:///home/darkfell/dev/project_dendron/README.md) | Document `dendron_native`, `NativeCompiler`, `AsyncNativeHandle`, CMake option, and native vs `BytecodeVM` benchmark results |

---

### Task 1: Public Header (`include/dendron/native.hpp`), Internal ABI (`src/native/native_abi.hpp`) & CMake Wiring

**Files:**
- Create: `include/dendron/native.hpp`
- Create: `src/native/native_abi.hpp`
- Modify: `CMakeLists.txt` (after `dendron_dialects` around L148 and inside `if(DENDRON_BUILD_TESTS)` around L315)

**Interfaces:**
- Consumes: `dendron/ast.hpp`, `dendron/bytecode.hpp`, `dendron/engine.hpp`, `dendron/schema.hpp`, `dendron/types.hpp`, `dendron/value.hpp`.
- Produces: Public `dendron::NativeProgram`, `dendron::AsyncNativeHandle`, `dendron::NativeCompiler`, `dendron::DialectTelosLowerer`, `dendron::lower_to_telos_ir(...)`, and internal `dendron::native_detail::*` ABI types.

- [ ] **Step 1: Create `include/dendron/native.hpp`** with all public types:
  - `NativeBackend` (`NativeSo`, `BytecodeFallback`)
  - `NativeKind` (`I64`, `F64`, `Bool`, `BoxedVal`)
  - `LoweredValue` (`NativeKind kind`, `std::string expr_or_var`, `int64_t scratch_ofs`)
  - `TelosLowerContext` (methods `emit_line(...)`, `fresh_var(prefix)`, `alloc_scratch_slot()`, `lower_child(NodeId)`, `sync_live_locals_to_frame()`)
  - `DialectTelosLowerer` (`lower_expr` and `lower_stmt` `std::function` hooks)
  - `NativeCompilerOptions` (`telos_binary`, `cache_dir`, `opt_level = "O3"`, `cpu = "generic"`, `compile_timeout_ms = 30000`, `allow_vm_fallback = true`, `async_workers = 1`)
  - `NativeProgram`, `AsyncNativeHandle`, `NativeCompiler`, and `Result<std::string> lower_to_telos_ir(...)` (pure IR-emission inspection helper).
- [ ] **Step 2: Create `src/native/native_abi.hpp`** defining:
  - `inline constexpr uint32_t kDendronNativeAbiVersion = 1;`
  - `struct TelosMutSliceU8 { uint8_t* ptr; int64_t len; };` (exact layout match with `telos_mut_slice_u8`)
  - `enum class NativeValueOp : int32_t`:
    `LoadConst = 0`, `ArithAdd = 1`, `ArithSub = 2`, `ArithMul = 3`, `ArithDiv = 4`, `ArithNeg = 5`, `CheckedMulI64 = 6`, `CmpEq = 10`, `CmpNeq = 11`, `CmpLt = 12`, `CmpLte = 13`, `CmpGt = 14`, `CmpGte = 15`, `Prefix = 16`, `PrefixConst = 17`, `InConstSet = 18`, `InList = 19`, `ListLen = 20`, `ListGet = 21`, `CopyToOut = 22`, `StoreFrameI64 = 23`, `StoreFrameF64 = 24`, `StoreFrameBool = 25`, `StoreFrameBoxed = 26`, `LoadFrameBoxed = 27`, `SetError = 28`, `BoolFromBoxed = 29`, `Between = 30`.
  - Exact `extern "C"` callback typedefs (`DendronHostExprCb`, `DendronHostStmtCb`, `DendronValueOpCb`, `DendronNativeEntryFn`, `DendronNativeAbiVersionFn`).
  - `struct NativeRuntimeCtx` holding non-owning pointers to `AstModule`, `ExecutionEngine`, `EvalFrame`, `HostContext`, `ExecLimits`, `constants`, `host_expr_calls`, `host_stmt_calls`, `code_nodes`, `ErrorCode error`, `NodeId error_node`, `uint32_t steps_executed`, and a small inline `Value owned_temps[16]` + overflow `std::vector<Value>` (zero heap allocations for normal runs!).
  - `struct LoweredProgramData` (output of `lower_ast_to_telos(...)`: generated `.telos` IR text, `constants`, `host_expr_calls`, `host_stmt_calls`, `num_scratch_slots`, `root_category`).
  - `struct LoadedSharedLib` (RAII `void* dl_handle` calling `dlclose` on destruction, `DendronNativeEntryFn entry_fn`).
- [ ] **Step 3: Wire `DENDRON_BUILD_NATIVE` & `dendron_native` in `CMakeLists.txt`**:
  - Add `option(DENDRON_BUILD_NATIVE "Build dendron_native (Telos/LLVM .so lowering + dlopen runtime)" UNIX)` (defaults `ON` on UNIX/Linux, `OFF` on non-POSIX).
  - Create `dendron_native` STATIC library compiling `src/native/telos_lowerer.cpp`, `src/native/native_runtime.cpp`, `src/native/native_compiler.cpp`, linking `PUBLIC dendron_dialects`, `PRIVATE ${CMAKE_DL_LIBS} Threads::Threads`, passing `-DDENDRON_DEFAULT_TELOS_BIN="${TELOS_ROOT}/build/telos"` if `TELOS_ROOT` is set.
  - Note: `-fno-rtti` (exceptions enabled only if needed, or `-fno-exceptions` matching `dendron_dialects`! Actually check: `std::function`, `std::thread`, `std::mutex`, `std::condition_variable` compile cleanly under `-fno-rtti -Wall -Wextra` without `-fno-exceptions`, matching `dendron_codec_lite3` / `dendron_synth`).
- [ ] **Step 4: Commit scaffolding** once Task 2 stubs compile cleanly (fold into Task 2 commit so every commit compiles cleanly!).

---

### Task 2: Native Runtime Bridge (`src/native/native_runtime.cpp`)

**Files:**
- Create: `src/native/native_runtime.cpp`
- Modify: `include/dendron/engine.hpp` (if `ExecContext` needs `friend struct native_detail::NativeRuntimeCtx;` or use public `ExecContext` constructor — check `ExecContext` already has public ctor + `eval_expr`/`exec_stmt`!)

**Interfaces:**
- Consumes: `src/native/native_abi.hpp`, `dendron/bytecode.hpp`, `dendron/engine.hpp`, `dendron/value.hpp`.
- Produces: `dendron_native_host_expr_cb`, `dendron_native_host_stmt_cb`, `dendron_native_value_op_cb`, `NativeProgram::run(...)`.

- [ ] **Step 1: Implement `write_value_to_slot` & `read_value_from_slot` helpers** in `src/native/native_runtime.cpp`:
  - `static_assert(sizeof(Value) == 24);`
  - If `val.tag() < kFirstManagedTag` (POD tags `0..6`): `std::memcpy(dst, &val, 24)` — zero allocations, zero refcounts!
  - If `val.tag() >= kFirstManagedTag` (managed `OwnedString`, `OwnedBytes`, `List`, `Map`): push `std::move(val)` into `rt.pin_managed(val)` (stores in fixed 16-slot inline array first, overflowing to `std::vector<Value>` only if > 16 managed temporaries in one run) and `std::memcpy(dst, &pinned, 24)`. Because the raw bytes in `scratch` are NEVER destroyed by `~Value()`, the pinned slot owns the single `shared_ptr` reference until `NativeProgram::run()` finishes!
  - On `NativeProgram::run()` completion: read the 24-byte `out_val` via `Value::from_pinned_or_pod` (constructing a proper `Value` copy if tag >= 7 BEFORE `rt.release_pinned()` destroys temporaries!).
- [ ] **Step 2: Implement `extern "C"` callbacks**:
  - `dendron_native_host_expr_cb(void* rt_ptr, int32_t call_idx, int64_t out_ofs, TelosMutSliceU8 scratch)`:
    - Bounds-check `call_idx`, `out_ofs + 24 <= scratch.len`.
    - Invoke `call.fn(rt.exec_ctx, NodeView(rt.mod, call.node_id))`.
    - If `rt.exec_ctx.has_error()`: record `rt.error`, `rt.error_node`, return `static_cast<int32_t>(ExecSignal::Error)`.
    - Write returned `Value` into `scratch.ptr + out_ofs` via `write_value_to_slot`, return `0` (`Continue`).
  - `dendron_native_host_stmt_cb(void* rt_ptr, int32_t call_idx, TelosMutSliceU8 out_val)`:
    - Invoke `call.fn(rt.exec_ctx, NodeView(rt.mod, call.node_id))`.
    - If `sig == ExecSignal::Return`: write `rt.exec_ctx.return_value()` to `out_val.ptr` via `write_value_to_slot`.
    - If `sig == ExecSignal::Error`: capture `rt.exec_ctx.error()` & `error_node()`.
    - Return `static_cast<int32_t>(sig)`.
  - `dendron_native_value_op_cb(void* rt_ptr, int32_t op_code, int64_t a_arg, int64_t b_arg, int64_t out_ofs, TelosMutSliceU8 scratch)`:
    - Handle all `NativeValueOp` codes cleanly with exact `BytecodeVM` semantics:
      - `LoadConst`: copies `constants[a_arg]` into `scratch[out_ofs]`.
      - `ArithAdd/Sub/Mul/Div/Neg`: handles mixed `Int64`/`Float64` promotion, checked `i64` overflow (`DomainValidationFailed`), `div-by-zero` (`DomainValidationFailed`), non-numeric (`TypeMismatch`).
      - `CheckedMulI64`: uses `__builtin_mul_overflow(a_arg, b_arg, &prod)` -> writes `prod` to `scratch[out_ofs]` (as raw `i64` bytes) and returns `0` on ok, `4` on overflow (sets `ErrorCode::DomainValidationFailed`).
      - `CmpEq/Neq/Lt/Lte/Gt/Gte`, `Between`: reuses exact IEEE-754 NaN & numeric promotion comparison semantics matching `BytecodeVM`, returns `0` (false) or `1` (true).
      - `Prefix`, `PrefixConst`: string `starts_with`, returns `0`/`1`, or `-1` on `TypeMismatch`.
      - `InConstSet`, `InList`: exact parity with `BytecodeVM::InConstSet` / `InList` (mixed `i64`/`f64`, NaN-safe, returns `0`/`1`, or `-1` on `TypeMismatch`).
      - `ListLen`, `ListGet`: returns list length (`>= 0`, or `-1` on `TypeMismatch`) / copies element `b_arg` to `scratch[out_ofs]`.
      - `CopyToOut`: copies 24B from `scratch[a_arg]` into `rt.out_val_ptr` (using `write_value_to_slot`).
      - `StoreFrameI64/F64/Bool/Boxed`, `LoadFrameBoxed`: syncs locals between native registers/scratch and `EvalFrame::slot(a_arg)`.
      - `SetError`: records `rt.error = static_cast<ErrorCode>(a_arg)`, `rt.error_node = static_cast<NodeId>(b_arg)`, returns `4`.
      - `BoolFromBoxed`: checks `tag == Bool` -> returns `0`/`1`, else sets `TypeMismatch` and returns `-1`.
- [ ] **Step 3: Implement `NativeProgram::run(...)`**:
  - If `backend_ == NativeBackend::BytecodeFallback`: delegates straight to `BytecodeVM::run(*fallback_prog_, frame, host, limits, scheduler)`.
  - If `backend_ == NativeBackend::NativeSo`:
    - Constructs stack-allocated `NativeRuntimeCtx rt` (0 heap allocs!) and `alignas(8) uint8_t out_buf[24]{}`.
    - Calls `lib_->entry_fn(&rt, TelosMutSliceU8{out_buf, 24}, limits.max_steps, limits.max_loop_iterations, &dendron_native_host_expr_cb, &dendron_native_host_stmt_cb, &dendron_native_value_op_cb)`.
    - Extracts `ExecResult`: maps `ExecSignal`, extracts `Value` from `out_buf` (before `rt` destructor releases `owned_temps`!), populates `error`, `error_node`, `steps_executed`.
    - For `root_category_ == NodeCategory::Expr`, preserves `BytecodeVM` convention (`signal = ExecSignal::Continue`, `value = <expr result>`).

---

### Task 3: Type-Specialized AST → Telos IR v7 Lowerer (`src/native/telos_lowerer.cpp`)

**Files:**
- Create: `src/native/telos_lowerer.cpp`

**Interfaces:**
- Consumes: `include/dendron/native.hpp`, `src/native/native_abi.hpp`, `dendron/ast.hpp`, `dendron/schema.hpp`, `dendron/engine.hpp`.
- Produces: `native_detail::lower_ast_to_telos(...)` and public `dendron::lower_to_telos_ir(...)`.

- [ ] **Step 1: Implement pre-pass local variable type analysis**:
  - Walk the AST root once to discover every `core.control.let` and `core.control.for_each` local binding (`slot_id` from `BindLocals`, or assign synthetic local slots if `BindLocals` wasn't run!).
  - Determine if each local slot has a **uniform scalar type** (`I64`, `F64`, or `Bool`) across all assignments (including `for_each` over constant homogeneous `i64`/`f64`/`bool` lists).
  - Uniform scalar locals → emitted as native Telos `(let loc_N i64 (i64 0))` (or `f64`/`bool`) at function entry!
  - Dynamic / mixed-type locals → allocated a dedicated 24-byte slot in `scratch`.
- [ ] **Step 2: Implement Telos IR v7 S-expression emitter** (`(module "dendron_native_mod" (ir_version 7) ...)`):
  - Emit `fn:dendron_native_abi_version` (`export_c true`, `ret u32`, returns `(u32 1)`).
  - Emit `fn:dendron_native_entry` (`export_c true`, exact 7-parameter ABI matching Section 3 of the spec):
    - Upfront guards: `(if (lt (slice_len (var out_val)) (i64 24)) (then (ret (i32 4))))` and `(if (or (fn_ptr_is_null (var host_expr_cb)) (or (fn_ptr_is_null (var host_stmt_cb)) (fn_ptr_is_null (var value_op_cb)))) (then (ret (i32 4))))`.
    - Single local `(let scratch (stack_buf u8 <24 * num_slots>) (stack_buf_zero u8 <24 * num_slots>))` (`num_slots >= 1`).
    - Pre-declared local variables (`loc_0..loc_k`), `steps_left` (`max_steps`), `loop_iters` (`i64 0`), and control-flow state (`ret_sig i32`, `did_ret bool`, `did_brk bool`).
  - Emit helpers for boxing (`box_i64_to_out`, `box_f64_to_out`, `box_bool_to_out`, `box_to_scratch`) using `slice_store_u64_le` + `slice_set` (with `(bitcast u64 (var f))` for `f64` — verify `bitcast` syntax in `project_telos` before emitting, or check `f64` bitcast support!).
- [ ] **Step 3: Implement expression lowering**:
  - `DialectTelosLowerer::lower_expr` hook checked first!
  - `core.literal.{i64,f64,bool,str,bytes,list,map,null}`
  - `core.control.var` (native local var or scratch slot or `LoadFrameBoxed`)
  - `core.logic.{not,all_of,any_of,ite}` (true short-circuit `if`!)
  - `core.arith.{neg,add,sub,mul,div}`:
    - Typed `I64`: inline overflow/div-by-zero checks (calling `ValueOp::SetError(DomainValidationFailed, node_id)` and returning `4` on failure); for `mul` with two dynamic `i64`s, call `ValueOp::CheckedMulI64` so Z3 never stalls on nonlinear `mul` while constant multipliers emit inline checked shift/mul!
    - Typed `F64` / mixed `I64`+`F64`: native `f64` ops (`div` checks `rhs == 0.0`).
    - `BoxedVal`: inline fast tag check (`tag == 2` → unboxed `i64` fast path!) with `ValueOp::Arith*` fallback.
  - `core.cmp.{eq,neq,lt,lte,gt,gte,between,prefix,in}`:
    - Typed `I64`/`F64`/`Bool`: native Telos comparisons.
    - `BoxedVal` vs `I64` literal: inline `tag == 2` fast path (`slice_load_u64_le` -> native compare), falling back to `ValueOp::Cmp*` on other tags!
    - `prefix`, `in`, string/dynamic comparisons: `ValueOp::PrefixConst` / `Prefix` / `InConstSet` / `InList` / `Cmp*`.
  - Host expressions: if `!node.children().empty()`, emit `sync_live_locals_to_frame()`; append to `host_expr_calls`; emit `(call_indirect (var host_expr_cb) (var rt_ctx) (i32 <idx>) (i64 <slot_ofs>) (buf_as_mut_slice scratch))`.
- [ ] **Step 4: Implement statement lowering**:
  - `DialectTelosLowerer::lower_stmt` hook checked first!
  - `core.control.seq`: emit each child guarded by `(if (and (not (var did_ret)) (not (var did_brk))) ...)`.
  - `core.control.if`: lower cond to `Bool`, emit `(if (var cond) (then ...) (else ...))`.
  - `core.control.let`: lower init, assign to native local var or scratch slot; mark slot dirty for `EvalFrame` sync.
  - `core.control.return`: lower optional value (or null), write directly into `out_val`, set `ret_sig = 1`, `did_ret = true` (or direct `(ret (i32 1))` when not inside a loop/nested flag context).
  - `core.control.break`: set `did_brk = true` (if inside loop) else `(ret (i32 2))`.
  - `core.control.for_each`:
    - **Constant homogeneous scalar `ValueList` (`len <= 1024`)**: emit `(let arr_K (stack_buf i64 N) (stack_buf_zero i64 N))` + constant stores (`slice_set`), then `(while (and (lt (var idx) (i64 N)) (and (not (var did_ret)) (not (var did_brk)))) (invariant (and (gte (var idx) (i64 0)) (lte (var idx) (i64 N)))) (decreases (sub (i64 N) (var idx))) ...)` with `loop_iters >= max_loop_iters` check (`ExecLoopLimitExceeded`)!
    - **Dynamic `ValueList`**: `ValueOp::ListLen` → clamp `bound = len`, check `loop_iters`, load elem via `ValueOp::ListGet`, run body with `(decreases (sub (var len) (var idx)))`!
  - `core.control.delay`: return `Result::failure(Diagnostic{DomainValidationFailed, "core.control.delay is not supported by native lowering"})` → triggers clean `BytecodeVM` fallback when `allow_vm_fallback = true`.
  - Host statements: sync live locals if `!node.children().empty()`, emit `(call_indirect (var host_stmt_cb) (var rt_ctx) (i32 <idx>) (var out_val))`, propagate `Return` / `Break` / `Halt` / `Error`.
- [ ] **Step 5: Verify generated IR on a smoke sample via `telos verify`** before moving to Task 4!

---

### Task 4: Content-Addressed `.so` Compiler, `dlopen` Cache & `AsyncNativeHandle` (`src/native/native_compiler.cpp`)

**Files:**
- Create: `src/native/native_compiler.cpp`

**Interfaces:**
- Consumes: `include/dendron/native.hpp`, `src/native/native_abi.hpp`, `dendron_telos.h` (when `DENDRON_USE_TELOS=ON`, for `dendron_sha256`).
- Produces: `NativeCompiler`, `AsyncNativeHandle`, `NativeProgram` construction & lifetime management.

- [ ] **Step 1: Implement SHA-256 cache-key builder**:
  - Uses `dendron_sha256` when `DENDRON_USE_TELOS` is defined, else a clean 60-line internal RFC-6234 SHA-256 implementation (zero external deps!).
  - Computes 64-hex digest over `abi_ver + "\0" + opt_level + "\0" + cpu + "\0" + schema_fp_hex + "\0" + telos_ir`.
- [ ] **Step 2: Implement safe `telos` discovery & `fork`+`execvp`+`poll` subprocess runner**:
  - Auto-discovery order: `opts_.telos_binary` → `getenv("DENDRON_TELOS_BIN")` → `DENDRON_DEFAULT_TELOS_BIN` (compile-time define) → `"telos"` on `PATH`.
  - Cache dir creation (`mkdir(..., 0700)`).
  - Write temporary `<cache_dir>/.tmp.<hash>.<pid>.<tid>.telos`.
  - Spawn `telos build --input <tmp.telos> --emit-shared <tmp.so> -<opt_level> --cpu <cpu> --allow-unkeyed` via `fork()` + `execvp()` (no shell!).
  - Drain combined `stdout`/`stderr` pipe using `poll()` with monotonic deadline (`compile_timeout_ms`); on timeout, `kill(pid, SIGKILL)` + `waitpid()` + unlink temp files + report timeout error.
  - On exit code `0`: atomically `rename(<tmp.so>, <cache_dir>/<hash>.so)` and `unlink(<tmp.telos>)`.
- [ ] **Step 3: Implement `dlopen` cache registry & `NativeCompiler::compile(...)`**:
  - Check in-process `std::mutex`-protected `std::unordered_map<std::string, std::weak_ptr<LoadedSharedLib>>`.
  - If expired/missing, check `<cache_dir>/<hash>.so` existence (`access(..., R_OK) == 0`); if missing, invoke subprocess compiler above.
  - `dlopen(so_path.c_str(), RTLD_LOCAL | RTLD_NOW)`: resolve `dendron_native_abi_version` (assert `== kDendronNativeAbiVersion`) and `dendron_native_entry`.
  - Wrap in `LoadedSharedLib` (`~LoadedSharedLib()` calls `dlclose`).
  - On any failure (unsupported op, missing `telos`, Z3 reject, timeout, `dlopen` error):
    - If `opts_.allow_vm_fallback`: compile `BytecodeProgram` fallback and return `NativeProgram` with `backend() == NativeBackend::BytecodeFallback` + `fallback_reason()`.
    - Else: return `Result::failure(diag)`.
- [ ] **Step 4: Implement `AsyncNativeHandle` & background worker pool**:
  - `compile_async(...)` synchronously compiles `BytecodeProgram` (~10–50 µs), constructs `AsyncNativeHandle` holding `fallback_prog_` and `std::atomic<const NativeProgram*> active_native_{nullptr}` + `std::shared_ptr<const NativeProgram> native_owner_` (populated BEFORE `active_native_.store(ptr, std::memory_order_release)`!).
  - `AsyncNativeHandle::run(...)`:
    ```cpp
    if (const NativeProgram* np = active_native_.load(std::memory_order_acquire)) [[likely]] {
        return np->run(frame, host, limits, scheduler);
    }
    return BytecodeVM::run(*fallback_prog_, frame, host, limits, scheduler);
    ```
    **Zero mutexes, zero atomic refcount increments, zero heap allocations on every call!**
  - Bounded worker thread pool inside `NativeCompiler` cleanly shuts down & joins in `~NativeCompiler()`.
- [ ] **Step 5: Build `dendron_native` in both `build_telos` and `build_notelos`** and commit Tasks 1–4!

---

### Task 5: Comprehensive Parity/Zero-Alloc/Concurrency Tests, Release Benchmarks, Docs & Push

**Files:**
- Create: `tests/test_native_lowering.cpp`
- Modify: `CMakeLists.txt` (register `test_native_lowering` CTest and link `dendron_native` into `bench_dendron`)
- Modify: `benchmarks/bench_dendron.cpp` (add `bench_arith_loop_64_native`, `bench_pep_policy_native`, `bench_genquery_rows_native`)
- Modify: `README.md` (document `dendron_native`, CMake option, and native vs `BytecodeVM` benchmark results)

- [ ] **Step 1: Write `tests/test_native_lowering.cpp`** covering:
  1. Pure `i64` arithmetic + checked overflow (`INT64_MAX + 1`, `INT64_MIN * -1`, `-INT64_MIN`, `INT64_MIN / -1`, `x / 0`) matching `BytecodeVM` `ExecSignal::Error` + `ErrorCode::DomainValidationFailed`.
  2. `f64` & mixed `i64`/`f64` promotion + `NaN` comparisons (`eq`/`neq`/`lt`/`lte`/`gt`/`gte`).
  3. Short-circuit `all_of` / `any_of` (host call counter asserts short-circuited RHS never runs).
  4. `let` / `var` scoping & shadowing, nested `if`/`else`, `return`, `break`.
  5. `for_each` over constant homogeneous `i64` list (64 elems = 2080), dynamic `ValueList`, empty list, early `break`, early `return`, and `ExecLimits::max_loop_iterations` (`ErrorCode::ExecLoopLimitExceeded`).
  6. String `eq`, `prefix`, `in_set` (const set + dynamic list).
  7. Host callbacks: PEP policy (`allow`/`deny`/`ctx_str`), GenQuery row filter (`kTypeAny` col + `like` + `EvalFrame` sync when a `let` var is passed as child of a host op!).
  8. Custom `DialectTelosLowerer` hook emitting inline native Telos expression with 0 host callback calls.
  9. Zero-allocation verification (`operator new` counter == 0 over 1,000 `NativeProgram::run()` calls).
  10. Disk cache hit proof (second `NativeCompiler` with `telos_binary = "/nonexistent/telos"` hits `<cache_dir>/<hash>.so` with `NativeBackend::NativeSo`!).
  11. Fallback (`core.control.delay` & missing `telos` with `allow_vm_fallback = true`) vs fail-closed (`allow_vm_fallback = false`).
  12. `AsyncNativeHandle` concurrent 4-thread race test (cold start on `BytecodeVM` → atomic hot swap to `NativeSo` with 100% consistent results).
- [ ] **Step 2: Run full CTest suites in BOTH `build_telos` and `build_notelos`** (`23/23 PASS` in both modes!).
- [ ] **Step 3: Add native benchmark runs to `benchmarks/bench_dendron.cpp`** and run a 5-trial Release comparison (`ExecutionEngine` vs `BytecodeVM` vs `NativeProgram (.so -O3)`).
- [ ] **Step 4: Update `README.md`** with `dendron_native` architecture, usage example, and measured native benchmark numbers.
- [ ] **Step 5: Verify downstream builds (`project_telos`, `project_insight`), commit, and push `project_dendron` `main` to `origin/main`!**
