# Design Spec: Native Dendron AST-to-Binary Lowering (`dendron_native`)

**Date:** 2026-12-26
**Status:** Approved for Implementation Planning
**Target Repository:** `project_dendron` (consumes `project_telos` CLI out-of-process)

---

## 1. Motivation & Goals

`project_dendron` currently executes user Dendron ASTs (LithOS PEP policies, GenQuery predicates, Lite3 Lenses, Active Objects, and synthesized programs) through two runtime engines: `ExecutionEngine` (tree-walking interpreter) and `BytecodeVM` (computed-goto / Z3-verified Telos bytecode interpreter). Neither lowers Dendron ASTs to native machine code.

Now that `project_telos` compiles Telos IR modules directly to Z3-verified LLVM `-O3` shared libraries (`telos build --emit-shared`), we can lower validated Dendron ASTs directly into native binaries while preserving every core guarantee of `project_dendron`:

1. **True Native Execution**: Lower typed `core.*` expressions, locals, control flow, and loops into unboxed native Telos SSA registers and structured `if`/`while` blocks compiled by LLVM `-O3` into `.so` binaries loaded via `dlopen`.
2. **Zero `libLLVM` Bloat**: `project_dendron` and downstream servers (`project_lithos`, `project_morphekvg`, `project_insight`) never link LLVM; `telos build --emit-shared` is invoked out-of-process only on cold cache misses.
3. **Full Dialect Coverage & Extensibility**: Any host dialect (`lithos.pep@2`, `lithos.genquery`, `lite3.lens@1`, `lite3.active@1`) works out of the box via zero-symbol-resolution `fn_ptr` C ABI callbacks, plus an extensible `DialectTelosLowerer` hook allowing domain dialects to emit zero-trampoline native Telos IR.
4. **Instant Startup & Fail-Safe Fallback**: Content-addressed `.so` disk cache gives `< 1 ms` warm startup (`dlopen`), `AsyncNativeHandle` executes immediately on `BytecodeVM` and atomically hot-swaps to native code when ready, and `allow_vm_fallback = true` degrades transparently to `BytecodeVM` if `telos` is unavailable or an op is unsupported.
5. **100% Semantic Parity & Z3 Verification**: Every generated `.telos` module passes full Z3 verification (bounds, null-fn-ptr, loop termination, checked `i64` overflow) before LLVM emits machine code, matching `BytecodeVM` bit-for-bit on return values, `ExecSignal`, and `ErrorCode`s.

---

## 2. Architecture & CMake Target

### 2.1 New Target: `dendron_native`

- **Public Header:** `include/dendron/native.hpp`
- **Sources:**
  - `src/native/telos_lowerer.cpp` — Type-specialized `AstModule` → Telos IR v7 S-expression emitter + `DialectTelosLowerer` dispatch.
  - `src/native/native_runtime.cpp` — C ABI host callbacks (`host_expr_cb`, `host_stmt_cb`, `value_op_cb`), `NativeRuntimeCtx`, `Value` temporary lifetime management, and `NativeProgram::run()`.
  - `src/native/native_compiler.cpp` — Content-addressed SHA-256 disk cache, `posix_spawn`/`execvp` invocation of `telos build --emit-shared`, atomic rename install, `dlopen`/`dlclose` registry, and `AsyncNativeHandle` worker pool.
- **Dependencies:** `dendron_dialects`, `${CMAKE_DL_LIBS}` (`libdl`), `Threads::Threads` (uses `dendron_sha256` from `dendron_telos` when `DENDRON_USE_TELOS=ON`, with a self-contained pure-C++ SHA-256 fallback when `DENDRON_USE_TELOS=OFF`). **Zero LLVM, Z3, or `lite3-cpp` library linkage.**
- **CMake Option:** `DENDRON_BUILD_NATIVE` (`ON` by default on POSIX targets when `DENDRON_BUILD_TESTS` or top-level; optional when embedded).

```mermaid
flowchart LR
    AST["Validated AstModule + Schema"] --> L["TelosLowerer<br/>(core.* + DialectTelosLowerer)"]
    L -->|"ir_version 7 S-expr"| HASH["SHA-256 Cache Key<br/>(ABI Ver + Opt + CPU + Schema FP + IR)"]
    HASH -->|"Disk / Mem Cache Hit (<1ms)"| DL["dlopen(.so) -> NativeEntryFn"]
    HASH -->|"Cache Miss"| SPAWN["posix_spawn / execvp:<br/>telos build --emit-shared -O3"]
    SPAWN -->|"Z3 Verify + LLVM -O3 + Atomic Rename"| DL
    DL --> NP["NativeProgram::run(frame, host, limits)"]
    AST -->|"Instant Cold Start / Fallback"| VM["BytecodeVM::run(...)"]
    NP -.->|"Atomic Hot Swap"| AH["AsyncNativeHandle"]
    VM -.->|"Initial Serving"| AH
```

---

## 3. Fixed C ABI & Borrow-Safe Callback Contract

Every compiled `.so` exports exactly two `extern "C"` symbols:

```c
// ABI compatibility guard checked immediately after dlopen()
uint32_t dendron_native_abi_version(void); // returns kDendronNativeAbiVersion (1)

// Main entry point returning ExecSignal:
//   0 = Continue, 1 = Return, 2 = Break, 3 = Halt, 4 = Error
int32_t dendron_native_entry(
    void*               rt_ctx,          // raw_ptr -> NativeRuntimeCtx*
    telos_mut_slice_u8  out_val,         // 24-byte dendron::Value output buffer (len >= 24)
    int64_t             max_steps,       // ExecLimits::max_steps
    int64_t             max_loop_iters,  // ExecLimits::max_loop_iterations
    DendronHostExprCb   host_expr_cb,    // fn_ptr: host expression call
    DendronHostStmtCb   host_stmt_cb,    // fn_ptr: host statement call
    DendronValueOpCb    value_op_cb      // fn_ptr: dynamic Value ops (str/list/Any)
);
```

### 3.1 Borrow-Safe & Alias-Safe Scratch Design

Inside `dendron_native_entry`, any boxed 24-byte `dendron::Value` slots live in a single local `(stack_buf u8 <24 * num_slots>)` (`num_slots >= 1`) allocated directly on the native stack (**0 heap allocations**).

To satisfy **both** Telos's borrow checker (no simultaneous immutable + mutable borrow of the same `stack_buf`) **and** LLVM's `noalias` semantics on `mut_slice`:

- Every callback takes `(mut_slice u8)` **at most once** plus byte offsets into that single scratch slice:
  ```c
  // Evaluates host_expr_calls[call_idx], writes 24B Value into scratch[out_ofs..out_ofs+24].
  // Returns ExecSignal (0=Continue, 4=Error).
  typedef int32_t (*DendronHostExprCb)(
      void* rt_ctx, int32_t call_idx, int64_t out_ofs, telos_mut_slice_u8 scratch);

  // Executes host_stmt_calls[call_idx]; if it returns a value, writes 24B Value to out_val[0..24].
  // Returns ExecSignal (0=Continue, 1=Return, 2=Break, 3=Halt, 4=Error).
  typedef int32_t (*DendronHostStmtCb)(
      void* rt_ctx, int32_t call_idx, telos_mut_slice_u8 out_val);

  // Performs a dynamic Value operation on scratch slots (or constant table indices).
  // a_arg / b_arg are either scratch byte offsets or constant indices depending on op_code.
  // Returns ExecSignal (0=Continue, 4=Error) or scalar bool/i64 for query ops.
  typedef int64_t (*DendronValueOpCb)(
      void* rt_ctx, int32_t op_code, int64_t a_arg, int64_t b_arg, int64_t out_ofs,
      telos_mut_slice_u8 scratch);
  ```
- At the top of `dendron_native_entry`, the generated Telos IR checks:
  - `(lt (slice_len (var out_val)) (i64 24))` → returns `4` (`Error`)
  - `(fn_ptr_is_null (var host_expr_cb))` / `host_stmt_cb` / `value_op_cb` → returns `4` (`Error`)
  - This allows Z3 to prove **100% of `SliceOutOfBounds` and `NullFnPtrCall` VCs** cleanly.
- Because all host callbacks are passed as `fn_ptr` parameters, compiled `.so` files have **zero undefined external symbols** and load via `dlopen(path, RTLD_LOCAL | RTLD_NOW)` without requiring `-rdynamic` on any host executable.

### 3.2 `Value` Memory & Lifetime Safety

`dendron::Value` is 24 bytes (`Data` 16B at `+0..+15`, `ValueTag` 1B at `+16`):
- **POD tags `0..6`** (`Void`, `Bool`, `Int64`, `Float64`, `StringView`, `BytesView`, `Handle`) are trivially copyable and read/written directly by generated Telos IR via `slice_load_u64_le` / `slice_store_u64_le` / `slice_set`.
- **Refcounted tags `7..10`** (`OwnedString`, `OwnedBytes`, `List`, `Map`): Whenever a host callback or `value_op_cb` produces an owning `Value`, it stores the `Value` inside `NativeRuntimeCtx::owned_temps` (a reusable `std::vector<Value>` pre-reserved on `NativeRuntimeCtx` and cleared without freeing capacity between runs, or a small inline array) and writes a non-owning view / raw bit-copy into `scratch` (and for the final `out_val`, moves ownership cleanly back into `ExecResult::value`). Generated Telos IR **never manipulates `std::shared_ptr` refcounts**.

---

## 4. Type-Specialized AST → Telos IR Lowering (`TelosLowerer`)

`TelosLowerer` runs on the validated, pass-optimized `AstModule` (after `ConstantFold`, `NormalizeInSets`, `BindLocals`).

### 4.1 Value Representation Lattice

Every lowered expression or `let`-bound local has one of four compile-time representations:

| `NativeKind` | Telos IR Type | Used For |
|---|---|---|
| `I64` | `i64` | `core.literal.i64`, `core.arith.*` on `i64`, homogeneous `i64` `for_each` vars, typed `let` locals |
| `F64` | `f64` | `core.literal.f64`, `core.arith.*` with `f64` promotion, homogeneous `f64` `for_each` vars |
| `Bool` | `bool` | `core.literal.bool`, `core.logic.*`, `core.cmp.*`, conditions |
| `BoxedVal` | 24B slot at `scratch[slot_ofs]` | `kTypeAny`, `kTypeString`, `kTypeBytes`, `kTypeList`, `kTypeMap`, `kTypeHandle`, `kTypeVoid`, host exprs |

### 4.2 Lowering Rules

1. **Literals**:
   - `core.literal.{i64,f64,bool}` → immediate Telos constants `(i64 N)`, `(f64 X)`, `(bool B)`.
   - `core.literal.{str,bytes,list,map,null}` → stored in `NativeProgram::constants[]` (indexed by `const_idx`); loaded into a scratch slot via `ValueOp::LoadConst` only when needed.
2. **Checked Arithmetic (`core.arith.{add,sub,mul,div,neg}`)**:
   - **Typed `I64`**: Emits explicit overflow & divide-by-zero checks matching `BytecodeVM` bit-for-bit before the Telos arithmetic op (so Z3 proves **zero `SignedOverflow` and zero `DivByZero` VCs**, and runtime returns `ExecSignal::Error` with `ErrorCode::ArithmeticOverflow` / `DivisionByZero` recorded via `ValueOp::SetError`!):
     - `neg(x)`: reject `x == INT64_MIN`
     - `add(a, b)`: reject `(b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)`
     - `sub(a, b)`: reject `(b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)`
     - `mul(a, b)`: checked bounds guard (or `ValueOp::CheckedMulI64` helper to avoid Z3 nonlinear `mul` stalls while keeping inline fast check for constants!)
     - `div(a, b)`: reject `b == 0 || (a == INT64_MIN && b == -1)`
   - **Typed `F64`** (and mixed `I64`/`F64` promotion): promotes `i64` → `f64` via `(cast f64 ...)`; `div` rejects `b == 0.0` (matching `BytecodeVM`).
   - **`BoxedVal` operand**: fast inline tag check on `scratch[ofs + 16]` for tag `2` (`Int64`) / tag `3` (`Float64`), falling back to `ValueOp::Arith` for dynamic error reporting.
3. **Comparisons (`core.cmp.{eq,neq,lt,lte,gt,gte,between,prefix,in_set}`)**:
   - Typed `I64` / `F64` / `Bool` → direct native Telos `(eq ...)`, `(lt ...)`, etc. (preserving IEEE-754 `NaN` behavior).
   - `BoxedVal` vs typed `I64` / `Bool` (very common in GenQuery, e.g., `col("size") >= 100`): inline tag check (`tag == 2` → `slice_load_u64_le` + native compare!) with `ValueOp::Cmp` fallback for cross-type/string/f64 promotion!
   - `prefix`, `in_set`, string `eq`/`neq`/`lt`... → `ValueOp::PrefixConst` / `ValueOp::InConstSet` / `ValueOp::Cmp` (reusing `BytecodeVM`'s O(log N) binary-search `InConstSet` and `std::string_view` comparison!).
4. **Short-Circuit Logic (`core.logic.{not,all_of,any_of}`)**:
   - `all_of(c0, c1, ...)` → nested short-circuit `(if (var acc) (then ...))` so later children (and their host calls!) are **never evaluated** once an earlier child is `false`.
   - `any_of(c0, c1, ...)` → nested short-circuit `(if (not (var acc)) (then ...))`.
5. **Control Flow & Locals (`core.control.{seq,if,let,var,for_each,break,return}`)**:
   - `let` / `var`: When a local is bound to a uniform scalar type (`I64`, `F64`, `Bool`) across all assignments in its scope, it lowers to a **native Telos local variable** (`(let loc_0 i64 ...)` / `(set loc_0 ...)`). Otherwise it lowers to a dedicated 24-byte `scratch` slot.
   - `return` / `break` inside nested statements: tracked via lightweight boolean flags (`did_ret`, `did_brk`) or direct `(ret ...)` at top level, matching `ExecutionEngine` / `BytecodeVM` semantics exactly.
   - `for_each`:
     - **Constant homogeneous scalar `ValueList` (`len <= 1024`, e.g., `bench_arith_loop_64`)**: Emits a local `(stack_buf i64 N)` (or `f64`/`u8`) populated with the constants, and lowers `for_each` to a pure native `(while (lt (var idx) (i64 N)) ...)` loop with `(decreases (sub (i64 N) (var idx)))` and `iters < max_loop_iters` check! **Zero callbacks per iteration — fully vectorizable by LLVM `-O3`!**
     - **Dynamic or heterogeneous `ValueList`**: Queries list length via `ValueOp::ListLen` (`len >= 0`), loops `idx < len && iters < max_loop_iters` with `(decreases (sub (var bound) (var idx)))` where `bound = min(len, max_loop_iters)`, loading each element into the loop var slot via `ValueOp::ListGet`.
   - **`core.control.delay`**: Not supported in native lowering (requires `AsyncScheduler` closure capture) → `TelosLowerer` returns `UnsupportedOp("core.control.delay")`, cleanly triggering `BytecodeVM` fallback when `allow_vm_fallback = true`.
6. **Host Ops & `DialectTelosLowerer` Hook**:
   - Before falling back to `host_expr_cb` / `host_stmt_cb`, `TelosLowerer` invokes any registered `DialectTelosLowerer` callback for `node.op()`.
   - If the callback returns a lowered Telos IR fragment (`LoweredExpr` / `LoweredStmt`), it is spliced directly into the emitted module (zero trampoline!).
   - Otherwise, `TelosLowerer` records `{fn_ptr, node_id}` in `NativeProgram::host_expr_calls` / `host_stmt_calls` (identical to `BytecodeProgram`) and emits a `(call_indirect (var host_expr_cb) ...)` or `(call_indirect (var host_stmt_cb) ...)`.
   - **`EvalFrame` Sync for Non-Leaf Host Ops**: If a host op has child nodes (e.g., `lithos.genquery.like(var_x, "%.bam")`) and may call `ctx.eval(child)` which reads `EvalFrame`, `TelosLowerer` syncs any live modified unboxed `let`/`for_each` locals into `EvalFrame` via `ValueOp::StoreFrameI64`/`F64`/`Bool`/`Boxed` immediately before the host callback. Leaf host ops with zero children (e.g., `pep.req_str`, `genquery.col`, `pep.allow`) skip syncing completely.

### 4.3 `ExecLimits` Enforcement

- `max_loop_iterations`: checked on every `for_each` iteration; exceeding sets `ErrorCode::LoopLimitExceeded` and returns `ExecSignal::Error`.
- `max_steps`: checked at statement/loop boundaries (incremented by block weight `k` per basic block rather than per instruction, keeping register pressure near zero while still enforcing the step ceiling); exceeding sets `ErrorCode::StepLimitExceeded` and returns `ExecSignal::Error`.

---

## 5. Public C++ API, Caching & `AsyncNativeHandle`

```cpp
namespace dendron {

enum class NativeBackend : uint8_t {
    NativeSo = 0,         // Executing compiled LLVM -O3 shared library via dlopen
    BytecodeFallback = 1, // Executing BytecodeVM fallback
};

struct NativeCompilerOptions {
    std::string telos_binary;              // Empty -> auto-discover (DENDRON_TELOS_BIN -> default build -> PATH)
    std::string cache_dir;                 // Empty -> $XDG_CACHE_HOME/dendron_native or /tmp/dendron_native_cache_<uid>
    std::string opt_level = "O3";          // "O0", "O2", or "O3"
    std::string cpu = "generic";           // Portable default
    uint32_t compile_timeout_ms = 30000;   // Subprocess timeout
    bool allow_vm_fallback = true;         // If false, fail closed on lowering/compile errors
    uint32_t async_workers = 1;            // Background worker threads for compile_async()
};

// Optional hook for domain dialects to emit zero-trampoline Telos IR directly.
struct DialectTelosLowerer {
    // Returns std::nullopt to fall back to generic host_expr_cb / host_stmt_cb.
    std::function<std::optional<LoweredValue>(TelosLowerContext&, NodeView)> lower_expr;
    std::function<std::optional<bool>(TelosLowerContext&, NodeView)> lower_stmt;
};

class NativeProgram {
public:
    ExecResult run(EvalFrame& frame,
                   HostContext& host,
                   ExecLimits limits = {},
                   const AsyncScheduler* scheduler = nullptr) const noexcept;

    NativeBackend backend() const noexcept;
    std::string_view cache_key() const noexcept;
    std::string_view fallback_reason() const noexcept; // Empty when NativeSo
    std::string_view generated_telos_ir() const noexcept;
};

class AsyncNativeHandle {
public:
    // Lock-free hot path: serves BytecodeVM immediately, atomically switches to NativeSo once ready.
    ExecResult run(EvalFrame& frame,
                   HostContext& host,
                   ExecLimits limits = {},
                   const AsyncScheduler* scheduler = nullptr) const noexcept;

    bool is_native_ready() const noexcept;
    bool wait_for_native(std::chrono::milliseconds timeout) const;
    NativeBackend active_backend() const noexcept;
    std::string fallback_reason() const;
};

class NativeCompiler {
public:
    explicit NativeCompiler(NativeCompilerOptions opts = {});
    ~NativeCompiler(); // Gracefully drains and joins async workers

    Result<std::shared_ptr<const NativeProgram>> compile(
        std::shared_ptr<const AstModule> mod,
        NodeId root,
        const Schema& schema,
        const ExecutionEngine& engine,
        const DialectTelosLowerer* dialect_lowerer = nullptr);

    Result<std::shared_ptr<AsyncNativeHandle>> compile_async(
        std::shared_ptr<const AstModule> mod,
        NodeId root,
        const Schema& schema,
        const ExecutionEngine& engine,
        const DialectTelosLowerer* dialect_lowerer = nullptr);
};

} // namespace dendron
```

### 5.1 Disk Cache, Concurrency & Process Safety

1. **Content-Addressed Key**: `sha256(abi_ver || "\0" || opt_level || "\0" || cpu || "\0" || schema_fp_hex || "\0" || generated_telos_ir)` (64 lowercase hex characters).
2. **Cache Directory Permissions**: Created with `0700` (user-private).
3. **Subprocess Invocation**: Uses `fork()` + `execvp()` (no shell) with `stdout`/`stderr` piped for diagnostics, `poll()`-based deadline enforcement (`compile_timeout_ms`), and `SIGKILL` + `waitpid()` on timeout.
4. **Atomic Publish**: Compiles into `<cache_dir>/.tmp.<hash>.<pid>.<tid>.so`, then `rename()`s to `<cache_dir>/<hash>.so` and unlinks the temporary `.telos` source.
5. **In-Process `dlopen` Deduplication**: `NativeCompiler` maintains a `std::mutex`-guarded `unordered_map<std::string, std::weak_ptr<LoadedSharedLib>>`; `LoadedSharedLib`'s destructor calls `dlclose(handle_)` only after the last `NativeProgram` referencing it is destroyed.
6. **Lock-Free `AsyncNativeHandle`**: Stores `std::shared_ptr<const NativeProgram>` in a `std::shared_ptr` slot updated via atomic raw pointer (`std::atomic<const NativeProgram*>`) paired with an immutable ownership holder kept alive for the handle's lifetime — **0 mutex locks and 0 heap allocations on every `run()` call**.

---

## 6. Testing & Benchmark Plan

### 6.1 Test Suite (`tests/test_native_lowering.cpp`)

1. **Pure `core.*` Differential Parity** (asserting exact match vs `BytecodeVM` and `ExecutionEngine`):
   - `i64` arithmetic (`add`, `sub`, `mul`, `div`, `neg`), including `INT64_MIN` negation/division overflow and div-by-zero `ErrorCode` parity.
   - `f64` & mixed `i64`/`f64` arithmetic, NaN comparisons (`eq`, `neq`, `lt`, `lte`, `gt`, `gte`).
   - Short-circuit `all_of` / `any_of` (verified with side-effecting counter host op to prove skipped branches never run).
   - `let` / `var` scoping & shadowing, nested `if`/`else`, `return`, `break`.
   - `for_each` over constant homogeneous `i64` lists, dynamic `ValueList`s, empty lists, early `break`/`return`, and `ExecLimits::max_loop_iterations` enforcement.
   - String `eq`, `prefix`, and `in_set` (const set + dynamic list).
2. **Host-Call & `DialectTelosLowerer` Parity**:
   - PEP policy (`allow` / `deny` / `set_header` / `ctx_str` / `ctx_i64`).
   - GenQuery row filter (`lithos.genquery.col` returning `kTypeAny` + `lithos.genquery.like`).
   - Custom `DialectTelosLowerer` emitting an inline native Telos expression with zero `host_expr_cb` invocations.
3. **Zero-Allocation Hot-Path Test**:
   - Global `operator new` counter verifies **0 heap allocations** over 1,000 steady-state `NativeProgram::run()` calls (both pure and PEP host-interleaved).
4. **Cache, Fallback & Concurrency Tests**:
   - Second `compile()` of the same AST hits the disk cache even when `telos_binary` is pointed to `/nonexistent` (proving zero subprocess spawn on cache hit).
   - `allow_vm_fallback = true` falls back cleanly on `core.control.delay` and missing `telos` binary; `allow_vm_fallback = false` fails closed with clear diagnostic.
   - `AsyncNativeHandle` serves `BytecodeVM` immediately on 4 concurrent reader threads while background compilation completes and atomically swaps to `NativeBackend::NativeSo` with zero data races or mismatches.

### 6.2 Benchmarks (`bench_dendron` / `bench_native`)

5-trial Release (`-O3`, portable `"cpu": "generic"`) comparison of **`ExecutionEngine` vs `BytecodeVM` vs `NativeProgram (.so -O3)`** on:
- `bench_arith_loop_64` (pure unboxed loop)
- `bench_pep_policy` (host-interleaved PEP)
- `bench_genquery_rows` (mixed typed + `kTypeAny` row predicate)

---

## 7. Scope Boundaries & Future Extensions

- **In Scope (This Milestone)**: `dendron_native` target, `TelosLowerer` for all `core.*` dialects + generic host-call `fn_ptr` bridge + `DialectTelosLowerer` hook, SHA-256 `.so` disk cache, `NativeCompiler`, `AsyncNativeHandle`, full differential parity + zero-alloc + concurrency test suite, and Release benchmarks.
- **Deferred to Follow-Up Milestones**:
  - Built-in zero-trampoline `DialectTelosLowerer` implementations for `lite3.lens@1` / `lite3.active@1` (calling `morphe_telos` directly from generated `.so`s) and `lithos.pep@2` (reading LithOS `PepContext` directly).
  - Wiring `AsyncNativeHandle` into `project_lithos`'s `PepPolicyCompiler` and `project_morphekvg`'s shard pushdown.
