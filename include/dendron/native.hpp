#pragma once

#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/engine.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace dendron {

enum class NativeBackend : uint8_t {
    NativeSo = 0,         // Executing Z3-verified LLVM-compiled shared library via dlopen
    BytecodeFallback = 1, // Executing BytecodeVM fallback
};

enum class NativeKind : uint8_t {
    I64 = 0,      // Unboxed native Telos i64 register/var
    F64 = 1,      // Unboxed native Telos f64 register/var
    Bool = 2,     // Unboxed native Telos bool register/var
    BoxedVal = 3, // 24-byte dendron::Value slot inside stack_buf scratch at scratch_ofs
};

struct LoweredValue {
    NativeKind kind = NativeKind::BoxedVal;
    std::string var_name;   // For I64 / F64 / Bool: Telos local variable name (without "(var ...)")
    int64_t scratch_ofs = 0; // For BoxedVal: byte offset inside scratch stack_buf (multiple of 24)
};

class TelosLowerContext {
public:
    virtual ~TelosLowerContext() = default;

    // Emit a raw Telos IR statement line into the current block.
    virtual void emit_line(std::string_view line) = 0;

    // Allocate a unique Telos variable name with the given prefix.
    virtual std::string fresh_var(std::string_view prefix) = 0;

    // Allocate a 24-byte slot in the function's scratch stack_buf; returns byte offset.
    virtual int64_t alloc_scratch_slot() = 0;

    // Lower a child expression node recursively.
    virtual Result<LoweredValue> lower_expr(NodeId id) = 0;

    // Lower a child statement node recursively.
    virtual Result<void> lower_stmt(NodeId id) = 0;

    // Spill any modified unboxed let/for_each locals into EvalFrame before calling host ops.
    virtual void sync_live_locals_to_frame() = 0;

    // Register a constant in the program's constant pool and return its index.
    virtual int64_t add_constant(Value val) = 0;

    // Emit a boxed value store from a LoweredValue into out_val (24B return buffer).
    virtual void emit_store_to_out(const LoweredValue& lv) = 0;
};

// Optional hook allowing domain dialects to emit zero-trampoline native Telos IR directly.
// Return std::nullopt to fall back to the generic host_expr_cb / host_stmt_cb bridge.
struct DialectTelosLowerer {
    std::function<std::optional<Result<LoweredValue>>(TelosLowerContext&, NodeView)> lower_expr;
    std::function<std::optional<Result<void>>(TelosLowerContext&, NodeView)> lower_stmt;
};

struct NativeCompilerOptions {
    std::string telos_binary;            // Empty -> DENDRON_TELOS_BIN env -> compile default -> PATH
    std::string cache_dir;               // Empty -> $XDG_CACHE_HOME/dendron_native or /tmp/dendron_native_cache_<uid>
    std::string opt_level = "O3";        // "O0", "O2", or "O3"
    std::string cpu = "generic";         // Portable default target CPU
    uint32_t compile_timeout_ms = 30000; // Subprocess verification + compile deadline
    bool allow_vm_fallback = true;       // If false, fail closed on lowering/verify/compile/dlopen errors
    uint32_t async_workers = 1;          // Background worker threads for compile_async()
};

namespace native_detail {
struct NativeProgramImpl;
struct AsyncNativeHandleImpl;
struct NativeCompilerImpl;
} // namespace native_detail

// Pure inspection/testing helper: lowers an AstModule root to Telos IR v10 S-expression text.
Result<std::string> lower_to_telos_ir(
    const AstModule& mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine,
    const DialectTelosLowerer* dialect_lowerer = nullptr);

struct TelosCliResult {
    bool ok = false;
    bool timed_out = false;
    int exit_code = -1;
    std::string output;
    std::string error;
};

// Verify a Telos IR module via `telos verify --input <tmp> --json`.
// On invocation, `output` holds clean stdout (JSON report when emitted) and `error` holds diagnostics on failure.
TelosCliResult verify_telos_ir(
    std::string_view telos_ir,
    const std::string& telos_binary = {},
    uint32_t timeout_ms = 30000);

// Explain/audit a Telos IR module via `telos explain --input <tmp> --json --max-examples 0 --max-rejected 0`.
// On invocation, `output` holds clean stdout (JSON report when emitted) and `error` holds diagnostics on failure.
TelosCliResult explain_telos_ir(
    std::string_view telos_ir,
    const std::string& telos_binary = {},
    uint32_t timeout_ms = 30000,
    bool with_mutations = false);

class NativeProgram {
public:
    explicit NativeProgram(std::shared_ptr<native_detail::NativeProgramImpl> impl) noexcept;
    ~NativeProgram();

    ExecResult run(EvalFrame& frame,
                   HostContext& host,
                   ExecLimits limits = {},
                   const AsyncScheduler* scheduler = nullptr) const noexcept;

    NativeBackend backend() const noexcept;
    std::string_view cache_key() const noexcept;
    std::string_view fallback_reason() const noexcept;
    std::string_view generated_telos_ir() const noexcept;

private:
    std::shared_ptr<native_detail::NativeProgramImpl> impl_;
};

class AsyncNativeHandle {
public:
    explicit AsyncNativeHandle(std::shared_ptr<native_detail::AsyncNativeHandleImpl> impl) noexcept;
    ~AsyncNativeHandle();

    // Lock-free hot path: serves BytecodeVM immediately, atomically switches to NativeSo when ready.
    ExecResult run(EvalFrame& frame,
                   HostContext& host,
                   ExecLimits limits = {},
                   const AsyncScheduler* scheduler = nullptr) const noexcept;

    bool is_native_ready() const noexcept;
    bool wait_for_native(std::chrono::milliseconds timeout) const;
    NativeBackend active_backend() const noexcept;
    std::string fallback_reason() const;

private:
    std::shared_ptr<native_detail::AsyncNativeHandleImpl> impl_;
};

class NativeCompiler {
public:
    explicit NativeCompiler(NativeCompilerOptions opts = {});
    ~NativeCompiler();

    NativeCompiler(const NativeCompiler&) = delete;
    NativeCompiler& operator=(const NativeCompiler&) = delete;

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

    TelosCliResult verify_telos_ir(std::string_view telos_ir) const;
    TelosCliResult explain_telos_ir(std::string_view telos_ir, bool with_mutations = false) const;

    const NativeCompilerOptions& options() const noexcept;

private:
    std::unique_ptr<native_detail::NativeCompilerImpl> impl_;
};

} // namespace dendron
