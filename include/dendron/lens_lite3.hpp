#pragma once

#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/engine.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"

#include "buffer.hpp"

#include <cstdint>
#include <memory>
#include <string_view>

namespace dendron {

class NativeCompiler;
class AsyncNativeHandle;

inline constexpr uint16_t kLensContextHostSlot = 0;

struct LensContext {
    lite3cpp::BufferView in;
    lite3cpp::Buffer* out = nullptr;
    lite3cpp::BufferView ctx;  // Optional principal/request context
};

/// Registers `lite3.lens@1` ops on top of `SchemaRegistry` (caller also registers `core.*` or uses `default_lens_schema()`).
void register_lite3_lens_dialect(SchemaRegistry& reg);

/// Binds all `lite3.lens.*` handlers onto `ExecutionEngine` (also calls `register_core_handlers`).
void bind_lite3_lens_handlers(ExecutionEngine& engine, const Schema& schema);

/// Returns a frozen Schema containing `core.*` + `lite3.lens@1`.
std::shared_ptr<const Schema> default_lens_schema();

/// Pre-compiled, immutable, thread-safe BytecodeVM (and optional NativeSo) lens.
class CompiledLens {
public:
    ~CompiledLens();

    static Result<std::shared_ptr<const CompiledLens>> compile(
        const AstModule& raw_ast,
        std::shared_ptr<const Schema> schema = nullptr,
        ExecLimits limits = {});

    static Result<std::shared_ptr<const CompiledLens>> compile(
        const AstModule& raw_ast,
        std::shared_ptr<const Schema> schema,
        ExecLimits limits,
        NativeCompiler* native_compiler);

    static Result<std::shared_ptr<const CompiledLens>> compile_json(
        std::string_view json,
        std::shared_ptr<const Schema> schema = nullptr,
        ExecLimits limits = {});

    static Result<std::shared_ptr<const CompiledLens>> compile_json(
        std::string_view json,
        std::shared_ptr<const Schema> schema,
        ExecLimits limits,
        NativeCompiler* native_compiler);

    static Result<std::shared_ptr<const CompiledLens>> compile_lite3(
        const lite3cpp::Buffer& buf,
        std::shared_ptr<const Schema> schema = nullptr,
        ExecLimits limits = {});

    static Result<std::shared_ptr<const CompiledLens>> compile_lite3(
        const lite3cpp::Buffer& buf,
        std::shared_ptr<const Schema> schema,
        ExecLimits limits,
        NativeCompiler* native_compiler);

    /// Applies the lens: reads from `in` (and optional `ctx`), clears/initializes `out`,
    /// and writes the transformed Lite3 object into `out`. Clears `out` on error.
    ExecResult apply(lite3cpp::BufferView in,
                     lite3cpp::Buffer& out,
                     EvalFrame& frame,
                     lite3cpp::BufferView ctx = {}) const noexcept;

    ExecResult apply(lite3cpp::BufferView in,
                     lite3cpp::Buffer& out,
                     lite3cpp::BufferView ctx = {}) const noexcept;

    ExecResult apply(const lite3cpp::Buffer& in,
                     lite3cpp::Buffer& out,
                     const lite3cpp::Buffer* ctx = nullptr) const noexcept;

    const std::shared_ptr<const AstModule>& ast() const noexcept { return ast_; }
    const std::shared_ptr<const BytecodeProgram>& program() const noexcept { return program_; }
    const std::shared_ptr<const Schema>& schema() const noexcept { return schema_; }
    const std::shared_ptr<AsyncNativeHandle>& native_handle() const noexcept { return native_handle_; }

private:
    CompiledLens(std::shared_ptr<const Schema> schema,
                 std::shared_ptr<const ExecutionEngine> engine,
                 std::shared_ptr<const AstModule> ast,
                 std::shared_ptr<const BytecodeProgram> program,
                 std::shared_ptr<AsyncNativeHandle> native_handle,
                 ExecLimits limits) noexcept
        : schema_(std::move(schema)),
          engine_(std::move(engine)),
          ast_(std::move(ast)),
          program_(std::move(program)),
          native_handle_(std::move(native_handle)),
          limits_(limits) {}

    std::shared_ptr<const Schema> schema_;
    std::shared_ptr<const ExecutionEngine> engine_;
    std::shared_ptr<const AstModule> ast_;
    std::shared_ptr<const BytecodeProgram> program_;
    std::shared_ptr<AsyncNativeHandle> native_handle_;
    ExecLimits limits_{};
};

}  // namespace dendron
