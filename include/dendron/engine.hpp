#pragma once

#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace dendron {

class EvalFrame {
public:
    static constexpr size_t kInlineSlots = 16;

    EvalFrame() = default;

    Value& slot(uint16_t idx);
    const Value& slot(uint16_t idx) const noexcept;

    void reset() noexcept;
    EvalFrame materialize() const;

private:
    std::array<Value, kInlineSlots> inline_slots_{};
    std::vector<Value> overflow_slots_;
};

class HostContext {
public:
    static constexpr size_t kMaxSlots = 16;

    HostContext() noexcept = default;

    template <typename T>
    void set(uint16_t slot, T* ptr) noexcept {
        if (slot < kMaxSlots) {
            slots_[slot] = const_cast<void*>(static_cast<const void*>(ptr));
        }
    }

    template <typename T>
    T* get(uint16_t slot) const noexcept {
        if (slot < kMaxSlots) {
            return static_cast<T*>(slots_[slot]);
        }
        return nullptr;
    }

    void clear() noexcept { slots_.fill(nullptr); }

private:
    std::array<void*, kMaxSlots> slots_{};
};

struct ExecLimits {
    uint32_t max_steps = 100000;
    uint16_t max_depth = 64;
    uint32_t max_loop_iterations = 10000;
};

enum class ExecSignal : uint8_t {
    Continue = 0,
    Return = 1,
    Break = 2,
    Halt = 3,
    Error = 4,
};

struct AsyncTask {
    std::shared_ptr<const AstModule> module;
    NodeId body = kInvalidNode;
    EvalFrame frame;
};

struct AsyncScheduler {
    using ScheduleFn = void (*)(void* user_data, uint64_t delay_ms, AsyncTask task);

    ScheduleFn schedule = nullptr;
    void* user_data = nullptr;

    bool valid() const noexcept { return schedule != nullptr; }
};

struct ExecResult {
    ExecSignal signal = ExecSignal::Continue;
    Value value;
    ErrorCode error = ErrorCode::Ok;
    NodeId error_node = kInvalidNode;
    uint32_t steps_executed = 0;

    bool ok() const noexcept { return signal != ExecSignal::Error && error == ErrorCode::Ok; }
};

class ExecContext;
class ExecutionEngine;

using ExprHandler = Value (*)(ExecContext& ctx, NodeView node);
using StmtHandler = ExecSignal (*)(ExecContext& ctx, NodeView node);

class ExecContext {
public:
    ExecContext(const ExecutionEngine& engine,
                const AstModule& mod,
                const std::shared_ptr<const AstModule>* mod_shared,
                EvalFrame& frame,
                HostContext& host,
                ExecLimits limits,
                const AsyncScheduler* scheduler) noexcept
        : engine_(engine),
          mod_(mod),
          mod_shared_(mod_shared),
          frame_(frame),
          host_(host),
          limits_(limits),
          scheduler_(scheduler) {}

    Value eval_expr(NodeId id) noexcept;
    ExecSignal exec_stmt(NodeId id) noexcept;

    EvalFrame& frame() noexcept { return frame_; }
    HostContext& host() noexcept { return host_; }
    const ExecLimits& limits() const noexcept { return limits_; }
    const AsyncScheduler* scheduler() const noexcept { return scheduler_; }
    std::shared_ptr<const AstModule> module_shared() const noexcept {
        return mod_shared_ != nullptr ? *mod_shared_ : std::shared_ptr<const AstModule>{};
    }
    const AstModule& module() const noexcept { return mod_; }

    void set_error(ErrorCode code, NodeId node) noexcept {
        if (error_ == ErrorCode::Ok) {
            error_ = code;
            error_node_ = node;
        }
    }

    void set_return_value(Value v) noexcept { return_value_ = std::move(v); }
    Value take_return_value() noexcept { return std::move(return_value_); }

    bool has_error() const noexcept { return error_ != ErrorCode::Ok; }
    ErrorCode error_code() const noexcept { return error_; }
    NodeId error_node() const noexcept { return error_node_; }
    uint32_t steps_executed() const noexcept { return steps_; }

private:
    const ExecutionEngine& engine_;
    const AstModule& mod_;
    const std::shared_ptr<const AstModule>* mod_shared_ = nullptr;
    EvalFrame& frame_;
    HostContext& host_;
    ExecLimits limits_{};
    const AsyncScheduler* scheduler_ = nullptr;
    uint32_t steps_ = 0;
    uint16_t depth_ = 0;
    ErrorCode error_ = ErrorCode::Ok;
    NodeId error_node_ = kInvalidNode;
    Value return_value_;
};

class ExecutionEngine {
public:
    explicit ExecutionEngine(size_t op_capacity = 0);
    explicit ExecutionEngine(const Schema& schema);

    void bind_expr(OpId op, ExprHandler fn);
    void bind_stmt(OpId op, StmtHandler fn);

    ExprHandler expr_handler(OpId op) const noexcept {
        return op < expr_handlers_.size() ? expr_handlers_[op] : nullptr;
    }

    StmtHandler stmt_handler(OpId op) const noexcept {
        return op < stmt_handlers_.size() ? stmt_handlers_[op] : nullptr;
    }

    ExecResult eval(const AstModule& mod,
                    NodeId root,
                    EvalFrame& frame,
                    HostContext& host,
                    ExecLimits limits = {},
                    const AsyncScheduler* scheduler = nullptr) const noexcept;

    ExecResult eval(const std::shared_ptr<const AstModule>& mod,
                    NodeId root,
                    EvalFrame& frame,
                    HostContext& host,
                    ExecLimits limits = {},
                    const AsyncScheduler* scheduler = nullptr) const noexcept;

    ExecResult exec(const AstModule& mod,
                    NodeId root,
                    EvalFrame& frame,
                    HostContext& host,
                    ExecLimits limits = {},
                    const AsyncScheduler* scheduler = nullptr) const noexcept;

    ExecResult exec(const std::shared_ptr<const AstModule>& mod,
                    NodeId root,
                    EvalFrame& frame,
                    HostContext& host,
                    ExecLimits limits = {},
                    const AsyncScheduler* scheduler = nullptr) const noexcept;

private:
    ExecResult eval_impl(const AstModule& mod,
                         const std::shared_ptr<const AstModule>* mod_shared,
                         NodeId root,
                         EvalFrame& frame,
                         HostContext& host,
                         ExecLimits limits,
                         const AsyncScheduler* scheduler) const noexcept;

    ExecResult exec_impl(const AstModule& mod,
                         const std::shared_ptr<const AstModule>* mod_shared,
                         NodeId root,
                         EvalFrame& frame,
                         HostContext& host,
                         ExecLimits limits,
                         const AsyncScheduler* scheduler) const noexcept;

    std::vector<ExprHandler> expr_handlers_;
    std::vector<StmtHandler> stmt_handlers_;
};

}  // namespace dendron
