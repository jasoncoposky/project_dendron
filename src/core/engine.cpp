#include "dendron/engine.hpp"

#include <utility>

namespace dendron {

// ============================================================================
// EvalFrame
// ============================================================================

Value& EvalFrame::overflow_slot_mut(uint16_t idx) {
    const size_t overflow_idx = static_cast<size_t>(idx) - kInlineSlots;
    if (overflow_idx >= overflow_slots_.size()) {
        overflow_slots_.resize(overflow_idx + 1);
    }
    return overflow_slots_[overflow_idx];
}

const Value& EvalFrame::overflow_slot_const(uint16_t idx) const noexcept {
    const size_t overflow_idx = static_cast<size_t>(idx) - kInlineSlots;
    if (overflow_idx < overflow_slots_.size()) {
        return overflow_slots_[overflow_idx];
    }
    static const Value kNullValue{};
    return kNullValue;
}

EvalFrame EvalFrame::materialize() const {
    EvalFrame out;
    out.max_inline_used_ = max_inline_used_;
    for (uint16_t i = 0; i < max_inline_used_; ++i) {
        if (!inline_slots_[i].is_null()) {
            out.inline_slots_[i] = inline_slots_[i].materialize();
        }
    }
    if (!overflow_slots_.empty()) {
        out.overflow_slots_.reserve(overflow_slots_.size());
        for (const Value& v : overflow_slots_) {
            out.overflow_slots_.push_back(v.materialize());
        }
    }
    return out;
}

// ============================================================================
// ExecutionEngine
// ============================================================================

ExecutionEngine::ExecutionEngine(size_t op_capacity)
    : expr_handlers_(op_capacity, nullptr),
      stmt_handlers_(op_capacity, nullptr) {}

ExecutionEngine::ExecutionEngine(const Schema& schema)
    : expr_handlers_(schema.op_count(), nullptr),
      stmt_handlers_(schema.op_count(), nullptr) {}

void ExecutionEngine::bind_expr(OpId op, ExprHandler fn) {
    if (op == kInvalidOp) {
        return;
    }
    if (op >= expr_handlers_.size()) {
        expr_handlers_.resize(static_cast<size_t>(op) + 1, nullptr);
    }
    expr_handlers_[op] = fn;
}

void ExecutionEngine::bind_stmt(OpId op, StmtHandler fn) {
    if (op == kInvalidOp) {
        return;
    }
    if (op >= stmt_handlers_.size()) {
        stmt_handlers_.resize(static_cast<size_t>(op) + 1, nullptr);
    }
    stmt_handlers_[op] = fn;
}

ExecResult ExecutionEngine::eval(const AstModule& mod,
                                 NodeId root,
                                 EvalFrame& frame,
                                 HostContext& host,
                                 ExecLimits limits,
                                 const AsyncScheduler* scheduler) const noexcept {
    return eval_impl(mod, nullptr, root, frame, host, limits, scheduler);
}

ExecResult ExecutionEngine::eval(const std::shared_ptr<const AstModule>& mod,
                                 NodeId root,
                                 EvalFrame& frame,
                                 HostContext& host,
                                 ExecLimits limits,
                                 const AsyncScheduler* scheduler) const noexcept {
    if (!mod) {
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = ErrorCode::InvalidNodeId;
        res.error_node = root;
        return res;
    }
    return eval_impl(*mod, &mod, root, frame, host, limits, scheduler);
}

ExecResult ExecutionEngine::exec(const AstModule& mod,
                                 NodeId root,
                                 EvalFrame& frame,
                                 HostContext& host,
                                 ExecLimits limits,
                                 const AsyncScheduler* scheduler) const noexcept {
    return exec_impl(mod, nullptr, root, frame, host, limits, scheduler);
}

ExecResult ExecutionEngine::exec(const std::shared_ptr<const AstModule>& mod,
                                 NodeId root,
                                 EvalFrame& frame,
                                 HostContext& host,
                                 ExecLimits limits,
                                 const AsyncScheduler* scheduler) const noexcept {
    if (!mod) {
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = ErrorCode::InvalidNodeId;
        res.error_node = root;
        return res;
    }
    return exec_impl(*mod, &mod, root, frame, host, limits, scheduler);
}

ExecResult ExecutionEngine::eval_impl(const AstModule& mod,
                                      const std::shared_ptr<const AstModule>* mod_shared,
                                      NodeId root,
                                      EvalFrame& frame,
                                      HostContext& host,
                                      ExecLimits limits,
                                      const AsyncScheduler* scheduler) const noexcept {
    ExecContext ctx(*this, mod, mod_shared, frame, host, limits, scheduler);
    Value val = ctx.eval_expr(root);

    ExecResult res;
    res.steps_executed = ctx.steps_executed();
    if (ctx.has_error()) {
        res.signal = ExecSignal::Error;
        res.error = ctx.error_code();
        res.error_node = ctx.error_node();
    } else {
        res.signal = ExecSignal::Continue;
        res.value = std::move(val);
    }
    return res;
}

ExecResult ExecutionEngine::exec_impl(const AstModule& mod,
                                      const std::shared_ptr<const AstModule>* mod_shared,
                                      NodeId root,
                                      EvalFrame& frame,
                                      HostContext& host,
                                      ExecLimits limits,
                                      const AsyncScheduler* scheduler) const noexcept {
    ExecContext ctx(*this, mod, mod_shared, frame, host, limits, scheduler);
    const ExecSignal sig = ctx.exec_stmt(root);

    ExecResult res;
    res.steps_executed = ctx.steps_executed();
    if (ctx.has_error() || sig == ExecSignal::Error) {
        res.signal = ExecSignal::Error;
        res.error = ctx.has_error() ? ctx.error_code() : ErrorCode::DomainValidationFailed;
        res.error_node = ctx.has_error() ? ctx.error_node() : root;
    } else {
        res.signal = sig;
        if (sig == ExecSignal::Return) {
            res.value = ctx.take_return_value();
        }
    }
    return res;
}

}  // namespace dendron
