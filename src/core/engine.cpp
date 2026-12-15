#include "dendron/engine.hpp"

#include <utility>

namespace dendron {

// ============================================================================
// EvalFrame
// ============================================================================

Value& EvalFrame::slot(uint16_t idx) {
    if (idx < kInlineSlots) {
        return inline_slots_[idx];
    }
    const size_t overflow_idx = static_cast<size_t>(idx) - kInlineSlots;
    if (overflow_idx >= overflow_slots_.size()) {
        overflow_slots_.resize(overflow_idx + 1);
    }
    return overflow_slots_[overflow_idx];
}

const Value& EvalFrame::slot(uint16_t idx) const noexcept {
    if (idx < kInlineSlots) {
        return inline_slots_[idx];
    }
    const size_t overflow_idx = static_cast<size_t>(idx) - kInlineSlots;
    if (overflow_idx < overflow_slots_.size()) {
        return overflow_slots_[overflow_idx];
    }
    static const Value kNullValue{};
    return kNullValue;
}

void EvalFrame::reset() noexcept {
    for (Value& v : inline_slots_) {
        v = Value::null();
    }
    overflow_slots_.clear();
}

EvalFrame EvalFrame::materialize() const {
    EvalFrame out;
    for (size_t i = 0; i < kInlineSlots; ++i) {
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
// ExecContext
// ============================================================================

Value ExecContext::eval_expr(NodeId id) noexcept {
    if (has_error()) {
        return Value::null();
    }
    if (id >= mod_.nodes.size()) {
        set_error(ErrorCode::InvalidNodeId, id);
        return Value::null();
    }
    if (steps_ >= limits_.max_steps) {
        set_error(ErrorCode::ExecStepLimitExceeded, id);
        return Value::null();
    }
    ++steps_;

    if (depth_ >= limits_.max_depth) {
        set_error(ErrorCode::DepthLimitExceeded, id);
        return Value::null();
    }

    const OpId op = mod_.nodes[id].op;
    const ExprHandler fn = engine_.expr_handler(op);
    if (fn == nullptr) {
        set_error(ErrorCode::MissingHandler, id);
        return Value::null();
    }

    ++depth_;
    Value result = fn(*this, NodeView(&mod_, id));
    --depth_;
    return result;
}

ExecSignal ExecContext::exec_stmt(NodeId id) noexcept {
    if (has_error()) {
        return ExecSignal::Error;
    }
    if (id >= mod_.nodes.size()) {
        set_error(ErrorCode::InvalidNodeId, id);
        return ExecSignal::Error;
    }
    if (steps_ >= limits_.max_steps) {
        set_error(ErrorCode::ExecStepLimitExceeded, id);
        return ExecSignal::Error;
    }
    ++steps_;

    if (depth_ >= limits_.max_depth) {
        set_error(ErrorCode::DepthLimitExceeded, id);
        return ExecSignal::Error;
    }

    const OpId op = mod_.nodes[id].op;
    const StmtHandler fn = engine_.stmt_handler(op);
    if (fn == nullptr) {
        set_error(ErrorCode::MissingHandler, id);
        return ExecSignal::Error;
    }

    ++depth_;
    const ExecSignal sig = fn(*this, NodeView(&mod_, id));
    --depth_;
    if (has_error()) {
        return ExecSignal::Error;
    }
    return sig;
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
