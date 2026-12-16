#pragma once

#include "dendron/ast.hpp"
#include "dendron/engine.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <cstdint>
#include <memory>
#include <vector>

namespace dendron {

enum class ByteOp : uint8_t {
    Halt = 0,
    Return,           // pop top -> return_value, ExecSignal::Return (flags==1 -> Continue for Expr root)
    ReturnNull,       // return_value = null, ExecSignal::Return
    Pop,              // discard top of stack
    LoadConst,        // push constants[a]
    LoadLocal,        // push frame.slot(a)
    StoreLocal,       // pop top -> frame.slot(a)
    Not,              // pop bool -> push !bool
    Neg,              // pop num -> push -num (checked INT64_MIN)
    Add,
    AddLocal,         // add frame.slot(a) into top of stack in-place (checked i64 / f64 promotion)
    Sub,
    Mul,
    Div,              // pop rhs, lhs -> push result (checked i64 / f64 promotion)
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,              // pop rhs, lhs -> push bool (numeric promotion + IEEE-754 NaN)
    EqConst,
    NeqConst,
    LtConst,
    LteConst,
    GtConst,
    GteConst,         // compare top of stack against constants[a] in-place -> bool
    Prefix,           // pop pfx, str -> push bool
    PrefixConst,      // check top of stack starts_with constants[a] in-place -> bool
    Between,          // pop hi, lo, val -> push bool
    InConstSet,       // pop lhs, probe constants[a] (ValueList, O(log N) binary search if >8, NaN + mixed i64/f64 safe)
    InList,           // pop rhs(list), lhs -> push bool
    Jmp,              // ip = b
    JmpIfFalse,       // pop bool; if !bool, ip = b
    JmpIfFalseKeep,   // peek bool; if !bool, ip = b; else pop (for short-circuit all_of)
    JmpIfTrueKeep,    // peek bool; if bool, ip = b; else pop (for short-circuit any_of)
    ForEachInit,      // pop iterable(ValueList); if empty ip = b; else check limit, push LoopFrame{idx=1, iters=1, slot=a, end_ip=b}, frame.slot(a)=data[0]
    ForEachNext,      // top LoopFrame: if idx < size: check limit, ++iters, frame.slot(a)=data[idx++], ip = b; else pop LoopFrame & fall through
    ForEachBreak,     // pop LoopFrame & ip = b (or ExecSignal::Break if outside loop)
    Delay,            // schedule AsyncTask{module, body=b, frame.materialize()} with delay_ms = constants[a].as_i64()
    CallHostExpr,     // call host_expr_calls[b].fn(exec_ctx, NodeView(mod, node_id)) -> push result
    CallHostStmt,     // call host_stmt_calls[b].fn(exec_ctx, NodeView(mod, node_id)); handle Return/Break/Halt/Error
};

struct Instruction {
    ByteOp op = ByteOp::Halt;
    uint8_t flags = 0;
    uint16_t a = 0;
    uint32_t b = 0;
};

static_assert(sizeof(Instruction) == 8, "Instruction must be 8 bytes");

struct HostExprCall {
    ExprHandler fn = nullptr;
    NodeId node_id = kInvalidNode;
};

struct HostStmtCall {
    StmtHandler fn = nullptr;
    NodeId node_id = kInvalidNode;
};

struct BytecodeProgram {
    std::shared_ptr<const AstModule> module;
    const ExecutionEngine* engine = nullptr;
    NodeCategory root_category = NodeCategory::Stmt;
    std::vector<Instruction> code;
    std::vector<NodeId> code_nodes;
    std::vector<Value> constants;
    std::vector<HostExprCall> host_expr_calls;
    std::vector<HostStmtCall> host_stmt_calls;
    uint16_t max_stack_depth = 0;
    uint16_t max_loop_depth = 0;
};

Result<std::shared_ptr<const BytecodeProgram>> compile_bytecode(
    std::shared_ptr<const AstModule> mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine);

class BytecodeVM {
public:
    static ExecResult run(const BytecodeProgram& prog,
                          EvalFrame& frame,
                          HostContext& host,
                          ExecLimits limits = {},
                          const AsyncScheduler* scheduler = nullptr) noexcept;
};

}  // namespace dendron
