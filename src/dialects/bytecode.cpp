#include "dendron/bytecode.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dendron {

namespace {

inline constexpr uint32_t kHashValue = djb2_hash("value");
inline constexpr uint32_t kHashSet = djb2_hash("set");
inline constexpr uint32_t kHashDelayMs = djb2_hash("delay_ms");

inline constexpr uint16_t kMaxCompileDepth = 64;
inline constexpr uint16_t kMaxVmStack = 64;
inline constexpr uint16_t kMaxVmLoops = 16;

// ============================================================================
// Shared arithmetic & comparison helpers (exact parity with std_dialects.cpp)
// ============================================================================

inline bool checked_add_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) return false;
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) return false;
    out = a + b;
    return true;
}

inline bool checked_sub_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) return false;
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) return false;
    out = a - b;
    return true;
}

inline bool checked_mul_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if (a == -1 && b == std::numeric_limits<int64_t>::min()) return false;
    if (b == -1 && a == std::numeric_limits<int64_t>::min()) return false;
    if (a > 0) {
        if (b > 0) {
            if (a > std::numeric_limits<int64_t>::max() / b) return false;
        } else {
            if (b < std::numeric_limits<int64_t>::min() / a) return false;
        }
    } else {
        if (b > 0) {
            if (a < std::numeric_limits<int64_t>::min() / b) return false;
        } else {
            if (a < std::numeric_limits<int64_t>::max() / b) return false;
        }
    }
    out = a * b;
    return true;
}

inline double to_f64(const Value& v) noexcept {
    return v.type_id() == kTypeFloat64 ? v.as_f64() : static_cast<double>(v.as_i64());
}

enum class CmpKind : uint8_t { Eq, Neq, Lt, Lte, Gt, Gte };

template <CmpKind Kind>
inline bool apply_ordered_cmp(auto a, auto b) noexcept {
    if constexpr (Kind == CmpKind::Eq) return a == b;
    else if constexpr (Kind == CmpKind::Neq) return a != b;
    else if constexpr (Kind == CmpKind::Lt) return a < b;
    else if constexpr (Kind == CmpKind::Lte) return a <= b;
    else if constexpr (Kind == CmpKind::Gt) return a > b;
    else return a >= b;
}

template <CmpKind Kind>
inline bool compare_values_fast(const Value& lhs, const Value& rhs) noexcept {
    const TypeId ta = lhs.type_id();
    const TypeId tb = rhs.type_id();

    if (ta == tb) [[likely]] {
        if (ta == kTypeString) {
            return apply_ordered_cmp<Kind>(lhs.as_string_view(), rhs.as_string_view());
        }
        if (ta == kTypeInt64) {
            return apply_ordered_cmp<Kind>(lhs.as_i64(), rhs.as_i64());
        }
        if (ta == kTypeFloat64) {
            return apply_ordered_cmp<Kind>(lhs.as_f64(), rhs.as_f64());
        }
        if (ta == kTypeBool) {
            return apply_ordered_cmp<Kind>(lhs.as_bool(), rhs.as_bool());
        }
    } else if ((ta == kTypeInt64 || ta == kTypeFloat64) &&
               (tb == kTypeInt64 || tb == kTypeFloat64)) {
        return apply_ordered_cmp<Kind>(to_f64(lhs), to_f64(rhs));
    }

    const int cmp = Value::compare(lhs, rhs);
    return apply_ordered_cmp<Kind>(cmp, 0);
}

inline bool binary_search_exact(const ValueListEntries& entries, const Value& target) noexcept {
    const TypeId tt = target.type_id();
    if (tt == kTypeString) [[likely]] {
        const std::string_view key = target.as_string_view();
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), key,
            [&target](const Value& elem, std::string_view k) {
                if (elem.type_id() == kTypeString) [[likely]] {
                    return elem.as_string_view() < k;
                }
                return Value::compare(elem, target) < 0;
            });
        return it != entries.end() && it->type_id() == kTypeString && it->as_string_view() == key;
    }
    if (tt == kTypeInt64) {
        const int64_t key = target.as_i64();
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), key,
            [&target](const Value& elem, int64_t k) {
                if (elem.type_id() == kTypeInt64) [[likely]] {
                    return elem.as_i64() < k;
                }
                return Value::compare(elem, target) < 0;
            });
        return it != entries.end() && it->type_id() == kTypeInt64 && it->as_i64() == key;
    }
    const auto it = std::lower_bound(
        entries.begin(), entries.end(), target,
        [](const Value& elem, const Value& key) {
            return Value::compare(elem, key) < 0;
        });
    return it != entries.end() && Value::compare(*it, target) == 0;
}

inline bool probe_const_set(const Value& lhs, const Value& set_val) noexcept {
    const ValueList& list = set_val.as_list();
    if (!list || list->empty()) {
        return false;
    }
    if (lhs.type_id() == kTypeFloat64 && std::isnan(lhs.as_f64())) {
        return false;
    }
    if (list->size() <= 8) {
        for (const Value& elem : *list) {
            if (compare_values_fast<CmpKind::Eq>(lhs, elem)) {
                return true;
            }
        }
        return false;
    }
    if (binary_search_exact(*list, lhs)) {
        return true;
    }
    if (lhs.type_id() == kTypeInt64) {
        const Value as_f = Value::from_f64(static_cast<double>(lhs.as_i64()));
        const auto it = std::lower_bound(
            list->begin(), list->end(), as_f,
            [](const Value& elem, const Value& key) {
                return Value::compare(elem, key) < 0;
            });
        if (it != list->end() && Value::compare(*it, as_f) == 0 &&
            compare_values_fast<CmpKind::Eq>(lhs, *it)) {
            return true;
        }
    } else if (lhs.type_id() == kTypeFloat64) {
        const double d = lhs.as_f64();
        if (std::isfinite(d) && std::trunc(d) == d &&
            d >= -9223372036854775808.0 && d < 9223372036854775808.0) {
            const Value as_i = Value::from_i64(static_cast<int64_t>(d));
            if (binary_search_exact(*list, as_i)) {
                return true;
            }
        }
    }
    return false;
}

// ============================================================================
// Core OpId lookup table
// ============================================================================

struct CoreOpIds {
    // core.literal (8)
    OpId lit_null = kInvalidOp;
    OpId lit_bool = kInvalidOp;
    OpId lit_i64 = kInvalidOp;
    OpId lit_f64 = kInvalidOp;
    OpId lit_str = kInvalidOp;
    OpId lit_bytes = kInvalidOp;
    OpId lit_list = kInvalidOp;
    OpId lit_map = kInvalidOp;
    // core.logic (3)
    OpId logic_all_of = kInvalidOp;
    OpId logic_any_of = kInvalidOp;
    OpId logic_not = kInvalidOp;
    OpId logic_ite = kInvalidOp;
    // core.cmp (9)
    OpId cmp_eq = kInvalidOp;
    OpId cmp_neq = kInvalidOp;
    OpId cmp_lt = kInvalidOp;
    OpId cmp_lte = kInvalidOp;
    OpId cmp_gt = kInvalidOp;
    OpId cmp_gte = kInvalidOp;
    OpId cmp_in = kInvalidOp;
    OpId cmp_prefix = kInvalidOp;
    OpId cmp_between = kInvalidOp;
    // core.arith (5)
    OpId arith_add = kInvalidOp;
    OpId arith_sub = kInvalidOp;
    OpId arith_mul = kInvalidOp;
    OpId arith_div = kInvalidOp;
    OpId arith_neg = kInvalidOp;
    // core.control (9)
    OpId ctrl_seq = kInvalidOp;
    OpId ctrl_if = kInvalidOp;
    OpId ctrl_let = kInvalidOp;
    OpId ctrl_var = kInvalidOp;
    OpId ctrl_for_each = kInvalidOp;
    OpId ctrl_return = kInvalidOp;
    OpId ctrl_break = kInvalidOp;
    OpId ctrl_halt = kInvalidOp;
    OpId ctrl_delay = kInvalidOp;

    static CoreOpIds resolve(const Schema& schema) noexcept {
        auto find = [&](std::string_view name) -> OpId {
            auto id = schema.find_op(name);
            return id ? *id : kInvalidOp;
        };
        CoreOpIds c;
        c.lit_null = find("core.literal.null");
        c.lit_bool = find("core.literal.bool");
        c.lit_i64 = find("core.literal.i64");
        c.lit_f64 = find("core.literal.f64");
        c.lit_str = find("core.literal.str");
        c.lit_bytes = find("core.literal.bytes");
        c.lit_list = find("core.literal.list");
        c.lit_map = find("core.literal.map");

        c.logic_all_of = find("core.logic.all_of");
        c.logic_any_of = find("core.logic.any_of");
        c.logic_not = find("core.logic.not");
        c.logic_ite = find("core.logic.ite");

        c.cmp_eq = find("core.cmp.eq");
        c.cmp_neq = find("core.cmp.neq");
        c.cmp_lt = find("core.cmp.lt");
        c.cmp_lte = find("core.cmp.lte");
        c.cmp_gt = find("core.cmp.gt");
        c.cmp_gte = find("core.cmp.gte");
        c.cmp_in = find("core.cmp.in");
        c.cmp_prefix = find("core.cmp.prefix");
        c.cmp_between = find("core.cmp.between");

        c.arith_add = find("core.arith.add");
        c.arith_sub = find("core.arith.sub");
        c.arith_mul = find("core.arith.mul");
        c.arith_div = find("core.arith.div");
        c.arith_neg = find("core.arith.neg");

        c.ctrl_seq = find("core.control.seq");
        c.ctrl_if = find("core.control.if");
        c.ctrl_let = find("core.control.let");
        c.ctrl_var = find("core.control.var");
        c.ctrl_for_each = find("core.control.for_each");
        c.ctrl_return = find("core.control.return");
        c.ctrl_break = find("core.control.break");
        c.ctrl_halt = find("core.control.halt");
        c.ctrl_delay = find("core.control.delay");
        return c;
    }
};

// ============================================================================
// Bytecode Compiler
// ============================================================================

class BytecodeCompiler {
public:
    BytecodeCompiler(const AstModule& mod,
                     const Schema& schema,
                     const ExecutionEngine& engine,
                     BytecodeProgram& prog) noexcept
        : mod_(mod),
          engine_(engine),
          prog_(prog),
          ops_(CoreOpIds::resolve(schema)) {}

    bool compile_root(NodeId root) {
        if (root >= mod_.nodes.size()) {
            fail(ErrorCode::InvalidNodeId, "Root node id out of range", root);
            return false;
        }
        const NodeCategory cat = mod_.nodes[root].category;
        prog_.root_category = cat;

        if (cat == NodeCategory::Expr) {
            if (!compile_expr(root, 0)) {
                return false;
            }
            emit(Instruction{ByteOp::Return, /*flags=*/1, 0, 0}, root);
            adjust_stack(-1);
        } else {
            if (!compile_stmt(root, 0)) {
                return false;
            }
            emit(Instruction{ByteOp::Halt, /*flags=*/0, 0, 0}, root);
        }

        if (max_stack_ > kMaxVmStack) {
            fail(ErrorCode::DepthLimitExceeded, "Bytecode stack depth exceeds limit (64)", root);
            return false;
        }
        if (max_loop_depth_ > kMaxVmLoops) {
            fail(ErrorCode::DepthLimitExceeded, "Bytecode loop depth exceeds limit (16)", root);
            return false;
        }
        prog_.max_stack_depth = static_cast<uint16_t>(max_stack_);
        prog_.max_loop_depth = static_cast<uint16_t>(max_loop_depth_);
        return true;
    }

    Diagnostic take_error() { return std::move(error_); }

private:
    void fail(ErrorCode code, std::string msg, NodeId node_id) {
        if (error_.code == ErrorCode::Ok) {
            SourceSpan sp{};
            if (node_id < mod_.nodes.size()) {
                NodeView nv(&mod_, node_id);
                if (const SourceSpan* s = nv.span()) {
                    sp = *s;
                }
            }
            error_ = Diagnostic{Severity::Error, code, std::move(msg), node_id, std::move(sp)};
        }
    }

    uint32_t emit(Instruction ins, NodeId node_id) {
        const uint32_t ip = static_cast<uint32_t>(prog_.code.size());
        prog_.code.push_back(ins);
        prog_.code_nodes.push_back(node_id);
        return ip;
    }

    bool add_constant(Value v, uint16_t& out_idx, NodeId node_id) {
        if (prog_.constants.size() >= 65536u) {
            fail(ErrorCode::NodeLimitExceeded, "Bytecode constant pool exceeds 65535 entries", node_id);
            return false;
        }
        out_idx = static_cast<uint16_t>(prog_.constants.size());
        prog_.constants.push_back(std::move(v));
        return true;
    }

    void adjust_stack(int32_t delta) noexcept {
        cur_stack_ += delta;
        if (cur_stack_ > max_stack_) {
            max_stack_ = cur_stack_;
        }
    }

    bool is_value_literal_op(OpId op) const noexcept {
        return op != kInvalidOp &&
               (op == ops_.lit_bool || op == ops_.lit_i64 || op == ops_.lit_f64 ||
                op == ops_.lit_str || op == ops_.lit_bytes || op == ops_.lit_list ||
                op == ops_.lit_map);
    }

    // Returns 1 if rhs_id is a core.literal.* node (constant added to pool),
    // 0 if not a literal node, -1 on compilation error.
    int try_compile_literal_const(NodeId rhs_id, uint16_t depth, uint16_t& out_cidx) {
        if (rhs_id >= mod_.nodes.size()) {
            return 0;
        }
        const NodeView rhs_nv(&mod_, rhs_id);
        const OpId rhs_op = rhs_nv.op();
        if (rhs_op == kInvalidOp) {
            return 0;
        }
        if (rhs_op == ops_.lit_null) {
            if (depth > kMaxCompileDepth) {
                fail(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during bytecode compilation", rhs_id);
                return -1;
            }
            if (!add_constant(Value::null(), out_cidx, rhs_id)) return -1;
            return 1;
        }
        if (is_value_literal_op(rhs_op)) {
            if (depth > kMaxCompileDepth) {
                fail(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during bytecode compilation", rhs_id);
                return -1;
            }
            const AttrEntry* attr = rhs_nv.find_attr_hashed(kHashValue, "value");
            if (attr == nullptr) {
                fail(ErrorCode::MissingRequiredAttr, "Literal node missing 'value' attribute", rhs_id);
                return -1;
            }
            if (!add_constant(attr->value, out_cidx, rhs_id)) return -1;
            return 1;
        }
        return 0;
    }

    bool compile_expr(NodeId id, uint16_t depth) {
        if (depth > kMaxCompileDepth) {
            fail(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during bytecode compilation", id);
            return false;
        }
        if (id >= mod_.nodes.size()) {
            fail(ErrorCode::InvalidNodeId, "Invalid expression node id", id);
            return false;
        }

        const NodeView nv(&mod_, id);
        const OpId op = nv.op();

        // 1. core.literal.null
        if (op != kInvalidOp && op == ops_.lit_null) {
            uint16_t cidx = 0;
            if (!add_constant(Value::null(), cidx, id)) return false;
            emit(Instruction{ByteOp::LoadConst, 0, cidx, 0}, id);
            adjust_stack(+1);
            return true;
        }

        // 2..8. core.literal.{bool,i64,f64,str,bytes,list,map}
        if (is_value_literal_op(op)) {
            const AttrEntry* attr = nv.find_attr_hashed(kHashValue, "value");
            if (attr == nullptr) {
                fail(ErrorCode::MissingRequiredAttr, "Literal node missing 'value' attribute", id);
                return false;
            }
            uint16_t cidx = 0;
            if (!add_constant(attr->value, cidx, id)) return false;
            emit(Instruction{ByteOp::LoadConst, 0, cidx, 0}, id);
            adjust_stack(+1);
            return true;
        }

        // 9. core.control.var
        if (op != kInvalidOp && op == ops_.ctrl_var) {
            const uint16_t slot = nv.local_slot();
            if (slot == kInvalidSlot) {
                fail(ErrorCode::UnboundVariable, "Unbound variable slot in core.control.var", id);
                return false;
            }
            emit(Instruction{ByteOp::LoadLocal, 0, slot, 0}, id);
            adjust_stack(+1);
            return true;
        }

        // 10. core.logic.all_of
        if (op != kInvalidOp && op == ops_.logic_all_of) {
            const auto children = nv.children();
            if (children.empty()) {
                uint16_t cidx = 0;
                if (!add_constant(Value::from_bool(true), cidx, id)) return false;
                emit(Instruction{ByteOp::LoadConst, 0, cidx, 0}, id);
                adjust_stack(+1);
                return true;
            }
            std::vector<uint32_t> jump_ips;
            jump_ips.reserve(children.size() > 0 ? children.size() - 1 : 0);
            for (size_t i = 0; i + 1 < children.size(); ++i) {
                if (!compile_expr(children[i], static_cast<uint16_t>(depth + 1))) return false;
                jump_ips.push_back(emit(Instruction{ByteOp::JmpIfFalseKeep, 0, 0, 0}, id));
                adjust_stack(-1);  // fallthrough pops true
            }
            if (!compile_expr(children.back(), static_cast<uint16_t>(depth + 1))) return false;
            const uint32_t end_ip = static_cast<uint32_t>(prog_.code.size());
            for (uint32_t jip : jump_ips) {
                prog_.code[jip].b = end_ip;
            }
            return true;
        }

        // 11. core.logic.any_of
        if (op != kInvalidOp && op == ops_.logic_any_of) {
            const auto children = nv.children();
            if (children.empty()) {
                uint16_t cidx = 0;
                if (!add_constant(Value::from_bool(false), cidx, id)) return false;
                emit(Instruction{ByteOp::LoadConst, 0, cidx, 0}, id);
                adjust_stack(+1);
                return true;
            }
            std::vector<uint32_t> jump_ips;
            jump_ips.reserve(children.size() > 0 ? children.size() - 1 : 0);
            for (size_t i = 0; i + 1 < children.size(); ++i) {
                if (!compile_expr(children[i], static_cast<uint16_t>(depth + 1))) return false;
                jump_ips.push_back(emit(Instruction{ByteOp::JmpIfTrueKeep, 0, 0, 0}, id));
                adjust_stack(-1);  // fallthrough pops false
            }
            if (!compile_expr(children.back(), static_cast<uint16_t>(depth + 1))) return false;
            const uint32_t end_ip = static_cast<uint32_t>(prog_.code.size());
            for (uint32_t jip : jump_ips) {
                prog_.code[jip].b = end_ip;
            }
            return true;
        }

        // 12. core.logic.not
        if (op != kInvalidOp && op == ops_.logic_not) {
            const auto children = nv.children();
            if (children.empty()) {
                fail(ErrorCode::ArityMismatch, "core.logic.not requires 1 child", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{ByteOp::Not, 0, 0, 0}, id);
            return true;
        }

        // 12b. core.logic.ite (short-circuit conditional expression)
        if (op != kInvalidOp && op == ops_.logic_ite) {
            const auto children = nv.children();
            if (children.size() < 3) {
                fail(ErrorCode::ArityMismatch, "core.logic.ite requires 3 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            const uint32_t j_else = emit(Instruction{ByteOp::JmpIfFalse, 0, 0, 0}, id);
            adjust_stack(-1);
            const int32_t branch_base = cur_stack_;
            if (!compile_expr(children[1], static_cast<uint16_t>(depth + 1))) return false;
            const uint32_t j_end = emit(Instruction{ByteOp::Jmp, 0, 0, 0}, id);
            prog_.code[j_else].b = static_cast<uint32_t>(prog_.code.size());
            cur_stack_ = branch_base;
            if (!compile_expr(children[2], static_cast<uint16_t>(depth + 1))) return false;
            prog_.code[j_end].b = static_cast<uint32_t>(prog_.code.size());
            return true;
        }

        // 13..18. binary comparisons (with fused constant-RHS superinstructions)
        auto compile_binary_expr = [&](ByteOp bop, const char* name) -> bool {
            const auto children = nv.children();
            if (children.size() < 2) {
                fail(ErrorCode::ArityMismatch, std::string(name) + " requires 2 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            if (!compile_expr(children[1], static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{bop, 0, 0, 0}, id);
            adjust_stack(-1);
            return true;
        };

        auto compile_cmp_expr = [&](ByteOp bop, ByteOp const_bop, const char* name) -> bool {
            const auto children = nv.children();
            if (children.size() < 2) {
                fail(ErrorCode::ArityMismatch, std::string(name) + " requires 2 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            uint16_t cidx = 0;
            const int lit_status =
                try_compile_literal_const(children[1], static_cast<uint16_t>(depth + 1), cidx);
            if (lit_status < 0) return false;
            if (lit_status > 0) {
                emit(Instruction{const_bop, 0, cidx, 0}, id);
                return true;
            }
            if (!compile_expr(children[1], static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{bop, 0, 0, 0}, id);
            adjust_stack(-1);
            return true;
        };

        if (op != kInvalidOp && op == ops_.cmp_eq) return compile_cmp_expr(ByteOp::Eq, ByteOp::EqConst, "core.cmp.eq");
        if (op != kInvalidOp && op == ops_.cmp_neq) return compile_cmp_expr(ByteOp::Neq, ByteOp::NeqConst, "core.cmp.neq");
        if (op != kInvalidOp && op == ops_.cmp_lt) return compile_cmp_expr(ByteOp::Lt, ByteOp::LtConst, "core.cmp.lt");
        if (op != kInvalidOp && op == ops_.cmp_lte) return compile_cmp_expr(ByteOp::Lte, ByteOp::LteConst, "core.cmp.lte");
        if (op != kInvalidOp && op == ops_.cmp_gt) return compile_cmp_expr(ByteOp::Gt, ByteOp::GtConst, "core.cmp.gt");
        if (op != kInvalidOp && op == ops_.cmp_gte) return compile_cmp_expr(ByteOp::Gte, ByteOp::GteConst, "core.cmp.gte");

        // 19. core.cmp.prefix (with fused PrefixConst when rhs is core.literal.str)
        if (op != kInvalidOp && op == ops_.cmp_prefix) {
            const auto children = nv.children();
            if (children.size() < 2) {
                fail(ErrorCode::ArityMismatch, "core.cmp.prefix requires 2 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            const NodeId rhs_id = children[1];
            if (ops_.lit_str != kInvalidOp && rhs_id < mod_.nodes.size()) {
                const NodeView rhs_nv(&mod_, rhs_id);
                if (rhs_nv.op() == ops_.lit_str) {
                    if (static_cast<uint16_t>(depth + 1) > kMaxCompileDepth) {
                        fail(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during bytecode compilation", rhs_id);
                        return false;
                    }
                    const AttrEntry* attr = rhs_nv.find_attr_hashed(kHashValue, "value");
                    if (attr == nullptr) {
                        fail(ErrorCode::MissingRequiredAttr, "Literal node missing 'value' attribute", rhs_id);
                        return false;
                    }
                    if (attr->value.type_id() == kTypeString) {
                        uint16_t cidx = 0;
                        if (!add_constant(attr->value, cidx, rhs_id)) return false;
                        emit(Instruction{ByteOp::PrefixConst, 0, cidx, 0}, id);
                        return true;
                    }
                }
            }
            if (!compile_expr(rhs_id, static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{ByteOp::Prefix, 0, 0, 0}, id);
            adjust_stack(-1);
            return true;
        }

        // 20. core.cmp.between
        if (op != kInvalidOp && op == ops_.cmp_between) {
            const auto children = nv.children();
            if (children.size() < 3) {
                fail(ErrorCode::ArityMismatch, "core.cmp.between requires 3 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            if (!compile_expr(children[1], static_cast<uint16_t>(depth + 1))) return false;
            if (!compile_expr(children[2], static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{ByteOp::Between, 0, 0, 0}, id);
            adjust_stack(-2);
            return true;
        }

        // 21. core.cmp.in
        if (op != kInvalidOp && op == ops_.cmp_in) {
            const auto children = nv.children();
            if (children.empty()) {
                fail(ErrorCode::ArityMismatch, "core.cmp.in requires lhs child", id);
                return false;
            }
            const AttrEntry* set_attr = nv.find_attr_hashed(kHashSet, "set");
            if (set_attr != nullptr && !set_attr->value.is_null()) {
                if (set_attr->value.type_id() != kTypeList) {
                    fail(ErrorCode::TypeMismatch, "core.cmp.in 'set' attribute must be a list", id);
                    return false;
                }
                if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;

                Value set_val = set_attr->value;
                const ValueList& list = set_val.as_list();
                if (list && list->size() > 8) {
                    const bool is_sorted = std::is_sorted(
                        list->begin(), list->end(),
                        [](const Value& a, const Value& b) {
                            return Value::compare(a, b) < 0;
                        });
                    if (!is_sorted) {
                        ValueListEntries sorted = *list;
                        std::sort(sorted.begin(), sorted.end(),
                                  [](const Value& a, const Value& b) {
                                      return Value::compare(a, b) < 0;
                                  });
                        sorted.erase(std::unique(sorted.begin(), sorted.end(),
                                                 [](const Value& a, const Value& b) {
                                                     return Value::compare(a, b) == 0;
                                                 }),
                                     sorted.end());
                        set_val = Value::from_list(std::move(sorted));
                    }
                }

                uint16_t cidx = 0;
                if (!add_constant(std::move(set_val), cidx, id)) return false;
                emit(Instruction{ByteOp::InConstSet, 0, cidx, 0}, id);
                return true;
            }
            if (children.size() >= 2) {
                return compile_binary_expr(ByteOp::InList, "core.cmp.in");
            }
            fail(ErrorCode::DomainValidationFailed, "core.cmp.in requires either 'set' attr or rhs child", id);
            return false;
        }

        // 22..25. binary arithmetic (with fused AddLocal when rhs is core.control.var)
        if (op != kInvalidOp && op == ops_.arith_add) {
            const auto children = nv.children();
            if (children.size() < 2) {
                fail(ErrorCode::ArityMismatch, "core.arith.add requires 2 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            const NodeId rhs_id = children[1];
            if (ops_.ctrl_var != kInvalidOp && rhs_id < mod_.nodes.size()) {
                const NodeView rhs_nv(&mod_, rhs_id);
                if (rhs_nv.op() == ops_.ctrl_var) {
                    const uint16_t slot = rhs_nv.local_slot();
                    if (slot != kInvalidSlot) {
                        if (static_cast<uint16_t>(depth + 1) > kMaxCompileDepth) {
                            fail(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during bytecode compilation", rhs_id);
                            return false;
                        }
                        emit(Instruction{ByteOp::AddLocal, 0, slot, 0}, id);
                        return true;
                    }
                }
            }
            if (!compile_expr(rhs_id, static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{ByteOp::Add, 0, 0, 0}, id);
            adjust_stack(-1);
            return true;
        }
        if (op != kInvalidOp && op == ops_.arith_sub) return compile_binary_expr(ByteOp::Sub, "core.arith.sub");
        if (op != kInvalidOp && op == ops_.arith_mul) return compile_binary_expr(ByteOp::Mul, "core.arith.mul");
        if (op != kInvalidOp && op == ops_.arith_div) return compile_binary_expr(ByteOp::Div, "core.arith.div");

        // 26. core.arith.neg
        if (op != kInvalidOp && op == ops_.arith_neg) {
            const auto children = nv.children();
            if (children.empty()) {
                fail(ErrorCode::ArityMismatch, "core.arith.neg requires 1 child", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{ByteOp::Neg, 0, 0, 0}, id);
            return true;
        }

        // Custom dialect expression -> CallHostExpr
        const ExprHandler fn = engine_.expr_handler(op);
        if (fn == nullptr) {
            fail(ErrorCode::MissingHandler, "No expression handler bound for custom op", id);
            return false;
        }
        const uint32_t call_idx = static_cast<uint32_t>(prog_.host_expr_calls.size());
        prog_.host_expr_calls.push_back(HostExprCall{fn, id});
        emit(Instruction{ByteOp::CallHostExpr, 0, 0, call_idx}, id);
        adjust_stack(+1);
        return true;
    }

    bool compile_stmt(NodeId id, uint16_t depth) {
        if (depth > kMaxCompileDepth) {
            fail(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during bytecode compilation", id);
            return false;
        }
        if (id >= mod_.nodes.size()) {
            fail(ErrorCode::InvalidNodeId, "Invalid statement node id", id);
            return false;
        }

        const NodeView nv(&mod_, id);
        const OpId op = nv.op();

        // 27. core.control.seq
        if (op != kInvalidOp && op == ops_.ctrl_seq) {
            for (NodeId cid : nv.children()) {
                if (!compile_stmt(cid, static_cast<uint16_t>(depth + 1))) return false;
            }
            return true;
        }

        // 28. core.control.if
        if (op != kInvalidOp && op == ops_.ctrl_if) {
            const auto children = nv.children();
            if (children.size() < 2) {
                fail(ErrorCode::ArityMismatch, "core.control.if requires at least 2 children", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            const uint32_t jfalse_ip = emit(Instruction{ByteOp::JmpIfFalse, 0, 0, 0}, id);
            adjust_stack(-1);

            if (!compile_stmt(children[1], static_cast<uint16_t>(depth + 1))) return false;

            if (children.size() >= 3) {
                const uint32_t jend_ip = emit(Instruction{ByteOp::Jmp, 0, 0, 0}, id);
                prog_.code[jfalse_ip].b = static_cast<uint32_t>(prog_.code.size());
                if (!compile_stmt(children[2], static_cast<uint16_t>(depth + 1))) return false;
                prog_.code[jend_ip].b = static_cast<uint32_t>(prog_.code.size());
            } else {
                prog_.code[jfalse_ip].b = static_cast<uint32_t>(prog_.code.size());
            }
            return true;
        }

        // 29. core.control.let
        if (op != kInvalidOp && op == ops_.ctrl_let) {
            const auto children = nv.children();
            if (children.empty()) {
                fail(ErrorCode::ArityMismatch, "core.control.let requires 1 child", id);
                return false;
            }
            const uint16_t slot = nv.local_slot();
            if (slot == kInvalidSlot) {
                fail(ErrorCode::UnboundVariable, "Unbound variable slot in core.control.let", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            emit(Instruction{ByteOp::StoreLocal, 0, slot, 0}, id);
            adjust_stack(-1);
            return true;
        }

        // 30. core.control.for_each
        if (op != kInvalidOp && op == ops_.ctrl_for_each) {
            const auto children = nv.children();
            if (children.size() < 2) {
                fail(ErrorCode::ArityMismatch, "core.control.for_each requires 2 children", id);
                return false;
            }
            const uint16_t slot = nv.local_slot();
            if (slot == kInvalidSlot) {
                fail(ErrorCode::UnboundVariable, "Unbound variable slot in core.control.for_each", id);
                return false;
            }
            if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
            const uint32_t init_ip = emit(Instruction{ByteOp::ForEachInit, 0, slot, 0}, id);
            adjust_stack(-1);

            const uint32_t body_ip = static_cast<uint32_t>(prog_.code.size());

            ++cur_loop_depth_;
            if (cur_loop_depth_ > max_loop_depth_) {
                max_loop_depth_ = cur_loop_depth_;
            }
            if (cur_loop_depth_ > kMaxVmLoops) {
                fail(ErrorCode::DepthLimitExceeded, "Loop nesting depth exceeds limit (16)", id);
                return false;
            }
            loop_break_patches_.emplace_back();

            if (!compile_stmt(children[1], static_cast<uint16_t>(depth + 1))) {
                return false;
            }

            emit(Instruction{ByteOp::ForEachNext, 0, slot, body_ip}, id);
            const uint32_t end_ip = static_cast<uint32_t>(prog_.code.size());

            prog_.code[init_ip].b = end_ip;
            for (uint32_t bip : loop_break_patches_.back()) {
                prog_.code[bip].b = end_ip;
            }
            loop_break_patches_.pop_back();
            --cur_loop_depth_;
            return true;
        }

        // 31. core.control.return
        if (op != kInvalidOp && op == ops_.ctrl_return) {
            const auto children = nv.children();
            if (!children.empty()) {
                if (!compile_expr(children[0], static_cast<uint16_t>(depth + 1))) return false;
                emit(Instruction{ByteOp::Return, /*flags=*/0, 0, 0}, id);
                adjust_stack(-1);
            } else {
                emit(Instruction{ByteOp::ReturnNull, 0, 0, 0}, id);
            }
            return true;
        }

        // 32. core.control.break
        if (op != kInvalidOp && op == ops_.ctrl_break) {
            const uint32_t bip = emit(Instruction{ByteOp::ForEachBreak, 0, 0, 0}, id);
            if (!loop_break_patches_.empty()) {
                loop_break_patches_.back().push_back(bip);
            }
            return true;
        }

        // 33. core.control.halt
        if (op != kInvalidOp && op == ops_.ctrl_halt) {
            emit(Instruction{ByteOp::Halt, /*flags=*/1, 0, 0}, id);
            return true;
        }

        // 34. core.control.delay
        if (op != kInvalidOp && op == ops_.ctrl_delay) {
            const auto children = nv.children();
            if (children.empty()) {
                fail(ErrorCode::ArityMismatch, "core.control.delay requires body child", id);
                return false;
            }
            const AttrEntry* delay_attr = nv.find_attr_hashed(kHashDelayMs, "delay_ms");
            if (delay_attr == nullptr) {
                fail(ErrorCode::MissingRequiredAttr, "core.control.delay missing 'delay_ms' attr", id);
                return false;
            }
            if (delay_attr->value.type_id() != kTypeInt64) {
                fail(ErrorCode::TypeMismatch, "core.control.delay 'delay_ms' attr must be int64", id);
                return false;
            }
            uint16_t cidx = 0;
            if (!add_constant(delay_attr->value, cidx, id)) return false;
            emit(Instruction{ByteOp::Delay, 0, cidx, children[0]}, id);
            return true;
        }

        // Custom dialect statement -> CallHostStmt
        const StmtHandler fn = engine_.stmt_handler(op);
        if (fn == nullptr) {
            fail(ErrorCode::MissingHandler, "No statement handler bound for custom op", id);
            return false;
        }
        const uint32_t call_idx = static_cast<uint32_t>(prog_.host_stmt_calls.size());
        prog_.host_stmt_calls.push_back(HostStmtCall{fn, id});
        emit(Instruction{ByteOp::CallHostStmt, 0, 0, call_idx}, id);
        return true;
    }

    const AstModule& mod_;
    const ExecutionEngine& engine_;
    BytecodeProgram& prog_;
    CoreOpIds ops_;
    int32_t cur_stack_ = 0;
    int32_t max_stack_ = 0;
    uint16_t cur_loop_depth_ = 0;
    uint16_t max_loop_depth_ = 0;
    std::vector<std::vector<uint32_t>> loop_break_patches_;
    Diagnostic error_{};
};

// ============================================================================
// VM LoopFrame & RAII Guards (zero-init, zero-alloc stack buffers)
// ============================================================================

struct LoopFrame {
    ValueList list;
    const Value* data = nullptr;
    size_t size = 0;
    size_t idx = 0;
    uint32_t iterations = 0;
    uint16_t slot = 0;
    uint32_t end_ip = 0;
};

#ifdef DENDRON_USE_TELOS
[[gnu::noinline]] ExecResult run_pure_telos_vm(const BytecodeProgram& prog,
                                               EvalFrame& frame,
                                               Value* inline_slots,
                                               uint16_t& max_inline_used,
                                               ExecLimits limits,
                                               const AsyncScheduler* scheduler) noexcept {
    static_assert(sizeof(Value) == 24, "dendron_vm assumes 24-byte Value");
    static_assert(EvalFrame::kInlineSlots == 16, "dendron_vm assumes 16 inline frame slots");

    const Instruction* const code = prog.code.data();
    const Value* const constants = prog.constants.data();
    const uint32_t max_steps = limits.max_steps;
    const uint32_t max_loop_iters = limits.max_loop_iterations;

    alignas(Value) unsigned char stack_storage[sizeof(Value) * kMaxVmStack];
    Value* const stack_base = reinterpret_cast<Value*>(stack_storage);
    Value* sp = stack_base;

    alignas(LoopFrame) unsigned char loop_storage[sizeof(LoopFrame) * kMaxVmLoops];
    LoopFrame* const loop_base = reinterpret_cast<LoopFrame*>(loop_storage);
    LoopFrame* const loop_end = loop_base + kMaxVmLoops;
    LoopFrame* lp = loop_base;

    const Instruction* pc = code;
    uint32_t steps_left = max_steps;

    auto cleanup = [&]() noexcept {
        while (sp > stack_base) { (--sp)->~Value(); }
        while (lp > loop_base) { (--lp)->~LoopFrame(); }
    };
    auto make_error = [&](ErrorCode err, const Instruction* err_pc) noexcept -> ExecResult {
        cleanup();
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = err;
        const size_t err_ip = static_cast<size_t>(err_pc - code);
        res.error_node = (err_ip < prog.code_nodes.size()) ? prog.code_nodes[err_ip] : kInvalidNode;
        res.steps_executed = max_steps - steps_left;
        return res;
    };

    const telos_slice_u8 code_s{
        reinterpret_cast<const uint8_t*>(code),
        static_cast<int64_t>(prog.code.size() * sizeof(Instruction))};
    const telos_slice_u8 const_s{
        reinterpret_cast<const uint8_t*>(constants),
        static_cast<int64_t>(prog.constants.size() * sizeof(Value))};
    telos_mut_slice_u8 stack_s{
        reinterpret_cast<uint8_t*>(stack_storage),
        static_cast<int64_t>(sizeof(Value) * kMaxVmStack)};
    telos_mut_slice_u8 frame_s{
        reinterpret_cast<uint8_t*>(inline_slots),
        static_cast<int64_t>(sizeof(Value) * EvalFrame::kInlineSlots)};

    uint32_t vm_state[6] = {0u, 0u, max_steps, max_inline_used, 0u, 0u};
    uint32_t loop_meta[5] = {0u, 0u, 0u, 0u, max_loop_iters};

    for (;;) {
        vm_state[0] = static_cast<uint32_t>(pc - code);
        vm_state[1] = static_cast<uint32_t>(sp - stack_base);
        vm_state[2] = steps_left;
        vm_state[3] = max_inline_used;

        telos_slice_u8 loop_elems_s{nullptr, 0};
        if (lp > loop_base) {
            const LoopFrame& lf = lp[-1];
            loop_meta[0] = 1u;
            loop_meta[1] = static_cast<uint32_t>(lf.idx);
            loop_meta[2] = static_cast<uint32_t>(lf.size);
            loop_meta[3] = lf.iterations;
            loop_elems_s = telos_slice_u8{
                reinterpret_cast<const uint8_t*>(lf.data),
                static_cast<int64_t>(lf.size * sizeof(Value))};
        } else {
            loop_meta[0] = 0u;
        }

        const int32_t rc = dendron_vm_run_segment(
            code_s, const_s, stack_s, frame_s, loop_elems_s,
            telos_mut_slice_u32{loop_meta, 5}, telos_mut_slice_u32{vm_state, 6});

        pc = code + vm_state[0];
        sp = stack_base + vm_state[1];
        steps_left = vm_state[2];
        max_inline_used = static_cast<uint16_t>(vm_state[3]);
        if (lp > loop_base) {
            lp[-1].idx = loop_meta[1];
            lp[-1].iterations = loop_meta[3];
        }

        if (rc == 0) {
            if (sp != stack_base || lp != loop_base) [[unlikely]] cleanup();
            ExecResult res;
            res.signal = (vm_state[4] != 0) ? ExecSignal::Halt : ExecSignal::Continue;
            res.steps_executed = max_steps - steps_left;
            return res;
        }
        if (rc == 1) {
            ExecResult res;
            res.signal = (vm_state[4] != 0) ? ExecSignal::Continue : ExecSignal::Return;
            --sp;
            res.value = std::move(*sp);
            sp->~Value();
            if (sp != stack_base || lp != loop_base) [[unlikely]] cleanup();
            res.steps_executed = max_steps - steps_left;
            return res;
        }
        if (rc == 2) {
            if (sp != stack_base || lp != loop_base) [[unlikely]] cleanup();
            ExecResult res;
            res.signal = ExecSignal::Return;
            res.value = Value::null();
            res.steps_executed = max_steps - steps_left;
            return res;
        }
        if (rc == 3) {
            return make_error(static_cast<ErrorCode>(vm_state[4]), code + vm_state[5]);
        }

        if (steps_left == 0) [[unlikely]] {
            return make_error(ErrorCode::ExecStepLimitExceeded, pc);
        }
        --steps_left;
        const Instruction ins = *pc++;
        switch (ins.op) {
            case ByteOp::Pop: (--sp)->~Value(); break;
            case ByteOp::LoadConst: new (sp++) Value(constants[ins.a]); break;
            case ByteOp::LoadLocal: { const EvalFrame& cf = frame; new (sp++) Value(cf.slot(ins.a)); break; }
            case ByteOp::StoreLocal: --sp; frame.slot(ins.a) = std::move(*sp); sp->~Value(); break;
            case ByteOp::Not: return make_error(ErrorCode::TypeMismatch, pc - 1);
            case ByteOp::Neg: return make_error(ErrorCode::TypeMismatch, pc - 1);
            case ByteOp::Add: {
                Value& lhs = sp[-2]; const Value& rhs = sp[-1];
                const ValueTag ta = lhs.tag(), tb = rhs.tag();
                if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                    (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                    lhs = Value::from_f64(to_f64(lhs) + to_f64(rhs)); --sp; break;
                }
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            case ByteOp::AddLocal: {
                Value& lhs = sp[-1]; const EvalFrame& cf = frame; const Value& rhs = cf.slot(ins.a);
                const ValueTag ta = lhs.tag(), tb = rhs.tag();
                if (ta == ValueTag::Int64 && tb == ValueTag::Int64) {
                    int64_t out = 0;
                    if (!checked_add_i64(lhs.as_i64(), rhs.as_i64(), out)) return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                    lhs = Value::from_i64(out); break;
                }
                if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                    (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                    lhs = Value::from_f64(to_f64(lhs) + to_f64(rhs)); break;
                }
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            case ByteOp::Sub: {
                Value& lhs = sp[-2]; const Value& rhs = sp[-1];
                const ValueTag ta = lhs.tag(), tb = rhs.tag();
                if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                    (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                    lhs = Value::from_f64(to_f64(lhs) - to_f64(rhs)); --sp; break;
                }
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            case ByteOp::Mul: {
                Value& lhs = sp[-2]; const Value& rhs = sp[-1];
                const ValueTag ta = lhs.tag(), tb = rhs.tag();
                if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                    (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                    lhs = Value::from_f64(to_f64(lhs) * to_f64(rhs)); --sp; break;
                }
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            case ByteOp::Div: {
                Value& lhs = sp[-2]; const Value& rhs = sp[-1];
                const ValueTag ta = lhs.tag(), tb = rhs.tag();
                if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                    (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                    const double b = to_f64(rhs);
                    if (b == 0.0) return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                    lhs = Value::from_f64(to_f64(lhs) / b); --sp; break;
                }
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            case ByteOp::Eq: { Value& l = sp[-2]; const bool r = compare_values_fast<CmpKind::Eq>(l, sp[-1]); (--sp)->~Value(); l = Value::from_bool(r); break; }
            case ByteOp::Neq: { Value& l = sp[-2]; const bool r = compare_values_fast<CmpKind::Neq>(l, sp[-1]); (--sp)->~Value(); l = Value::from_bool(r); break; }
            case ByteOp::Lt: { Value& l = sp[-2]; const bool r = compare_values_fast<CmpKind::Lt>(l, sp[-1]); (--sp)->~Value(); l = Value::from_bool(r); break; }
            case ByteOp::Lte: { Value& l = sp[-2]; const bool r = compare_values_fast<CmpKind::Lte>(l, sp[-1]); (--sp)->~Value(); l = Value::from_bool(r); break; }
            case ByteOp::Gt: { Value& l = sp[-2]; const bool r = compare_values_fast<CmpKind::Gt>(l, sp[-1]); (--sp)->~Value(); l = Value::from_bool(r); break; }
            case ByteOp::Gte: { Value& l = sp[-2]; const bool r = compare_values_fast<CmpKind::Gte>(l, sp[-1]); (--sp)->~Value(); l = Value::from_bool(r); break; }
            case ByteOp::EqConst: { Value& l = sp[-1]; l = Value::from_bool(compare_values_fast<CmpKind::Eq>(l, constants[ins.a])); break; }
            case ByteOp::NeqConst: { Value& l = sp[-1]; l = Value::from_bool(compare_values_fast<CmpKind::Neq>(l, constants[ins.a])); break; }
            case ByteOp::LtConst: { Value& l = sp[-1]; l = Value::from_bool(compare_values_fast<CmpKind::Lt>(l, constants[ins.a])); break; }
            case ByteOp::LteConst: { Value& l = sp[-1]; l = Value::from_bool(compare_values_fast<CmpKind::Lte>(l, constants[ins.a])); break; }
            case ByteOp::GtConst: { Value& l = sp[-1]; l = Value::from_bool(compare_values_fast<CmpKind::Gt>(l, constants[ins.a])); break; }
            case ByteOp::GteConst: { Value& l = sp[-1]; l = Value::from_bool(compare_values_fast<CmpKind::Gte>(l, constants[ins.a])); break; }
            case ByteOp::Prefix: {
                Value& str = sp[-2]; const Value& pfx = sp[-1];
                if (str.type_id() != kTypeString || pfx.type_id() != kTypeString) return make_error(ErrorCode::TypeMismatch, pc - 1);
                const bool r = str.as_string_view().starts_with(pfx.as_string_view());
                (--sp)->~Value(); str = Value::from_bool(r); break;
            }
            case ByteOp::PrefixConst: {
                Value& str = sp[-1];
                if (str.type_id() != kTypeString) return make_error(ErrorCode::TypeMismatch, pc - 1);
                str = Value::from_bool(str.as_string_view().starts_with(constants[ins.a].as_string_view())); break;
            }
            case ByteOp::Between: {
                Value& val = sp[-3]; Value& lo = sp[-2]; Value& hi = sp[-1];
                const bool r = compare_values_fast<CmpKind::Lte>(lo, val) && compare_values_fast<CmpKind::Lte>(val, hi);
                hi.~Value(); lo.~Value(); val = Value::from_bool(r); sp -= 2; break;
            }
            case ByteOp::InConstSet: { Value& l = sp[-1]; l = Value::from_bool(probe_const_set(l, constants[ins.a])); break; }
            case ByteOp::InList: {
                Value& lhs = sp[-2]; const Value& rhs = sp[-1];
                if (rhs.type_id() != kTypeList) return make_error(ErrorCode::TypeMismatch, pc - 1);
                const ValueList& list = rhs.as_list();
                bool found = false;
                if (list) { for (const Value& e : *list) { if (compare_values_fast<CmpKind::Eq>(lhs, e)) { found = true; break; } } }
                (--sp)->~Value(); lhs = Value::from_bool(found); break;
            }
            case ByteOp::JmpIfFalse:
            case ByteOp::JmpIfFalseKeep:
            case ByteOp::JmpIfTrueKeep: return make_error(ErrorCode::TypeMismatch, pc - 1);
            case ByteOp::ForEachInit: {
                Value& iter = sp[-1];
                if (iter.tag() != ValueTag::List) return make_error(ErrorCode::TypeMismatch, pc - 1);
                const ValueList& list = iter.as_list();
                if (!list || list->empty()) { (--sp)->~Value(); pc = code + ins.b; break; }
                if (max_loop_iters == 0) return make_error(ErrorCode::ExecLoopLimitExceeded, pc - 1);
                if (lp >= loop_end) return make_error(ErrorCode::DepthLimitExceeded, pc - 1);
                const Value* const data = list->data();
                new (lp++) LoopFrame{list, data, list->size(), 1, 1, ins.a, ins.b};
                frame.slot(ins.a) = data[0];
                (--sp)->~Value();
                break;
            }
            case ByteOp::ForEachNext: {
                LoopFrame& lf = lp[-1];
                if (lf.idx < lf.size) {
                    if (lf.iterations >= max_loop_iters) return make_error(ErrorCode::ExecLoopLimitExceeded, pc - 1);
                    ++lf.iterations;
                    frame.slot(ins.a) = lf.data[lf.idx++];
                    pc = code + ins.b;
                } else {
                    (--lp)->~LoopFrame();
                }
                break;
            }
            case ByteOp::ForEachBreak: {
                if (lp > loop_base) { (--lp)->~LoopFrame(); pc = code + ins.b; break; }
                cleanup();
                ExecResult res; res.signal = ExecSignal::Break; res.steps_executed = max_steps - steps_left;
                return res;
            }
            case ByteOp::Delay: {
                if (scheduler == nullptr || !scheduler->valid()) return make_error(ErrorCode::MissingHandler, pc - 1);
                const int64_t raw_ms = constants[ins.a].as_i64();
                const uint64_t delay_ms = raw_ms > 0 ? static_cast<uint64_t>(raw_ms) : 0ULL;
                AsyncTask task{prog.module, static_cast<NodeId>(ins.b), frame.materialize()};
                scheduler->schedule(scheduler->user_data, delay_ms, std::move(task));
                break;
            }
            default: return make_error(ErrorCode::DomainValidationFailed, pc - 1);
        }
    }
}
#endif

}  // namespace

// ============================================================================
// Public compile_bytecode
// ============================================================================

Result<std::shared_ptr<const BytecodeProgram>> compile_bytecode(
    std::shared_ptr<const AstModule> mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine) {
    if (!mod) {
        return Result<std::shared_ptr<const BytecodeProgram>>::failure(Diagnostic{
            Severity::Error,
            ErrorCode::InvalidNodeId,
            "Cannot compile bytecode from null AstModule",
            root,
            SourceSpan{},
        });
    }

    auto prog = std::make_shared<BytecodeProgram>();
    prog->module = std::move(mod);
    prog->engine = &engine;

    BytecodeCompiler compiler(*prog->module, schema, engine, *prog);
    if (!compiler.compile_root(root)) {
        return Result<std::shared_ptr<const BytecodeProgram>>::failure(compiler.take_error());
    }
#ifdef DENDRON_USE_TELOS
    static_assert(sizeof(Instruction) == 8, "dendron_bc_verify expects 8-byte Instruction");
    const int32_t bc_err = dendron_bc_verify_program(
        telos_slice_u8{reinterpret_cast<const uint8_t*>(prog->code.data()),
                       static_cast<int64_t>(prog->code.size() * sizeof(Instruction))},
        static_cast<uint32_t>(prog->constants.size()),
        static_cast<uint32_t>(prog->host_expr_calls.size()),
        static_cast<uint32_t>(prog->host_stmt_calls.size()));
    if (bc_err != 0) {
        return Result<std::shared_ptr<const BytecodeProgram>>::failure(Diagnostic{
            Severity::Error,
            ErrorCode::DomainValidationFailed,
            "Static bytecode verifier rejected compiled program at instruction " +
                std::to_string(bc_err),
            root,
            SourceSpan{},
        });
    }
#endif
    return Result<std::shared_ptr<const BytecodeProgram>>::success(std::move(prog));
}

// ============================================================================
// Public BytecodeVM::run
// ============================================================================

#if defined(__GNUC__) || defined(__clang__)
#define DENDRON_VM_THREADED 1
#else
#define DENDRON_VM_THREADED 0
#endif

#if defined(__GNUC__) && !defined(__clang__)
[[gnu::optimize("no-crossjumping")]]
#endif
ExecResult BytecodeVM::run(const BytecodeProgram& prog,
                           EvalFrame& frame,
                           HostContext& host,
                           ExecLimits limits,
                           const AsyncScheduler* scheduler) noexcept {
    if (prog.code.empty() || !prog.module) [[unlikely]] {
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = ErrorCode::InvalidNodeId;
        res.error_node = kInvalidNode;
        return res;
    }

    const Instruction* const code = prog.code.data();
    const Value* const constants = prog.constants.data();
    const HostExprCall* const host_exprs = prog.host_expr_calls.data();
    const HostStmtCall* const host_stmts = prog.host_stmt_calls.data();
    const AstModule* const mod_ptr = prog.module.get();
    const uint32_t max_steps = limits.max_steps;
    const uint32_t max_loop_iters = limits.max_loop_iterations;

    alignas(Value) unsigned char stack_storage[sizeof(Value) * kMaxVmStack];
    Value* const stack_base = reinterpret_cast<Value*>(stack_storage);
    Value* sp = stack_base;

    alignas(LoopFrame) unsigned char loop_storage[sizeof(LoopFrame) * kMaxVmLoops];
    LoopFrame* const loop_base = reinterpret_cast<LoopFrame*>(loop_storage);
    LoopFrame* const loop_end = loop_base + kMaxVmLoops;
    LoopFrame* lp = loop_base;

    // Lazily construct ExecContext on stack ONLY if program has custom host calls
    std::optional<ExecContext> exec_ctx_opt;
    if (!prog.host_expr_calls.empty() || !prog.host_stmt_calls.empty()) {
        exec_ctx_opt.emplace(*prog.engine, *mod_ptr, &prog.module, frame, host, limits, scheduler);
    }

    const Instruction* pc = code;
    uint32_t steps_left = max_steps;
    Instruction ins{};

    auto cleanup = [&]() noexcept {
        while (sp > stack_base) {
            (--sp)->~Value();
        }
        while (lp > loop_base) {
            (--lp)->~LoopFrame();
        }
    };

    auto make_error = [&](ErrorCode err, const Instruction* err_pc) noexcept -> ExecResult {
        cleanup();
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = err;
        const size_t err_ip = static_cast<size_t>(err_pc - code);
        res.error_node = (err_ip < prog.code_nodes.size()) ? prog.code_nodes[err_ip] : kInvalidNode;
        res.steps_executed = max_steps - steps_left;
        return res;
    };

#ifdef DENDRON_USE_TELOS
    if (prog.host_expr_calls.empty() && prog.host_stmt_calls.empty()) [[unlikely]] {
        return run_pure_telos_vm(
            prog, frame, frame.inline_slots_.data(), frame.max_inline_used_, limits, scheduler);
    }
#endif

#if DENDRON_VM_THREADED
    __extension__ static constexpr void* kDispatch[] = {
        &&L_Halt,
        &&L_Return,
        &&L_ReturnNull,
        &&L_Pop,
        &&L_LoadConst,
        &&L_LoadLocal,
        &&L_StoreLocal,
        &&L_Not,
        &&L_Neg,
        &&L_Add,
        &&L_AddLocal,
        &&L_Sub,
        &&L_Mul,
        &&L_Div,
        &&L_Eq,
        &&L_Neq,
        &&L_Lt,
        &&L_Lte,
        &&L_Gt,
        &&L_Gte,
        &&L_EqConst,
        &&L_NeqConst,
        &&L_LtConst,
        &&L_LteConst,
        &&L_GtConst,
        &&L_GteConst,
        &&L_Prefix,
        &&L_PrefixConst,
        &&L_Between,
        &&L_InConstSet,
        &&L_InList,
        &&L_Jmp,
        &&L_JmpIfFalse,
        &&L_JmpIfFalseKeep,
        &&L_JmpIfTrueKeep,
        &&L_ForEachInit,
        &&L_ForEachNext,
        &&L_ForEachBreak,
        &&L_Delay,
        &&L_CallHostExpr,
        &&L_CallHostStmt,
    };
    static_assert(sizeof(kDispatch) / sizeof(kDispatch[0]) ==
                      static_cast<size_t>(ByteOp::CallHostStmt) + 1,
                  "kDispatch table size must match ByteOp enum");

#define VM_NEXT()                                                      \
    do {                                                               \
        if (steps_left == 0) [[unlikely]] {                            \
            return make_error(ErrorCode::ExecStepLimitExceeded, pc);   \
        }                                                              \
        --steps_left;                                                  \
        ins = *pc++;                                                   \
        goto* kDispatch[static_cast<uint8_t>(ins.op)];                 \
    } while (0)

#define VM_CASE(name) L_##name:

    VM_NEXT();
#else
#define VM_NEXT() break
#define VM_CASE(name) case ByteOp::name:

    for (;;) {
        if (steps_left == 0) [[unlikely]] {
            return make_error(ErrorCode::ExecStepLimitExceeded, pc);
        }
        --steps_left;
        ins = *pc++;
        switch (ins.op) {
#endif

        VM_CASE(Halt) {
            if (sp != stack_base || lp != loop_base) [[unlikely]] {
                cleanup();
            }
            ExecResult res;
            res.signal = (ins.flags != 0) ? ExecSignal::Halt : ExecSignal::Continue;
            res.steps_executed = max_steps - steps_left;
            return res;
        }

        VM_CASE(Return) {
            ExecResult res;
            res.signal = (ins.flags != 0) ? ExecSignal::Continue : ExecSignal::Return;
            --sp;
            res.value = std::move(*sp);
            sp->~Value();
            if (sp != stack_base || lp != loop_base) [[unlikely]] {
                cleanup();
            }
            res.steps_executed = max_steps - steps_left;
            return res;
        }

        VM_CASE(ReturnNull) {
            if (sp != stack_base || lp != loop_base) [[unlikely]] {
                cleanup();
            }
            ExecResult res;
            res.signal = ExecSignal::Return;
            res.value = Value::null();
            res.steps_executed = max_steps - steps_left;
            return res;
        }

        VM_CASE(Pop) {
            (--sp)->~Value();
            VM_NEXT();
        }

        VM_CASE(LoadConst) {
            new (sp++) Value(constants[ins.a]);
            VM_NEXT();
        }

        VM_CASE(LoadLocal) {
            const EvalFrame& cframe = frame;
            new (sp++) Value(cframe.slot(ins.a));
            VM_NEXT();
        }

        VM_CASE(StoreLocal) {
            --sp;
            frame.slot(ins.a) = std::move(*sp);
            sp->~Value();
            VM_NEXT();
        }

        VM_CASE(Not) {
            Value& v = sp[-1];
            if (v.tag() != ValueTag::Bool) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            v = Value::from_bool(!v.as_bool());
            VM_NEXT();
        }

        VM_CASE(Neg) {
            Value& v = sp[-1];
            const ValueTag t = v.tag();
            if (t == ValueTag::Int64) {
                const int64_t a = v.as_i64();
                if (a == std::numeric_limits<int64_t>::min()) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                v = Value::from_i64(-a);
            } else if (t == ValueTag::Float64) {
                v = Value::from_f64(-v.as_f64());
            } else [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            VM_NEXT();
        }

        VM_CASE(Add) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            if (lhs.tag() == ValueTag::Int64 && rhs.tag() == ValueTag::Int64) [[likely]] {
                int64_t out = 0;
                if (!checked_add_i64(lhs.as_i64(), rhs.as_i64(), out)) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                lhs = Value::from_i64(out);
                --sp;
                VM_NEXT();
            }
            const ValueTag ta = lhs.tag();
            const ValueTag tb = rhs.tag();
            if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                lhs = Value::from_f64(to_f64(lhs) + to_f64(rhs));
                --sp;
                VM_NEXT();
            }
            return make_error(ErrorCode::TypeMismatch, pc - 1);
        }

        VM_CASE(AddLocal) {
            Value& lhs = sp[-1];
            const EvalFrame& cframe = frame;
            const Value& rhs = cframe.slot(ins.a);
            if (lhs.tag() == ValueTag::Int64 && rhs.tag() == ValueTag::Int64) [[likely]] {
                int64_t out = 0;
                if (!checked_add_i64(lhs.as_i64(), rhs.as_i64(), out)) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                lhs = Value::from_i64(out);
                VM_NEXT();
            }
            const ValueTag ta = lhs.tag();
            const ValueTag tb = rhs.tag();
            if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                lhs = Value::from_f64(to_f64(lhs) + to_f64(rhs));
                VM_NEXT();
            }
            return make_error(ErrorCode::TypeMismatch, pc - 1);
        }

        VM_CASE(Sub) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            if (lhs.tag() == ValueTag::Int64 && rhs.tag() == ValueTag::Int64) [[likely]] {
                int64_t out = 0;
                if (!checked_sub_i64(lhs.as_i64(), rhs.as_i64(), out)) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                lhs = Value::from_i64(out);
                --sp;
                VM_NEXT();
            }
            const ValueTag ta = lhs.tag();
            const ValueTag tb = rhs.tag();
            if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                lhs = Value::from_f64(to_f64(lhs) - to_f64(rhs));
                --sp;
                VM_NEXT();
            }
            return make_error(ErrorCode::TypeMismatch, pc - 1);
        }

        VM_CASE(Mul) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            if (lhs.tag() == ValueTag::Int64 && rhs.tag() == ValueTag::Int64) [[likely]] {
                int64_t out = 0;
                if (!checked_mul_i64(lhs.as_i64(), rhs.as_i64(), out)) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                lhs = Value::from_i64(out);
                --sp;
                VM_NEXT();
            }
            const ValueTag ta = lhs.tag();
            const ValueTag tb = rhs.tag();
            if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                lhs = Value::from_f64(to_f64(lhs) * to_f64(rhs));
                --sp;
                VM_NEXT();
            }
            return make_error(ErrorCode::TypeMismatch, pc - 1);
        }

        VM_CASE(Div) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            if (lhs.tag() == ValueTag::Int64 && rhs.tag() == ValueTag::Int64) [[likely]] {
                const int64_t a = lhs.as_i64();
                const int64_t b = rhs.as_i64();
                if (b == 0 || (a == std::numeric_limits<int64_t>::min() && b == -1)) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                lhs = Value::from_i64(a / b);
                --sp;
                VM_NEXT();
            }
            const ValueTag ta = lhs.tag();
            const ValueTag tb = rhs.tag();
            if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                const double b = to_f64(rhs);
                if (b == 0.0) [[unlikely]] {
                    return make_error(ErrorCode::DomainValidationFailed, pc - 1);
                }
                lhs = Value::from_f64(to_f64(lhs) / b);
                --sp;
                VM_NEXT();
            }
            return make_error(ErrorCode::TypeMismatch, pc - 1);
        }

        VM_CASE(Eq) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Eq>(lhs, rhs);
            (--sp)->~Value();
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Neq) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Neq>(lhs, rhs);
            (--sp)->~Value();
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Lt) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Lt>(lhs, rhs);
            (--sp)->~Value();
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Lte) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Lte>(lhs, rhs);
            (--sp)->~Value();
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Gt) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Gt>(lhs, rhs);
            (--sp)->~Value();
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Gte) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Gte>(lhs, rhs);
            (--sp)->~Value();
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(EqConst) {
            Value& lhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Eq>(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(NeqConst) {
            Value& lhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Neq>(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(LtConst) {
            Value& lhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Lt>(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(LteConst) {
            Value& lhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Lte>(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(GtConst) {
            Value& lhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Gt>(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(GteConst) {
            Value& lhs = sp[-1];
            const bool r = compare_values_fast<CmpKind::Gte>(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Prefix) {
            Value& str = sp[-2];
            const Value& pfx = sp[-1];
            if (str.type_id() != kTypeString || pfx.type_id() != kTypeString) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            const bool r = str.as_string_view().starts_with(pfx.as_string_view());
            (--sp)->~Value();
            str = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(PrefixConst) {
            Value& str = sp[-1];
            if (str.type_id() != kTypeString) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            const bool r = str.as_string_view().starts_with(constants[ins.a].as_string_view());
            str = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(Between) {
            Value& val = sp[-3];
            Value& lo = sp[-2];
            Value& hi = sp[-1];
            const bool r = compare_values_fast<CmpKind::Lte>(lo, val) &&
                           compare_values_fast<CmpKind::Lte>(val, hi);
            hi.~Value();
            lo.~Value();
            val = Value::from_bool(r);
            sp -= 2;
            VM_NEXT();
        }

        VM_CASE(InConstSet) {
            Value& lhs = sp[-1];
            const bool r = probe_const_set(lhs, constants[ins.a]);
            lhs = Value::from_bool(r);
            VM_NEXT();
        }

        VM_CASE(InList) {
            Value& lhs = sp[-2];
            const Value& rhs = sp[-1];
            if (rhs.type_id() != kTypeList) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            const ValueList& list = rhs.as_list();
            bool found = false;
            if (list) {
                for (const Value& elem : *list) {
                    if (compare_values_fast<CmpKind::Eq>(lhs, elem)) {
                        found = true;
                        break;
                    }
                }
            }
            (--sp)->~Value();
            lhs = Value::from_bool(found);
            VM_NEXT();
        }

        VM_CASE(Jmp) {
            pc = code + ins.b;
            VM_NEXT();
        }

        VM_CASE(JmpIfFalse) {
            const Value& cond = sp[-1];
            if (cond.tag() != ValueTag::Bool) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            const bool b = cond.as_bool();
            --sp;
            if (!b) {
                pc = code + ins.b;
            }
            VM_NEXT();
        }

        VM_CASE(JmpIfFalseKeep) {
            const Value& cond = sp[-1];
            if (cond.tag() != ValueTag::Bool) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            if (!cond.as_bool()) {
                pc = code + ins.b;
            } else {
                --sp;
            }
            VM_NEXT();
        }

        VM_CASE(JmpIfTrueKeep) {
            const Value& cond = sp[-1];
            if (cond.tag() != ValueTag::Bool) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            if (cond.as_bool()) {
                pc = code + ins.b;
            } else {
                --sp;
            }
            VM_NEXT();
        }

        VM_CASE(ForEachInit) {
            Value& iter = sp[-1];
            if (iter.tag() != ValueTag::List) [[unlikely]] {
                return make_error(ErrorCode::TypeMismatch, pc - 1);
            }
            const ValueList& list = iter.as_list();
            if (!list || list->empty()) {
                (--sp)->~Value();
                pc = code + ins.b;
                VM_NEXT();
            }
            if (max_loop_iters == 0) [[unlikely]] {
                return make_error(ErrorCode::ExecLoopLimitExceeded, pc - 1);
            }
            if (lp >= loop_end) [[unlikely]] {
                return make_error(ErrorCode::DepthLimitExceeded, pc - 1);
            }
            const Value* const data = list->data();
            const size_t sz = list->size();
            new (lp++) LoopFrame{
                list,
                data,
                sz,
                1,
                1,
                ins.a,
                ins.b,
            };
            frame.slot(ins.a) = data[0];
            (--sp)->~Value();
            VM_NEXT();
        }

        VM_CASE(ForEachNext) {
            LoopFrame& lf = lp[-1];
            if (lf.idx < lf.size) [[likely]] {
                if (lf.iterations >= max_loop_iters) [[unlikely]] {
                    return make_error(ErrorCode::ExecLoopLimitExceeded, pc - 1);
                }
                ++lf.iterations;
                frame.slot(ins.a) = lf.data[lf.idx++];
                pc = code + ins.b;
                VM_NEXT();
            }
            (--lp)->~LoopFrame();
            VM_NEXT();
        }

        VM_CASE(ForEachBreak) {
            if (lp > loop_base) [[likely]] {
                (--lp)->~LoopFrame();
                pc = code + ins.b;
                VM_NEXT();
            }
            cleanup();
            ExecResult res;
            res.signal = ExecSignal::Break;
            res.steps_executed = max_steps - steps_left;
            return res;
        }

        VM_CASE(Delay) {
            if (scheduler == nullptr || !scheduler->valid()) [[unlikely]] {
                return make_error(ErrorCode::MissingHandler, pc - 1);
            }
            const int64_t raw_ms = constants[ins.a].as_i64();
            const uint64_t delay_ms = raw_ms > 0 ? static_cast<uint64_t>(raw_ms) : 0ULL;
            {
                AsyncTask task{prog.module, static_cast<NodeId>(ins.b), frame.materialize()};
                scheduler->schedule(scheduler->user_data, delay_ms, std::move(task));
            }
            VM_NEXT();
        }

        VM_CASE(CallHostExpr) {
            {
                const HostExprCall& call = host_exprs[ins.b];
                ExecContext& ectx = *exec_ctx_opt;
                const uint32_t prev_steps = ectx.steps_executed();
                Value v = call.fn(ectx, NodeView(mod_ptr, call.node_id));
                const uint32_t delta = ectx.steps_executed() - prev_steps;
                steps_left = (delta < steps_left) ? (steps_left - delta) : 0;
                if (ectx.has_error()) [[unlikely]] {
                    cleanup();
                    ExecResult res;
                    res.signal = ExecSignal::Error;
                    res.error = ectx.error_code();
                    res.error_node = ectx.error_node();
                    res.steps_executed = max_steps - steps_left;
                    return res;
                }
                new (sp++) Value(std::move(v));
            }
            VM_NEXT();
        }

        VM_CASE(CallHostStmt) {
            const HostStmtCall& call = host_stmts[ins.b];
            ExecContext& ectx = *exec_ctx_opt;
            const uint32_t prev_steps = ectx.steps_executed();
            const ExecSignal sig = call.fn(ectx, NodeView(mod_ptr, call.node_id));
            const uint32_t delta = ectx.steps_executed() - prev_steps;
            steps_left = (delta < steps_left) ? (steps_left - delta) : 0;
            if (ectx.has_error() || sig == ExecSignal::Error) [[unlikely]] {
                cleanup();
                ExecResult res;
                res.signal = ExecSignal::Error;
                res.error = ectx.has_error() ? ectx.error_code() : ErrorCode::DomainValidationFailed;
                res.error_node = ectx.has_error() ? ectx.error_node() : call.node_id;
                res.steps_executed = max_steps - steps_left;
                return res;
            }
            if (sig == ExecSignal::Continue) [[likely]] {
                VM_NEXT();
            }
            if (sig == ExecSignal::Break) {
                if (lp > loop_base) {
                    const uint32_t end_ip = lp[-1].end_ip;
                    (--lp)->~LoopFrame();
                    pc = code + end_ip;
                    VM_NEXT();
                }
                cleanup();
                ExecResult res;
                res.signal = ExecSignal::Break;
                res.steps_executed = max_steps - steps_left;
                return res;
            }
            cleanup();
            ExecResult res;
            res.signal = sig;
            if (sig == ExecSignal::Return) {
                res.value = ectx.take_return_value();
            }
            res.steps_executed = max_steps - steps_left;
            return res;
        }

#if !DENDRON_VM_THREADED
        }
    }
#endif

#undef VM_CASE
#undef VM_NEXT
}

}  // namespace dendron
