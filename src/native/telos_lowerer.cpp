#include "native_abi.hpp"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace dendron::native_detail {

namespace {

constexpr uint32_t kMaxLowerDepth = 128;
constexpr size_t kMaxConstScalarList = 1024;
constexpr uint32_t kHashValue = djb2_hash("value");
constexpr uint32_t kHashName = djb2_hash("name");
constexpr uint32_t kHashVar = djb2_hash("var");
constexpr uint32_t kHashSet = djb2_hash("set");

struct CoreOpIds {
    OpId lit_null = kInvalidOp;
    OpId lit_bool = kInvalidOp;
    OpId lit_i64 = kInvalidOp;
    OpId lit_f64 = kInvalidOp;
    OpId lit_str = kInvalidOp;
    OpId lit_bytes = kInvalidOp;
    OpId lit_list = kInvalidOp;
    OpId lit_map = kInvalidOp;

    OpId logic_all_of = kInvalidOp;
    OpId logic_any_of = kInvalidOp;
    OpId logic_not = kInvalidOp;
    OpId logic_ite = kInvalidOp;

    OpId cmp_eq = kInvalidOp;
    OpId cmp_neq = kInvalidOp;
    OpId cmp_lt = kInvalidOp;
    OpId cmp_lte = kInvalidOp;
    OpId cmp_gt = kInvalidOp;
    OpId cmp_gte = kInvalidOp;
    OpId cmp_in = kInvalidOp;
    OpId cmp_prefix = kInvalidOp;
    OpId cmp_between = kInvalidOp;

    OpId arith_add = kInvalidOp;
    OpId arith_sub = kInvalidOp;
    OpId arith_mul = kInvalidOp;
    OpId arith_div = kInvalidOp;
    OpId arith_neg = kInvalidOp;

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

struct LocalInfo {
    std::string key;          // Either "slot:<N>" or "name:<var>"
    std::string telos_var;    // "loc_<idx>" for unboxed scalar locals
    uint16_t frame_slot = kInvalidSlot;
    NativeKind kind = NativeKind::BoxedVal;
    bool kind_initialized = false;
    int64_t scratch_ofs = -1; // For BoxedVal locals
    bool written_in_ast = false;
};

inline std::string i64_lit(int64_t v) {
    if (v == std::numeric_limits<int64_t>::min()) {
        return "(sub (i64 -9223372036854775807) (i64 1))";
    }
    return "(i64 " + std::to_string(v) + ")";
}

inline std::string f64_lit(double d) {
    uint64_t bits = 0;
    std::memcpy(&bits, &d, sizeof(uint64_t));
    return "(bitcast f64 (u64 " + std::to_string(bits) + "))";
}

inline Diagnostic make_diag(ErrorCode code, std::string msg, NodeId node_id = kInvalidNode) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(msg);
    d.node_id = node_id;
    return d;
}

// Check if a core.literal.list holds 1..kMaxConstScalarList homogeneous I64/F64/Bool elements.
std::optional<NativeKind> classify_const_scalar_list(const Value& v) noexcept {
    if (v.type_id() != kTypeList) return std::nullopt;
    const ValueList& list = v.as_list();
    if (!list || list->empty() || list->size() > kMaxConstScalarList) return std::nullopt;
    const ValueTag first_tag = (*list)[0].tag();
    if (first_tag != ValueTag::Int64 && first_tag != ValueTag::Float64 && first_tag != ValueTag::Bool) {
        return std::nullopt;
    }
    for (const Value& elem : *list) {
        if (elem.tag() != first_tag) return std::nullopt;
    }
    if (first_tag == ValueTag::Int64) return NativeKind::I64;
    if (first_tag == ValueTag::Float64) return NativeKind::F64;
    return NativeKind::Bool;
}

class TelosAstLowerer final : public TelosLowerContext {
public:
    TelosAstLowerer(const AstModule& mod,
                    NodeId root,
                    const Schema& schema,
                    const ExecutionEngine& engine,
                    const DialectTelosLowerer* dialect_lowerer)
        : mod_(mod),
          root_(root),
          schema_(schema),
          engine_(engine),
          dialect_lowerer_(dialect_lowerer),
          ops_(CoreOpIds::resolve(schema)) {}

    Result<LoweredProgramData> run() {
        if (root_ >= mod_.nodes.size()) {
            return Result<LoweredProgramData>::failure(
                make_diag(ErrorCode::InvalidNodeId, "Root node id out of range", root_));
        }

        // Pre-pass: discover locals and infer uniform scalar types (2 fixed-point passes).
        for (int pass = 0; pass < 2; ++pass) {
            discover_locals_stmt(root_, 0);
        }

        // Allocate scratch slots for BoxedVal locals; assign Telos var names for scalar locals.
        size_t local_idx = 0;
        for (auto& [k, info] : locals_) {
            if (!info.written_in_ast) {
                info.kind = NativeKind::BoxedVal;
            }
            if (info.kind == NativeKind::BoxedVal) {
                info.scratch_ofs = alloc_scratch_slot();
            } else {
                info.telos_var = "loc_" + std::to_string(local_idx++);
            }
        }

        const Node& root_node = mod_.nodes[root_];
        data_.root_category = root_node.category;

        // Emit body into body_lines_.
        if (root_node.category == NodeCategory::Expr) {
            auto r = lower_expr(root_);
            if (!r.ok()) return Result<LoweredProgramData>::failure(r.diagnostics());
            emit_store_to_out(r.value());
            emit_line("(ret (i32 0))");
        } else {
            auto r = lower_stmt(root_);
            if (!r.ok()) return Result<LoweredProgramData>::failure(r.diagnostics());
            if (!stmt_must_return(root_, 0)) {
                emit_line("(ret (i32 0))");
            }
        }

        // Assemble full Telos IR v10 module.
        if (num_scratch_slots_ < 1) {
            num_scratch_slots_ = 1;
        }
        data_.num_scratch_slots = num_scratch_slots_;
        const int64_t scratch_bytes = num_scratch_slots_ * static_cast<int64_t>(sizeof(Value));

        std::string ir;
        ir.reserve(body_lines_.size() * 48 + 2560);
        ir += "(module \"dendron_native_mod\"\n";
        ir += "  (ir_version 10)\n";
        ir += "  (fn \"fn:dendron_native_abi_version\"\n";
        ir += "    (name \"dendron_native_abi_version\")\n";
        ir += "    (export_c true)\n";
        ir += "    (vis public)\n";
        ir += "    (params)\n";
        ir += "    (ret u32)\n";
        ir += "    (effects pure)\n";
        ir += "    (ensures (eq (var result) (u32 " + std::to_string(kDendronNativeAbiVersion) + ")))\n";
        ir += "    (body (ret (u32 " + std::to_string(kDendronNativeAbiVersion) + "))))\n";

        ir += "  (fn \"fn:dendron_native_entry\"\n";
        ir += "    (name \"dendron_native_entry\")\n";
        ir += "    (export_c true)\n";
        ir += "    (vis public)\n";
        ir += "    (params\n";
        ir += "      (rt_ctx u64)\n";
        ir += "      (out_val (mut_slice u8))\n";
        ir += "      (max_steps i64)\n";
        ir += "      (max_loop_iters i64)\n";
        ir += "      (host_expr_cb (fn_ptr\n";
        ir += "        (params (cb_ctx u64) (cb_idx i32) (cb_ofs i64) (cb_scratch (mut_slice u8)))\n";
        ir += "        (ret i32)\n";
        ir += "        (effects read_mem write_mem)\n";
        ir += "        (requires (gte (var cb_ofs) (i64 0))\n";
        ir += "                  (lte (add (var cb_ofs) (i64 24)) (slice_len (var cb_scratch))))\n";
        ir += "        (ensures (gte (var result) (i32 0)) (lte (var result) (i32 4)))))\n";
        ir += "      (host_stmt_cb (fn_ptr\n";
        ir += "        (params (cb_ctx u64) (cb_idx i32))\n";
        ir += "        (ret i32)\n";
        ir += "        (effects read_mem write_mem)\n";
        ir += "        (ensures (gte (var result) (i32 0)) (lte (var result) (i32 4)))))\n";
        ir += "      (value_op_cb (fn_ptr\n";
        ir += "        (params (cb_ctx u64) (cb_op i32) (cb_a i64) (cb_b i64) (cb_out i64) (cb_scratch (mut_slice u8)))\n";
        ir += "        (ret i64)\n";
        ir += "        (effects read_mem write_mem)\n";
        ir += "        (requires (gte (slice_len (var cb_scratch)) (i64 24)))\n";
        ir += "        (ensures (gte (var result) (i64 -1))))))\n";
        ir += "    (ret i32)\n";
        ir += "    (effects read_mem write_mem)\n";
        ir += "    (ensures (gte (var result) (i32 0)) (lte (var result) (i32 4)))\n";
        ir += "    (body\n";
        ir += "      (if (lt (slice_len (var out_val)) (i64 24)) (then (ret (i32 4))))\n";
        ir += "      (if (or (fn_ptr_is_null (var host_expr_cb))\n";
        ir += "              (or (fn_ptr_is_null (var host_stmt_cb))\n";
        ir += "                  (fn_ptr_is_null (var value_op_cb))))\n";
        ir += "        (then (ret (i32 4))))\n";
        ir += "      (let scratch (stack_buf u8 " + std::to_string(scratch_bytes) +
              ") (stack_buf_zero u8 " + std::to_string(scratch_bytes) + "))\n";
        ir += "      (let k_max_i64 i64 (i64 9223372036854775807))\n";
        ir += "      (let k_min_i64 i64 (sub (i64 -9223372036854775807) (i64 1)))\n";
        ir += "      (let steps_left i64 (var max_steps))\n";
        ir += "      (let loop_iters i64 (i64 0))\n";
        ir += "      (if (lte (var steps_left) (i64 0))\n";
        ir += "        (then\n";
        ir += "          (let _se0 i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
              std::to_string(static_cast<int32_t>(NativeValueOp::SetError)) + ") (i64 " +
              std::to_string(static_cast<int64_t>(ErrorCode::ExecStepLimitExceeded)) + ") (i64 " +
              std::to_string(root_) + ") (i64 0) (buf_as_mut_slice scratch)))\n";
        ir += "          (ret (i32 4))))\n";

        // Declare unboxed scalar locals upfront (initialized to zero/false).
        for (const auto& [k, info] : locals_) {
            if (info.kind == NativeKind::I64) {
                ir += "      (let " + info.telos_var + " i64 (i64 0))\n";
            } else if (info.kind == NativeKind::F64) {
                ir += "      (let " + info.telos_var + " f64 (f64 0.0))\n";
            } else if (info.kind == NativeKind::Bool) {
                ir += "      (let " + info.telos_var + " bool (bool false))\n";
            }
        }

        // Emit lowered body lines.
        for (const std::string& line : body_lines_) {
            ir += "      ";
            ir += line;
            ir += "\n";
        }
        ir += "    )))\n";

        data_.telos_ir = std::move(ir);
        return Result<LoweredProgramData>::success(std::move(data_));
    }

    // TelosLowerContext implementation
    void emit_line(std::string_view line) override {
        body_lines_.emplace_back(line);
    }

    std::string fresh_var(std::string_view prefix) override {
        return std::string(prefix) + "_" + std::to_string(var_counter_++);
    }

    int64_t alloc_scratch_slot() override {
        const int64_t ofs = num_scratch_slots_ * static_cast<int64_t>(sizeof(Value));
        ++num_scratch_slots_;
        return ofs;
    }

    int64_t add_constant(Value val) override {
        const int64_t idx = static_cast<int64_t>(data_.constants.size());
        data_.constants.push_back(std::move(val));
        return idx;
    }

    void sync_live_locals_to_frame() override {
        for (const std::string& key : dirty_locals_) {
            auto it = locals_.find(key);
            if (it == locals_.end()) continue;
            const LocalInfo& info = it->second;
            if (info.frame_slot == kInvalidSlot) continue;
            if (info.kind == NativeKind::I64) {
                const std::string tmp = fresh_var("sf");
                emit_line("(let " + tmp + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::StoreFrameI64) + ") (i64 " + std::to_string(info.frame_slot) +
                          ") (var " + info.telos_var + ") (i64 0) (buf_as_mut_slice scratch)))");
            } else if (info.kind == NativeKind::F64) {
                const std::string fb = fresh_var("sfb");
                const std::string tmp = fresh_var("sf");
                emit_line("(let " + fb + " i64 (cast i64 (bitcast u64 (var " + info.telos_var + "))))");
                emit_line("(let " + tmp + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::StoreFrameF64) + ") (i64 " + std::to_string(info.frame_slot) +
                          ") (var " + fb + ") (i64 0) (buf_as_mut_slice scratch)))");
            } else if (info.kind == NativeKind::Bool) {
                const std::string bv = fresh_var("sbb");
                const std::string tmp = fresh_var("sf");
                emit_line("(let " + bv + " i64 (i64 0))");
                emit_line("(if (var " + info.telos_var + ") (then (set " + bv + " (i64 1))))");
                emit_line("(let " + tmp + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::StoreFrameBool) + ") (i64 " + std::to_string(info.frame_slot) +
                          ") (var " + bv + ") (i64 0) (buf_as_mut_slice scratch)))");
            } else {
                const std::string tmp = fresh_var("sf");
                emit_line("(let " + tmp + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::StoreFrameBoxed) + ") (i64 " + std::to_string(info.frame_slot) +
                          ") (i64 " + std::to_string(info.scratch_ofs) + ") (i64 0) (buf_as_mut_slice scratch)))");
            }
        }
        dirty_locals_.clear();
    }

    void emit_store_to_out(const LoweredValue& lv) override {
        if (lv.kind == NativeKind::I64) {
            emit_line("(slice_store_u64_le out_val (i64 0) (cast u64 (var " + lv.var_name + ")))");
            emit_line("(slice_set out_val (i64 16) (cast u8 (u32 2)))");
        } else if (lv.kind == NativeKind::F64) {
            emit_line("(slice_store_u64_le out_val (i64 0) (bitcast u64 (var " + lv.var_name + ")))");
            emit_line("(slice_set out_val (i64 16) (cast u8 (u32 3)))");
        } else if (lv.kind == NativeKind::Bool) {
            const std::string b = fresh_var("ob");
            emit_line("(let " + b + " u8 (cast u8 (u32 0)))");
            emit_line("(if (var " + lv.var_name + ") (then (set " + b + " (cast u8 (u32 1)))))");
            emit_line("(slice_set out_val (i64 0) (var " + b + "))");
            emit_line("(slice_set out_val (i64 16) (cast u8 (u32 1)))");
        } else {
            const std::string c = fresh_var("co");
            emit_line("(let " + c + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(NativeValueOp::CopyToOut) + ") (i64 " + std::to_string(lv.scratch_ofs) +
                      ") (i64 0) (i64 0) (buf_as_mut_slice scratch)))");
        }
    }

    Result<LoweredValue> lower_expr(NodeId id) override {
        return lower_expr_impl(id, 0);
    }

    Result<void> lower_stmt(NodeId id) override {
        return lower_stmt_impl(id, 0);
    }

private:
    static std::string op_str(NativeValueOp op) {
        return std::to_string(static_cast<int32_t>(op));
    }

    std::string local_key_for_node(const NodeView& nv, uint32_t name_hash, std::string_view attr_name,
                                   uint16_t& out_frame_slot) const {
        const Node& n = mod_.nodes[nv.id()];
        out_frame_slot = n.local_slot;
        if (n.local_slot != kInvalidSlot) {
            return "slot:" + std::to_string(n.local_slot);
        }
        if (const AttrEntry* a = nv.find_attr_hashed(name_hash, attr_name)) {
            if (a->value.type_id() == kTypeString) {
                return "name:" + std::string(a->value.as_string_view());
            }
        }
        return "node:" + std::to_string(nv.id());
    }

    void record_local_write(const std::string& key, uint16_t frame_slot, NativeKind k) {
        LocalInfo& info = locals_[key];
        info.key = key;
        if (frame_slot != kInvalidSlot) info.frame_slot = frame_slot;
        info.written_in_ast = true;
        if (!info.kind_initialized) {
            info.kind = k;
            info.kind_initialized = true;
        } else if (info.kind != k) {
            info.kind = NativeKind::BoxedVal;
        }
    }

    NativeKind infer_expr_kind(NodeId id, uint32_t depth) const {
        if (depth > kMaxLowerDepth || id >= mod_.nodes.size()) return NativeKind::BoxedVal;
        const NodeView nv(&mod_, id);
        const OpId op = nv.op();

        if (op == ops_.lit_i64) return NativeKind::I64;
        if (op == ops_.lit_f64) return NativeKind::F64;
        if (op == ops_.lit_bool) return NativeKind::Bool;
        if (op == ops_.lit_null || op == ops_.lit_str || op == ops_.lit_bytes ||
            op == ops_.lit_list || op == ops_.lit_map) {
            return NativeKind::BoxedVal;
        }
        if (op == ops_.ctrl_var) {
            uint16_t fs = kInvalidSlot;
            const std::string key = local_key_for_node(nv, kHashName, "name", fs);
            auto it = locals_.find(key);
            if (it != locals_.end() && it->second.kind_initialized) {
                return it->second.kind;
            }
            return NativeKind::BoxedVal;
        }
        if (op == ops_.logic_not || op == ops_.logic_all_of || op == ops_.logic_any_of ||
            op == ops_.cmp_eq || op == ops_.cmp_neq || op == ops_.cmp_lt || op == ops_.cmp_lte ||
            op == ops_.cmp_gt || op == ops_.cmp_gte || op == ops_.cmp_between ||
            op == ops_.cmp_prefix || op == ops_.cmp_in) {
            return NativeKind::Bool;
        }
        if (op == ops_.logic_ite) {
            const auto ch = nv.children();
            if (ch.size() == 3) {
                const NativeKind kt = infer_expr_kind(ch[1], depth + 1);
                const NativeKind kf = infer_expr_kind(ch[2], depth + 1);
                if (kt == kf && kt != NativeKind::BoxedVal) return kt;
            }
            return NativeKind::BoxedVal;
        }
        if (op == ops_.arith_neg) {
            const auto ch = nv.children();
            if (ch.size() == 1) {
                const NativeKind k = infer_expr_kind(ch[0], depth + 1);
                if (k == NativeKind::I64 || k == NativeKind::F64) return k;
            }
            return NativeKind::BoxedVal;
        }
        if (op == ops_.arith_add || op == ops_.arith_sub || op == ops_.arith_mul || op == ops_.arith_div) {
            const auto ch = nv.children();
            if (ch.size() == 2) {
                const NativeKind kl = infer_expr_kind(ch[0], depth + 1);
                const NativeKind kr = infer_expr_kind(ch[1], depth + 1);
                if (kl == NativeKind::I64 && kr == NativeKind::I64) return NativeKind::I64;
                if ((kl == NativeKind::I64 || kl == NativeKind::F64) &&
                    (kr == NativeKind::I64 || kr == NativeKind::F64)) {
                    return NativeKind::F64;
                }
            }
            return NativeKind::BoxedVal;
        }
        return NativeKind::BoxedVal;
    }

    void discover_locals_stmt(NodeId id, uint32_t depth) {
        if (depth > kMaxLowerDepth || id >= mod_.nodes.size()) return;
        const NodeView nv(&mod_, id);
        const OpId op = nv.op();
        const auto ch = nv.children();

        if (op == ops_.ctrl_let) {
            uint16_t fs = kInvalidSlot;
            const std::string key = local_key_for_node(nv, kHashName, "name", fs);
            const NativeKind k = ch.empty() ? NativeKind::BoxedVal : infer_expr_kind(ch[0], depth + 1);
            record_local_write(key, fs, k);
            return;
        }
        if (op == ops_.ctrl_for_each && ch.size() >= 2) {
            uint16_t fs = kInvalidSlot;
            const std::string key = local_key_for_node(nv, kHashVar, "var", fs);
            NativeKind elem_kind = NativeKind::BoxedVal;
            if (ch[0] < mod_.nodes.size() && mod_.nodes[ch[0]].op == ops_.lit_list) {
                const NodeView lv(&mod_, ch[0]);
                if (const AttrEntry* va = lv.find_attr_hashed(kHashValue, "value")) {
                    if (auto ck = classify_const_scalar_list(va->value)) {
                        elem_kind = *ck;
                    }
                }
            }
            record_local_write(key, fs, elem_kind);
            discover_locals_stmt(ch[1], depth + 1);
            return;
        }
        if (op == ops_.ctrl_seq || op == ops_.ctrl_if) {
            const size_t start = (op == ops_.ctrl_if) ? 1 : 0;
            for (size_t i = start; i < ch.size(); ++i) {
                discover_locals_stmt(ch[i], depth + 1);
            }
        }
    }

    bool subtree_may_break(NodeId id, uint32_t depth) const {
        if (depth > kMaxLowerDepth || id >= mod_.nodes.size()) return false;
        const NodeView nv(&mod_, id);
        const OpId op = nv.op();
        if (op == ops_.ctrl_break) return true;
        if (op == ops_.ctrl_for_each) return false; // inner loop handles its own break
        if (op == ops_.ctrl_seq || op == ops_.ctrl_if) {
            const auto ch = nv.children();
            const size_t start = (op == ops_.ctrl_if) ? 1 : 0;
            for (size_t i = start; i < ch.size(); ++i) {
                if (subtree_may_break(ch[i], depth + 1)) return true;
            }
            return false;
        }
        if (op == ops_.ctrl_let || op == ops_.ctrl_return || op == ops_.ctrl_halt || op == ops_.ctrl_delay) {
            return false;
        }
        // Host statement could theoretically return ExecSignal::Break.
        return nv.category() == NodeCategory::Stmt;
    }

    void emit_set_error_and_ret(ErrorCode code, NodeId node_id) {
        const std::string e = fresh_var("err");
        emit_line("(let " + e + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                  op_str(NativeValueOp::SetError) + ") (i64 " + std::to_string(static_cast<int64_t>(code)) +
                  ") (i64 " + std::to_string(node_id) + ") (i64 0) (buf_as_mut_slice scratch)))");
        emit_line("(ret (i32 4))");
    }

    // Box any LoweredValue into a dedicated scratch slot (no-op if already BoxedVal).
    int64_t ensure_boxed(const LoweredValue& lv) {
        if (lv.kind == NativeKind::BoxedVal) {
            return lv.scratch_ofs;
        }
        const int64_t ofs = alloc_scratch_slot();
        store_to_scratch(lv, ofs);
        return ofs;
    }

    void store_to_scratch(const LoweredValue& lv, int64_t dst_ofs) {
        if (lv.kind == NativeKind::I64) {
            emit_line("(slice_store_u64_le scratch (i64 " + std::to_string(dst_ofs) +
                      ") (cast u64 (var " + lv.var_name + ")))");
            emit_line("(slice_set scratch (i64 " + std::to_string(dst_ofs + 16) + ") (cast u8 (u32 2)))");
        } else if (lv.kind == NativeKind::F64) {
            emit_line("(slice_store_u64_le scratch (i64 " + std::to_string(dst_ofs) +
                      ") (bitcast u64 (var " + lv.var_name + ")))");
            emit_line("(slice_set scratch (i64 " + std::to_string(dst_ofs + 16) + ") (cast u8 (u32 3)))");
        } else if (lv.kind == NativeKind::Bool) {
            const std::string b = fresh_var("sb");
            emit_line("(let " + b + " u8 (cast u8 (u32 0)))");
            emit_line("(if (var " + lv.var_name + ") (then (set " + b + " (cast u8 (u32 1)))))");
            emit_line("(slice_set scratch (i64 " + std::to_string(dst_ofs) + ") (var " + b + "))");
            emit_line("(slice_set scratch (i64 " + std::to_string(dst_ofs + 16) + ") (cast u8 (u32 1)))");
        } else if (lv.scratch_ofs != dst_ofs) {
            emit_line("(slice_copy (buf_as_mut_slice scratch) (i64 " + std::to_string(dst_ofs) +
                      ") (buf_as_slice scratch) (i64 " + std::to_string(lv.scratch_ofs) + ") (i64 24))");
        }
    }

    std::string coerce_to_bool(const LoweredValue& lv, NodeId err_node) {
        if (lv.kind == NativeKind::Bool) {
            return lv.var_name;
        }
        const int64_t ofs = ensure_boxed(lv);
        const std::string res = fresh_var("cb");
        const std::string tag = fresh_var("bt");
        emit_line("(let " + res + " bool (bool false))");
        emit_line("(let " + tag + " u32 (cast u32 (slice_index (var scratch) (i64 " +
                  std::to_string(ofs + 16) + "))))");
        emit_line("(if (eq (var " + tag + ") (u32 1))");
        emit_line("  (then (set " + res + " (neq (cast u32 (slice_index (var scratch) (i64 " +
                  std::to_string(ofs) + "))) (u32 0))))");
        emit_line("  (else");
        emit_set_error_and_ret(ErrorCode::TypeMismatch, err_node);
        emit_line("  ))");
        return res;
    }

    std::string coerce_to_f64_var(const LoweredValue& lv) {
        if (lv.kind == NativeKind::F64) return lv.var_name;
        const std::string out = fresh_var("f");
        emit_line("(let " + out + " f64 (cast f64 (var " + lv.var_name + ")))");
        return out;
    }

    bool is_core_expr_op(OpId op) const noexcept {
        return op == ops_.lit_null || op == ops_.lit_bool || op == ops_.lit_i64 || op == ops_.lit_f64 ||
               op == ops_.lit_str || op == ops_.lit_bytes || op == ops_.lit_list || op == ops_.lit_map ||
               op == ops_.ctrl_var || op == ops_.logic_all_of || op == ops_.logic_any_of ||
               op == ops_.logic_not || op == ops_.logic_ite || op == ops_.cmp_eq || op == ops_.cmp_neq ||
               op == ops_.cmp_lt || op == ops_.cmp_lte || op == ops_.cmp_gt || op == ops_.cmp_gte ||
               op == ops_.cmp_in || op == ops_.cmp_prefix || op == ops_.cmp_between ||
               op == ops_.arith_add || op == ops_.arith_sub || op == ops_.arith_mul ||
               op == ops_.arith_div || op == ops_.arith_neg;
    }

    // Returns host_expr_calls index if `id` is a plain host expression (not core.*, not dialect-lowered).
    std::optional<int32_t> try_bind_direct_host_expr(NodeId id) {
        if (id >= mod_.nodes.size()) return std::nullopt;
        if (dialect_lowerer_ && dialect_lowerer_->lower_expr) return std::nullopt;
        const NodeView nv(&mod_, id);
        const OpId op = nv.op();
        if (is_core_expr_op(op)) return std::nullopt;
        const ExprHandler fn = engine_.expr_handler(op);
        if (!fn) return std::nullopt;
        if (!nv.children().empty()) {
            sync_live_locals_to_frame();
        }
        const int32_t call_idx = static_cast<int32_t>(data_.host_expr_calls.size());
        data_.host_expr_calls.push_back(HostExprCall{fn, id});
        return call_idx;
    }

    // Extracts a constant literal Value if `id` is a scalar/string/null literal node.
    std::optional<Value> try_extract_const_literal(NodeId id) const {
        if (id >= mod_.nodes.size()) return std::nullopt;
        const NodeView nv(&mod_, id);
        const OpId op = nv.op();
        if (op == ops_.lit_null) return Value::null();
        if (op == ops_.lit_bool || op == ops_.lit_i64 || op == ops_.lit_f64 ||
            op == ops_.lit_str || op == ops_.lit_bytes) {
            if (const AttrEntry* a = nv.find_attr_hashed(kHashValue, "value")) {
                return a->value;
            }
        }
        return std::nullopt;
    }

    // Lower a node expected to evaluate to Bool, using fused HostExprBool if it's a direct host expr.
    Result<std::string> lower_bool_expr(NodeId id, uint32_t depth) {
        if (auto hidx = try_bind_direct_host_expr(id)) {
            const std::string cb = fresh_var("hb");
            const std::string out = fresh_var("b");
            emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(NativeValueOp::HostExprBool) + ") (i64 " + std::to_string(*hidx) +
                      ") (i64 0) (i64 0) (buf_as_mut_slice scratch)))");
            emit_line("(if (lt (var " + cb + ") (i64 0)) (then (ret (i32 4))))");
            emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
            return Result<std::string>::success(out);
        }
        auto r = lower_expr_impl(id, depth);
        if (!r.ok()) return Result<std::string>::failure(r.diagnostics());
        return Result<std::string>::success(coerce_to_bool(r.value(), id));
    }

    Result<LoweredValue> lower_expr_impl(NodeId id, uint32_t depth) {
        if (depth > kMaxLowerDepth) {
            return Result<LoweredValue>::failure(
                make_diag(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during native lowering", id));
        }
        if (id >= mod_.nodes.size()) {
            return Result<LoweredValue>::failure(
                make_diag(ErrorCode::InvalidNodeId, "Invalid expression node id", id));
        }

        const NodeView nv(&mod_, id);
        if (dialect_lowerer_ && dialect_lowerer_->lower_expr) {
            if (auto custom = dialect_lowerer_->lower_expr(*this, nv)) {
                return std::move(*custom);
            }
        }

        const OpId op = nv.op();

        // 1. Literals
        if (op == ops_.lit_i64) {
            const AttrEntry* a = nv.find_attr_hashed(kHashValue, "value");
            if (!a) return Result<LoweredValue>::failure(make_diag(ErrorCode::MissingRequiredAttr, "Missing value", id));
            const std::string v = fresh_var("li");
            emit_line("(let " + v + " i64 " + i64_lit(a->value.as_i64()) + ")");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, v, 0});
        }
        if (op == ops_.lit_f64) {
            const AttrEntry* a = nv.find_attr_hashed(kHashValue, "value");
            if (!a) return Result<LoweredValue>::failure(make_diag(ErrorCode::MissingRequiredAttr, "Missing value", id));
            const std::string v = fresh_var("lf");
            emit_line("(let " + v + " f64 " + f64_lit(a->value.as_f64()) + ")");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::F64, v, 0});
        }
        if (op == ops_.lit_bool) {
            const AttrEntry* a = nv.find_attr_hashed(kHashValue, "value");
            if (!a) return Result<LoweredValue>::failure(make_diag(ErrorCode::MissingRequiredAttr, "Missing value", id));
            const std::string v = fresh_var("lb");
            emit_line("(let " + v + " bool (bool " + std::string(a->value.as_bool() ? "true" : "false") + "))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, v, 0});
        }
        if (op == ops_.lit_null || op == ops_.lit_str || op == ops_.lit_bytes ||
            op == ops_.lit_list || op == ops_.lit_map) {
            Value val = Value::null();
            if (op != ops_.lit_null) {
                const AttrEntry* a = nv.find_attr_hashed(kHashValue, "value");
                if (!a) return Result<LoweredValue>::failure(make_diag(ErrorCode::MissingRequiredAttr, "Missing value", id));
                val = a->value;
            }
            const int64_t cidx = add_constant(std::move(val));
            const int64_t ofs = alloc_scratch_slot();
            const std::string rc = fresh_var("lc");
            emit_line("(let " + rc + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(NativeValueOp::LoadConst) + ") (i64 " + std::to_string(cidx) +
                      ") (i64 0) (i64 " + std::to_string(ofs) + ") (buf_as_mut_slice scratch)))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, ofs});
        }

        // 2. Variable read
        if (op == ops_.ctrl_var) {
            uint16_t fs = kInvalidSlot;
            const std::string key = local_key_for_node(nv, kHashName, "name", fs);
            auto it = locals_.find(key);
            if (it != locals_.end() && it->second.written_in_ast) {
                const LocalInfo& info = it->second;
                if (info.kind != NativeKind::BoxedVal) {
                    return Result<LoweredValue>::success(LoweredValue{info.kind, info.telos_var, 0});
                }
                return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, info.scratch_ofs});
            }
            if (fs == kInvalidSlot) {
                return Result<LoweredValue>::failure(
                    make_diag(ErrorCode::UnboundVariable, "Unbound variable slot in core.control.var", id));
            }
            const int64_t ofs = alloc_scratch_slot();
            const std::string rc = fresh_var("lv");
            emit_line("(let " + rc + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(NativeValueOp::LoadFrameBoxed) + ") (i64 " + std::to_string(fs) +
                      ") (i64 0) (i64 " + std::to_string(ofs) + ") (buf_as_mut_slice scratch)))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, ofs});
        }

        // 3. Logic ops (short-circuiting!)
        if (op == ops_.logic_not) {
            const auto ch = nv.children();
            if (ch.size() != 1) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "not requires 1 child", id));
            auto b = lower_bool_expr(ch[0], depth + 1);
            if (!b.ok()) return Result<LoweredValue>::failure(b.diagnostics());
            const std::string out = fresh_var("not");
            emit_line("(let " + out + " bool (not (var " + b.value() + ")))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
        }
        if (op == ops_.logic_all_of || op == ops_.logic_any_of) {
            const bool is_all = (op == ops_.logic_all_of);
            const auto ch = nv.children();
            const std::string acc = fresh_var(is_all ? "all" : "any");
            if (ch.empty()) {
                emit_line("(let " + acc + " bool (bool " + std::string(is_all ? "true" : "false") + "))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, acc, 0});
            }
            auto b0 = lower_bool_expr(ch[0], depth + 1);
            if (!b0.ok()) return Result<LoweredValue>::failure(b0.diagnostics());
            emit_line("(let " + acc + " bool (var " + b0.value() + "))");
            for (size_t i = 1; i < ch.size(); ++i) {
                emit_line(is_all ? ("(if (var " + acc + ") (then") : ("(if (not (var " + acc + ")) (then"));
                auto bi = lower_bool_expr(ch[i], depth + 1);
                if (!bi.ok()) return Result<LoweredValue>::failure(bi.diagnostics());
                emit_line("(set " + acc + " (var " + bi.value() + "))");
                emit_line("))");
            }
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, acc, 0});
        }
        if (op == ops_.logic_ite) {
            const auto ch = nv.children();
            if (ch.size() != 3) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "ite requires 3 children", id));
            auto cb = lower_bool_expr(ch[0], depth + 1);
            if (!cb.ok()) return Result<LoweredValue>::failure(cb.diagnostics());
            const std::string& cond_b = cb.value();
            const NativeKind res_k = infer_expr_kind(id, depth);
            if (res_k == NativeKind::I64 || res_k == NativeKind::F64 || res_k == NativeKind::Bool) {
                const std::string out = fresh_var("ite");
                if (res_k == NativeKind::I64) emit_line("(let " + out + " i64 (i64 0))");
                else if (res_k == NativeKind::F64) emit_line("(let " + out + " f64 (f64 0.0))");
                else emit_line("(let " + out + " bool (bool false))");
                emit_line("(if (var " + cond_b + ") (then");
                auto ct = lower_expr_impl(ch[1], depth + 1);
                if (!ct.ok()) return ct;
                emit_line("(set " + out + " (var " + ct.value().var_name + "))");
                emit_line(") (else");
                auto cf = lower_expr_impl(ch[2], depth + 1);
                if (!cf.ok()) return cf;
                emit_line("(set " + out + " (var " + cf.value().var_name + "))");
                emit_line("))");
                return Result<LoweredValue>::success(LoweredValue{res_k, out, 0});
            }
            const int64_t out_ofs = alloc_scratch_slot();
            emit_line("(if (var " + cond_b + ") (then");
            auto ct = lower_expr_impl(ch[1], depth + 1);
            if (!ct.ok()) return ct;
            store_to_scratch(ct.value(), out_ofs);
            emit_line(") (else");
            auto cf = lower_expr_impl(ch[2], depth + 1);
            if (!cf.ok()) return cf;
            store_to_scratch(cf.value(), out_ofs);
            emit_line("))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, out_ofs});
        }

        // 4. Arithmetic ops
        if (op == ops_.arith_neg) {
            const auto ch = nv.children();
            if (ch.size() != 1) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "neg requires 1 child", id));
            auto c = lower_expr_impl(ch[0], depth + 1);
            if (!c.ok()) return c;
            if (c.value().kind == NativeKind::I64) {
                emit_line("(if (eq (var " + c.value().var_name + ") (var k_min_i64)) (then");
                emit_set_error_and_ret(ErrorCode::DomainValidationFailed, id);
                emit_line("))");
                const std::string out = fresh_var("neg");
                emit_line("(let " + out + " i64 (sub (i64 0) (var " + c.value().var_name + ")))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, out, 0});
            }
            if (c.value().kind == NativeKind::F64) {
                const std::string out = fresh_var("negf");
                emit_line("(let " + out + " f64 (neg (var " + c.value().var_name + ")))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::F64, out, 0});
            }
            const int64_t src = ensure_boxed(c.value());
            const int64_t dst = alloc_scratch_slot();
            const std::string rc = fresh_var("rc");
            emit_line("(let " + rc + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(NativeValueOp::ArithNeg) + ") (i64 " + std::to_string(src) +
                      ") (i64 0) (i64 " + std::to_string(dst) + ") (buf_as_mut_slice scratch)))");
            emit_line("(if (neq (var " + rc + ") (i64 0)) (then (ret (i32 4))))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, dst});
        }
        if (op == ops_.arith_add || op == ops_.arith_sub || op == ops_.arith_mul || op == ops_.arith_div) {
            const auto ch = nv.children();
            if (ch.size() != 2) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "arith requires 2 children", id));
            auto cl = lower_expr_impl(ch[0], depth + 1);
            if (!cl.ok()) return cl;
            auto cr = lower_expr_impl(ch[1], depth + 1);
            if (!cr.ok()) return cr;
            const LoweredValue& lhs = cl.value();
            const LoweredValue& rhs = cr.value();

            if (lhs.kind == NativeKind::I64 && rhs.kind == NativeKind::I64) {
                if (op == ops_.arith_add) {
                    emit_line("(if (or (and (gt (var " + rhs.var_name + ") (i64 0)) (gt (var " + lhs.var_name +
                              ") (sub (var k_max_i64) (var " + rhs.var_name + "))))");
                    emit_line("        (and (lt (var " + rhs.var_name + ") (i64 0)) (lt (var " + lhs.var_name +
                              ") (sub (var k_min_i64) (var " + rhs.var_name + "))))) (then");
                    emit_set_error_and_ret(ErrorCode::DomainValidationFailed, id);
                    emit_line("))");
                    const std::string out = fresh_var("add");
                    emit_line("(let " + out + " i64 (add (var " + lhs.var_name + ") (var " + rhs.var_name + ")))");
                    return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, out, 0});
                }
                if (op == ops_.arith_sub) {
                    emit_line("(if (or (and (lt (var " + rhs.var_name + ") (i64 0)) (gt (var " + lhs.var_name +
                              ") (add (var k_max_i64) (var " + rhs.var_name + "))))");
                    emit_line("        (and (gt (var " + rhs.var_name + ") (i64 0)) (lt (var " + lhs.var_name +
                              ") (add (var k_min_i64) (var " + rhs.var_name + "))))) (then");
                    emit_set_error_and_ret(ErrorCode::DomainValidationFailed, id);
                    emit_line("))");
                    const std::string out = fresh_var("sub");
                    emit_line("(let " + out + " i64 (sub (var " + lhs.var_name + ") (var " + rhs.var_name + ")))");
                    return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, out, 0});
                }
                if (op == ops_.arith_div) {
                    emit_line("(if (or (eq (var " + rhs.var_name + ") (i64 0)) (and (eq (var " + lhs.var_name +
                              ") (var k_min_i64)) (eq (var " + rhs.var_name + ") (i64 -1)))) (then");
                    emit_set_error_and_ret(ErrorCode::DomainValidationFailed, id);
                    emit_line("))");
                    const std::string out = fresh_var("div");
                    emit_line("(let " + out + " i64 (div (var " + lhs.var_name + ") (var " + rhs.var_name + ")))");
                    return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, out, 0});
                }
                // arith_mul: delegate to CheckedMulI64 to avoid Z3 nonlinear mul stalls.
                const int64_t tmp_ofs = alloc_scratch_slot();
                const std::string rc = fresh_var("mrc");
                emit_line("(let " + rc + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::CheckedMulI64) + ") (var " + lhs.var_name + ") (var " +
                          rhs.var_name + ") (i64 " + std::to_string(tmp_ofs) + ") (buf_as_mut_slice scratch)))");
                emit_line("(if (neq (var " + rc + ") (i64 0)) (then (ret (i32 4))))");
                const std::string out = fresh_var("mul");
                emit_line("(let " + out + " i64 (cast i64 (slice_load_u64_le (var scratch) (i64 " +
                          std::to_string(tmp_ofs) + "))))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::I64, out, 0});
            }

            if ((lhs.kind == NativeKind::I64 || lhs.kind == NativeKind::F64) &&
                (rhs.kind == NativeKind::I64 || rhs.kind == NativeKind::F64)) {
                const std::string fl = coerce_to_f64_var(lhs);
                const std::string fr = coerce_to_f64_var(rhs);
                if (op == ops_.arith_div) {
                    emit_line("(if (eq (var " + fr + ") (f64 0.0)) (then");
                    emit_set_error_and_ret(ErrorCode::DomainValidationFailed, id);
                    emit_line("))");
                }
                const char* fn = (op == ops_.arith_add) ? "add" :
                                 (op == ops_.arith_sub) ? "sub" :
                                 (op == ops_.arith_mul) ? "mul" : "div";
                const std::string out = fresh_var("far");
                emit_line("(let " + out + " f64 (" + std::string(fn) + " (var " + fl + ") (var " + fr + ")))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::F64, out, 0});
            }

            const int64_t la = ensure_boxed(lhs);
            const int64_t rb = ensure_boxed(rhs);
            const int64_t dst = alloc_scratch_slot();
            const NativeValueOp vop = (op == ops_.arith_add) ? NativeValueOp::ArithAdd :
                                      (op == ops_.arith_sub) ? NativeValueOp::ArithSub :
                                      (op == ops_.arith_mul) ? NativeValueOp::ArithMul : NativeValueOp::ArithDiv;
            const std::string rc = fresh_var("arc");
            emit_line("(let " + rc + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(vop) + ") (i64 " + std::to_string(la) + ") (i64 " + std::to_string(rb) +
                      ") (i64 " + std::to_string(dst) + ") (buf_as_mut_slice scratch)))");
            emit_line("(if (neq (var " + rc + ") (i64 0)) (then (ret (i32 4))))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, dst});
        }

        // 5. Comparisons
        if (op == ops_.cmp_eq || op == ops_.cmp_neq || op == ops_.cmp_lt ||
            op == ops_.cmp_lte || op == ops_.cmp_gt || op == ops_.cmp_gte) {
            const auto ch = nv.children();
            if (ch.size() != 2) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "cmp requires 2 children", id));
            const char* telos_cmp = (op == ops_.cmp_eq) ? "eq" :
                                    (op == ops_.cmp_neq) ? "neq" :
                                    (op == ops_.cmp_lt) ? "lt" :
                                    (op == ops_.cmp_lte) ? "lte" :
                                    (op == ops_.cmp_gt) ? "gt" : "gte";
            const NativeValueOp vop = (op == ops_.cmp_eq) ? NativeValueOp::CmpEq :
                                      (op == ops_.cmp_neq) ? NativeValueOp::CmpNeq :
                                      (op == ops_.cmp_lt) ? NativeValueOp::CmpLt :
                                      (op == ops_.cmp_lte) ? NativeValueOp::CmpLte :
                                      (op == ops_.cmp_gt) ? NativeValueOp::CmpGt : NativeValueOp::CmpGte;
            const NativeValueOp vop_const = (op == ops_.cmp_eq) ? NativeValueOp::CmpEqConst :
                                            (op == ops_.cmp_neq) ? NativeValueOp::CmpNeqConst :
                                            (op == ops_.cmp_lt) ? NativeValueOp::CmpLtConst :
                                            (op == ops_.cmp_lte) ? NativeValueOp::CmpLteConst :
                                            (op == ops_.cmp_gt) ? NativeValueOp::CmpGtConst : NativeValueOp::CmpGteConst;
            const NativeValueOp vop_host_const = (op == ops_.cmp_eq) ? NativeValueOp::HostCmpEqConst :
                                                 (op == ops_.cmp_neq) ? NativeValueOp::HostCmpNeqConst :
                                                 (op == ops_.cmp_lt) ? NativeValueOp::HostCmpLtConst :
                                                 (op == ops_.cmp_lte) ? NativeValueOp::HostCmpLteConst :
                                                 (op == ops_.cmp_gt) ? NativeValueOp::HostCmpGtConst : NativeValueOp::HostCmpGteConst;

            // Fused single-callback fast path: cmp(host_expr, const_literal) -> 0 scratch touches!
            if (auto cval = try_extract_const_literal(ch[1])) {
                if (auto hidx = try_bind_direct_host_expr(ch[0])) {
                    const int64_t cidx = add_constant(std::move(*cval));
                    const std::string cb = fresh_var("hc");
                    const std::string out = fresh_var("cmp");
                    emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                              op_str(vop_host_const) + ") (i64 " + std::to_string(*hidx) + ") (i64 " +
                              std::to_string(cidx) + ") (i64 0) (buf_as_mut_slice scratch)))");
                    emit_line("(if (lt (var " + cb + ") (i64 0)) (then (ret (i32 4))))");
                    emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
                    return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
                }
            }

            // Fast path: BoxedVal compared against constant literal (avoids loading constant into scratch!).
            const Node& rnode = mod_.nodes[ch[1]];
            if (rnode.op == ops_.lit_str || rnode.op == ops_.lit_null || rnode.op == ops_.lit_bytes) {
                auto cl = lower_expr_impl(ch[0], depth + 1);
                if (!cl.ok()) return cl;
                const int64_t la = ensure_boxed(cl.value());
                Value cval = Value::null();
                if (rnode.op != ops_.lit_null) {
                    const NodeView rnv(&mod_, ch[1]);
                    const AttrEntry* a = rnv.find_attr_hashed(kHashValue, "value");
                    if (!a) return Result<LoweredValue>::failure(make_diag(ErrorCode::MissingRequiredAttr, "Missing value", ch[1]));
                    cval = a->value;
                }
                const int64_t cidx = add_constant(std::move(cval));
                const std::string cb = fresh_var("cc");
                const std::string out = fresh_var("cmp");
                emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(vop_const) + ") (i64 " + std::to_string(la) + ") (i64 " +
                          std::to_string(cidx) + ") (i64 0) (buf_as_mut_slice scratch)))");
                emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
            }

            auto cl = lower_expr_impl(ch[0], depth + 1);
            if (!cl.ok()) return cl;
            auto cr = lower_expr_impl(ch[1], depth + 1);
            if (!cr.ok()) return cr;
            const LoweredValue& lhs = cl.value();
            const LoweredValue& rhs = cr.value();

            if (lhs.kind == rhs.kind &&
                (lhs.kind == NativeKind::I64 || lhs.kind == NativeKind::F64 || lhs.kind == NativeKind::Bool)) {
                const std::string out = fresh_var("cmp");
                emit_line("(let " + out + " bool (" + std::string(telos_cmp) + " (var " + lhs.var_name +
                          ") (var " + rhs.var_name + ")))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
            }
            if ((lhs.kind == NativeKind::I64 || lhs.kind == NativeKind::F64) &&
                (rhs.kind == NativeKind::I64 || rhs.kind == NativeKind::F64)) {
                const std::string fl = coerce_to_f64_var(lhs);
                const std::string fr = coerce_to_f64_var(rhs);
                const std::string out = fresh_var("cmp");
                emit_line("(let " + out + " bool (" + std::string(telos_cmp) + " (var " + fl + ") (var " + fr + ")))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
            }
            // Inline fast tag check for BoxedVal vs I64 (e.g. GenQuery col("size") >= 100)
            if (lhs.kind == NativeKind::BoxedVal && rhs.kind == NativeKind::I64) {
                const std::string out = fresh_var("cmp");
                const std::string tag = fresh_var("tg");
                const int64_t rb = ensure_boxed(rhs);
                emit_line("(let " + out + " bool (bool false))");
                emit_line("(let " + tag + " u32 (cast u32 (slice_index (var scratch) (i64 " +
                          std::to_string(lhs.scratch_ofs + 16) + "))))");
                emit_line("(if (eq (var " + tag + ") (u32 2)) (then");
                const std::string li = fresh_var("li");
                emit_line("(let " + li + " i64 (cast i64 (slice_load_u64_le (var scratch) (i64 " +
                          std::to_string(lhs.scratch_ofs) + "))))");
                emit_line("(set " + out + " (" + std::string(telos_cmp) + " (var " + li + ") (var " + rhs.var_name + ")))");
                emit_line(") (else");
                const std::string cb = fresh_var("cb");
                emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(vop) + ") (i64 " + std::to_string(lhs.scratch_ofs) + ") (i64 " +
                          std::to_string(rb) + ") (i64 0) (buf_as_mut_slice scratch)))");
                emit_line("(set " + out + " (neq (var " + cb + ") (i64 0)))");
                emit_line("))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
            }

            const int64_t la = ensure_boxed(lhs);
            const int64_t rb = ensure_boxed(rhs);
            const std::string cb = fresh_var("cb");
            const std::string out = fresh_var("cmp");
            emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(vop) + ") (i64 " + std::to_string(la) + ") (i64 " + std::to_string(rb) +
                      ") (i64 0) (buf_as_mut_slice scratch)))");
            emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
        }

        if (op == ops_.cmp_between) {
            const auto ch = nv.children();
            if (ch.size() != 3) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "between requires 3 children", id));
            auto cv = lower_expr_impl(ch[0], depth + 1);
            if (!cv.ok()) return cv;
            auto clo = lower_expr_impl(ch[1], depth + 1);
            if (!clo.ok()) return clo;
            auto chi = lower_expr_impl(ch[2], depth + 1);
            if (!chi.ok()) return chi;
            if (cv.value().kind == NativeKind::I64 && clo.value().kind == NativeKind::I64 &&
                chi.value().kind == NativeKind::I64) {
                const std::string out = fresh_var("btw");
                emit_line("(let " + out + " bool (and (lte (var " + clo.value().var_name + ") (var " +
                          cv.value().var_name + ")) (lte (var " + cv.value().var_name + ") (var " +
                          chi.value().var_name + "))))");
                return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
            }
            const int64_t vo = ensure_boxed(cv.value());
            const int64_t lo = ensure_boxed(clo.value());
            const int64_t hi = ensure_boxed(chi.value());
            const std::string cb = fresh_var("cb");
            const std::string out = fresh_var("btw");
            emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                      op_str(NativeValueOp::Between) + ") (i64 " + std::to_string(vo) + ") (i64 " +
                      std::to_string(lo) + ") (i64 " + std::to_string(hi) + ") (buf_as_mut_slice scratch)))");
            emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
        }

        if (op == ops_.cmp_prefix) {
            const auto ch = nv.children();
            if (ch.size() != 2) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "prefix requires 2 children", id));
            const Node& pnode = mod_.nodes[ch[1]];
            const std::string cb = fresh_var("pfx");
            const std::string out = fresh_var("pb");
            if (pnode.op == ops_.lit_str) {
                const NodeView pnv(&mod_, ch[1]);
                const AttrEntry* a = pnv.find_attr_hashed(kHashValue, "value");
                if (!a) return Result<LoweredValue>::failure(make_diag(ErrorCode::MissingRequiredAttr, "Missing value", ch[1]));
                if (auto hidx = try_bind_direct_host_expr(ch[0])) {
                    const int64_t cidx = add_constant(a->value);
                    emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                              op_str(NativeValueOp::HostPrefixConst) + ") (i64 " + std::to_string(*hidx) + ") (i64 " +
                              std::to_string(cidx) + ") (i64 0) (buf_as_mut_slice scratch)))");
                } else {
                    auto cs = lower_expr_impl(ch[0], depth + 1);
                    if (!cs.ok()) return cs;
                    const int64_t so = ensure_boxed(cs.value());
                    const int64_t cidx = add_constant(a->value);
                    emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                              op_str(NativeValueOp::PrefixConst) + ") (i64 " + std::to_string(so) + ") (i64 " +
                              std::to_string(cidx) + ") (i64 0) (buf_as_mut_slice scratch)))");
                }
            } else {
                auto cs = lower_expr_impl(ch[0], depth + 1);
                if (!cs.ok()) return cs;
                const int64_t so = ensure_boxed(cs.value());
                auto cp = lower_expr_impl(ch[1], depth + 1);
                if (!cp.ok()) return cp;
                const int64_t po = ensure_boxed(cp.value());
                emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::Prefix) + ") (i64 " + std::to_string(so) + ") (i64 " +
                          std::to_string(po) + ") (i64 0) (buf_as_mut_slice scratch)))");
            }
            emit_line("(if (lt (var " + cb + ") (i64 0)) (then (ret (i32 4))))");
            emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
        }

        if (op == ops_.cmp_in) {
            const auto ch = nv.children();
            if (ch.empty()) return Result<LoweredValue>::failure(make_diag(ErrorCode::ArityMismatch, "in requires lhs child", id));
            const std::string cb = fresh_var("inc");
            const std::string out = fresh_var("inb");
            if (const AttrEntry* sa = nv.find_attr_hashed(kHashSet, "set")) {
                if (sa->value.type_id() != kTypeList) {
                    return Result<LoweredValue>::failure(make_diag(ErrorCode::TypeMismatch, "in 'set' must be list", id));
                }
                if (auto hidx = try_bind_direct_host_expr(ch[0])) {
                    const int64_t cidx = add_constant(sa->value);
                    emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                              op_str(NativeValueOp::HostInConstSet) + ") (i64 " + std::to_string(*hidx) + ") (i64 " +
                              std::to_string(cidx) + ") (i64 0) (buf_as_mut_slice scratch)))");
                    emit_line("(if (lt (var " + cb + ") (i64 0)) (then (ret (i32 4))))");
                } else {
                    auto cl = lower_expr_impl(ch[0], depth + 1);
                    if (!cl.ok()) return cl;
                    const int64_t lo = ensure_boxed(cl.value());
                    const int64_t cidx = add_constant(sa->value);
                    emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                              op_str(NativeValueOp::InConstSet) + ") (i64 " + std::to_string(lo) + ") (i64 " +
                              std::to_string(cidx) + ") (i64 0) (buf_as_mut_slice scratch)))");
                }
            } else if (ch.size() >= 2) {
                auto cl = lower_expr_impl(ch[0], depth + 1);
                if (!cl.ok()) return cl;
                const int64_t lo = ensure_boxed(cl.value());
                auto cr = lower_expr_impl(ch[1], depth + 1);
                if (!cr.ok()) return cr;
                const int64_t ro = ensure_boxed(cr.value());
                emit_line("(let " + cb + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::InList) + ") (i64 " + std::to_string(lo) + ") (i64 " +
                          std::to_string(ro) + ") (i64 0) (buf_as_mut_slice scratch)))");
                emit_line("(if (lt (var " + cb + ") (i64 0)) (then (ret (i32 4))))");
            } else {
                return Result<LoweredValue>::failure(
                    make_diag(ErrorCode::DomainValidationFailed, "in requires set attr or rhs child", id));
            }
            emit_line("(let " + out + " bool (neq (var " + cb + ") (i64 0)))");
            return Result<LoweredValue>::success(LoweredValue{NativeKind::Bool, out, 0});
        }

        // 6. Generic host expression callback
        const ExprHandler fn = engine_.expr_handler(op);
        if (!fn) {
            return Result<LoweredValue>::failure(
                make_diag(ErrorCode::MissingHandler, "No expression handler bound for custom op", id));
        }
        if (!nv.children().empty()) {
            sync_live_locals_to_frame();
        }
        const int32_t call_idx = static_cast<int32_t>(data_.host_expr_calls.size());
        data_.host_expr_calls.push_back(HostExprCall{fn, id});
        const int64_t dst_ofs = alloc_scratch_slot();
        const std::string rc = fresh_var("he");
        emit_line("(let " + rc + " i32 (call_indirect (var host_expr_cb) (var rt_ctx) (i32 " +
                  std::to_string(call_idx) + ") (i64 " + std::to_string(dst_ofs) +
                  ") (buf_as_mut_slice scratch)))");
        emit_line("(if (neq (var " + rc + ") (i32 0)) (then (ret (var " + rc + "))))");
        return Result<LoweredValue>::success(LoweredValue{NativeKind::BoxedVal, {}, dst_ofs});
    }

    bool stmt_must_return(NodeId id, uint32_t depth) const {
        if (depth > kMaxLowerDepth || id >= mod_.nodes.size()) return false;
        const NodeView nv(&mod_, id);
        const OpId op = nv.op();
        if (op == ops_.ctrl_return || op == ops_.ctrl_halt) return true;
        if (op == ops_.ctrl_break) return loop_brk_vars_.empty();
        if (op == ops_.ctrl_seq) {
            const auto ch = nv.children();
            bool prev_may_brk = false;
            for (size_t i = 0; i < ch.size(); ++i) {
                const bool guard_brk = !loop_brk_vars_.empty() && prev_may_brk;
                if (!guard_brk && stmt_must_return(ch[i], depth + 1)) return true;
                if (!loop_brk_vars_.empty() && subtree_may_break(ch[i], 0)) prev_may_brk = true;
            }
            return false;
        }
        if (op == ops_.ctrl_if) {
            const auto ch = nv.children();
            return ch.size() >= 3 && stmt_must_return(ch[1], depth + 1) && stmt_must_return(ch[2], depth + 1);
        }
        return false;
    }

    Result<void> lower_stmt_impl(NodeId id, uint32_t depth) {
        if (depth > kMaxLowerDepth) {
            return Result<void>::failure(
                make_diag(ErrorCode::DepthLimitExceeded, "AST depth limit exceeded during native lowering", id));
        }
        if (id >= mod_.nodes.size()) {
            return Result<void>::failure(
                make_diag(ErrorCode::InvalidNodeId, "Invalid statement node id", id));
        }

        const NodeView nv(&mod_, id);
        if (dialect_lowerer_ && dialect_lowerer_->lower_stmt) {
            if (auto custom = dialect_lowerer_->lower_stmt(*this, nv)) {
                return std::move(*custom);
            }
        }

        const OpId op = nv.op();

        if (op == ops_.ctrl_delay) {
            return Result<void>::failure(
                make_diag(ErrorCode::DomainValidationFailed,
                          "core.control.delay requires AsyncScheduler and is not lowered natively", id));
        }

        if (op == ops_.ctrl_seq) {
            const auto ch = nv.children();
            bool prev_may_brk = false;
            for (size_t i = 0; i < ch.size(); ++i) {
                const bool guard_brk = !loop_brk_vars_.empty() && prev_may_brk;
                if (guard_brk) {
                    emit_line("(if (not (var " + loop_brk_vars_.back() + ")) (then");
                }
                auto r = lower_stmt_impl(ch[i], depth + 1);
                if (!r.ok()) return r;
                if (guard_brk) {
                    emit_line("))");
                }
                if (!guard_brk && stmt_must_return(ch[i], 0)) {
                    break;
                }
                if (!loop_brk_vars_.empty() && subtree_may_break(ch[i], 0)) {
                    prev_may_brk = true;
                }
            }
            return Result<void>::success();
        }

        if (op == ops_.ctrl_if) {
            const auto ch = nv.children();
            if (ch.size() < 2) {
                return Result<void>::failure(make_diag(ErrorCode::ArityMismatch, "if requires at least 2 children", id));
            }
            auto cb = lower_bool_expr(ch[0], depth + 1);
            if (!cb.ok()) return Result<void>::failure(cb.diagnostics());
            const std::string& cond_b = cb.value();
            emit_line("(if (var " + cond_b + ") (then");
            auto rt = lower_stmt_impl(ch[1], depth + 1);
            if (!rt.ok()) return rt;
            if (ch.size() >= 3) {
                emit_line(") (else");
                auto re = lower_stmt_impl(ch[2], depth + 1);
                if (!re.ok()) return re;
                emit_line("))");
            } else {
                emit_line("))");
            }
            return Result<void>::success();
        }

        if (op == ops_.ctrl_let) {
            const auto ch = nv.children();
            if (ch.size() != 1) {
                return Result<void>::failure(make_diag(ErrorCode::ArityMismatch, "let requires 1 child", id));
            }
            auto ci = lower_expr_impl(ch[0], depth + 1);
            if (!ci.ok()) return Result<void>::failure(ci.diagnostics());
            uint16_t fs = kInvalidSlot;
            const std::string key = local_key_for_node(nv, kHashName, "name", fs);
            auto it = locals_.find(key);
            if (it == locals_.end()) {
                return Result<void>::failure(make_diag(ErrorCode::UnboundVariable, "Internal error: local not registered", id));
            }
            const LocalInfo& info = it->second;
            if (info.kind != NativeKind::BoxedVal) {
                emit_line("(set " + info.telos_var + " (var " + ci.value().var_name + "))");
            } else {
                store_to_scratch(ci.value(), info.scratch_ofs);
            }
            dirty_locals_.insert(key);
            return Result<void>::success();
        }

        if (op == ops_.ctrl_return) {
            const auto ch = nv.children();
            if (!ch.empty()) {
                auto rv = lower_expr_impl(ch[0], depth + 1);
                if (!rv.ok()) return Result<void>::failure(rv.diagnostics());
                emit_store_to_out(rv.value());
            } else {
                emit_line("(slice_set out_val (i64 16) (cast u8 (u32 0)))");
            }
            emit_line("(ret (i32 1))");
            return Result<void>::success();
        }

        if (op == ops_.ctrl_halt) {
            emit_line("(ret (i32 3))");
            return Result<void>::success();
        }

        if (op == ops_.ctrl_break) {
            if (!loop_brk_vars_.empty()) {
                emit_line("(set " + loop_brk_vars_.back() + " (bool true))");
            } else {
                emit_line("(ret (i32 2))");
            }
            return Result<void>::success();
        }

        if (op == ops_.ctrl_for_each) {
            const auto ch = nv.children();
            if (ch.size() != 2) {
                return Result<void>::failure(make_diag(ErrorCode::ArityMismatch, "for_each requires 2 children", id));
            }
            uint16_t fs = kInvalidSlot;
            const std::string key = local_key_for_node(nv, kHashVar, "var", fs);
            auto it = locals_.find(key);
            if (it == locals_.end()) {
                return Result<void>::failure(make_diag(ErrorCode::UnboundVariable, "Internal error: loop var missing", id));
            }
            const LocalInfo& info = it->second;
            const bool body_may_brk = subtree_may_break(ch[1], 0);
            const std::string brk_v = body_may_brk ? fresh_var("brk") : std::string{};
            if (body_may_brk) {
                emit_line("(let " + brk_v + " bool (bool false))");
                loop_brk_vars_.push_back(brk_v);
            }

            // Fast path: constant homogeneous scalar list (e.g. bench_arith_loop_64 -> 0 callbacks per iter!)
            bool used_const_fast = false;
            if (ch[0] < mod_.nodes.size() && mod_.nodes[ch[0]].op == ops_.lit_list &&
                info.kind != NativeKind::BoxedVal) {
                const NodeView lnv(&mod_, ch[0]);
                if (const AttrEntry* va = lnv.find_attr_hashed(kHashValue, "value")) {
                    auto ck = classify_const_scalar_list(va->value);
                    if (ck.has_value() && *ck == info.kind) {
                        const ValueList& list = va->value.as_list();
                        const int64_t n = static_cast<int64_t>(list->size());
                        const std::string arr = fresh_var("carr");
                        const std::string idx = fresh_var("idx");
                        const char* elem_ty = (info.kind == NativeKind::I64) ? "i64" :
                                              (info.kind == NativeKind::F64) ? "f64" : "u8";
                        emit_line("(let " + arr + " (stack_buf " + std::string(elem_ty) + " " +
                                  std::to_string(n) + ") (stack_buf_zero " + std::string(elem_ty) + " " +
                                  std::to_string(n) + "))");
                        for (int64_t k = 0; k < n; ++k) {
                            const Value& ev = (*list)[static_cast<size_t>(k)];
                            if (info.kind == NativeKind::I64) {
                                emit_line("(slice_set " + arr + " (i64 " + std::to_string(k) + ") " +
                                          i64_lit(ev.as_i64()) + ")");
                            } else if (info.kind == NativeKind::F64) {
                                emit_line("(slice_set " + arr + " (i64 " + std::to_string(k) + ") " +
                                          f64_lit(ev.as_f64()) + ")");
                            } else {
                                emit_line("(slice_set " + arr + " (i64 " + std::to_string(k) +
                                          ") (cast u8 (u32 " + std::string(ev.as_bool() ? "1" : "0") + ")))");
                            }
                        }
                        emit_line("(let " + idx + " i64 (i64 0))");
                        if (body_may_brk) {
                            emit_line("(while (and (lt (var " + idx + ") (i64 " + std::to_string(n) +
                                      ")) (not (var " + brk_v + ")))");
                        } else {
                            emit_line("(while (lt (var " + idx + ") (i64 " + std::to_string(n) + "))");
                        }
                        emit_line("  (invariant (and (gte (var " + idx + ") (i64 0)) (and (lte (var " + idx +
                                  ") (i64 " + std::to_string(n) + ")) (and (gte (var loop_iters) (i64 0)) (gte (var steps_left) (i64 0))))))");
                        emit_line("  (decreases (sub (i64 " + std::to_string(n) + ") (var " + idx + ")))");
                        emit_line("  (body");
                        emit_line("    (if (gte (var loop_iters) (var max_loop_iters)) (then");
                        emit_set_error_and_ret(ErrorCode::ExecLoopLimitExceeded, id);
                        emit_line("    ))");
                        emit_line("    (if (lte (var steps_left) (i64 0)) (then");
                        emit_set_error_and_ret(ErrorCode::ExecStepLimitExceeded, id);
                        emit_line("    ))");
                        emit_line("    (if (lt (var loop_iters) (var k_max_i64)) (then (set loop_iters (add (var loop_iters) (i64 1)))))");
                        emit_line("    (set steps_left (sub (var steps_left) (i64 1)))");
                        if (info.kind == NativeKind::Bool) {
                            emit_line("    (set " + info.telos_var + " (neq (cast u32 (slice_index (var " + arr +
                                      ") (var " + idx + "))) (u32 0)))");
                        } else {
                            emit_line("    (set " + info.telos_var + " (slice_index (var " + arr + ") (var " + idx + ")))");
                        }
                        dirty_locals_.insert(key);
                        auto rb = lower_stmt_impl(ch[1], depth + 1);
                        if (!rb.ok()) return rb;
                        if (!stmt_must_return(ch[1], 0)) {
                            emit_line("    (set " + idx + " (add (var " + idx + ") (i64 1)))");
                        }
                        emit_line("  ))");
                        used_const_fast = true;
                    }
                }
            }

            if (!used_const_fast) {
                auto clist = lower_expr_impl(ch[0], depth + 1);
                if (!clist.ok()) return Result<void>::failure(clist.diagnostics());
                const int64_t list_ofs = ensure_boxed(clist.value());
                const std::string len_v = fresh_var("llen");
                const std::string idx = fresh_var("idx");
                emit_line("(let " + len_v + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::ListLen) + ") (i64 " + std::to_string(list_ofs) +
                          ") (i64 0) (i64 0) (buf_as_mut_slice scratch)))");
                emit_line("(if (lt (var " + len_v + ") (i64 0)) (then (ret (i32 4))))");
                emit_line("(let " + idx + " i64 (i64 0))");
                if (body_may_brk) {
                    emit_line("(while (and (lt (var " + idx + ") (var " + len_v + ")) (not (var " + brk_v + ")))");
                } else {
                    emit_line("(while (lt (var " + idx + ") (var " + len_v + "))");
                }
                emit_line("  (invariant (and (gte (var " + idx + ") (i64 0)) (and (lte (var " + idx +
                          ") (var " + len_v + ")) (and (gte (var loop_iters) (i64 0)) (gte (var steps_left) (i64 0))))))");
                emit_line("  (decreases (sub (var " + len_v + ") (var " + idx + ")))");
                emit_line("  (body");
                emit_line("    (if (gte (var loop_iters) (var max_loop_iters)) (then");
                emit_set_error_and_ret(ErrorCode::ExecLoopLimitExceeded, id);
                emit_line("    ))");
                emit_line("    (if (lte (var steps_left) (i64 0)) (then");
                emit_set_error_and_ret(ErrorCode::ExecStepLimitExceeded, id);
                emit_line("    ))");
                emit_line("    (if (lt (var loop_iters) (var k_max_i64)) (then (set loop_iters (add (var loop_iters) (i64 1)))))");
                emit_line("    (set steps_left (sub (var steps_left) (i64 1)))");
                const int64_t elem_ofs = (info.kind == NativeKind::BoxedVal) ? info.scratch_ofs : alloc_scratch_slot();
                const std::string grc = fresh_var("lgrc");
                emit_line("    (let " + grc + " i64 (call_indirect (var value_op_cb) (var rt_ctx) (i32 " +
                          op_str(NativeValueOp::ListGet) + ") (i64 " + std::to_string(list_ofs) + ") (var " +
                          idx + ") (i64 " + std::to_string(elem_ofs) + ") (buf_as_mut_slice scratch)))");
                emit_line("    (if (neq (var " + grc + ") (i64 0)) (then (ret (i32 4))))");
                if (info.kind == NativeKind::I64) {
                    emit_line("    (set " + info.telos_var + " (cast i64 (slice_load_u64_le (var scratch) (i64 " +
                              std::to_string(elem_ofs) + "))))");
                } else if (info.kind == NativeKind::F64) {
                    emit_line("    (set " + info.telos_var + " (bitcast f64 (slice_load_u64_le (var scratch) (i64 " +
                              std::to_string(elem_ofs) + "))))");
                } else if (info.kind == NativeKind::Bool) {
                    emit_line("    (set " + info.telos_var + " (neq (cast u32 (slice_index (var scratch) (i64 " +
                              std::to_string(elem_ofs) + "))) (u32 0)))");
                }
                dirty_locals_.insert(key);
                auto rb = lower_stmt_impl(ch[1], depth + 1);
                if (!rb.ok()) return rb;
                if (!stmt_must_return(ch[1], 0)) {
                    emit_line("    (set " + idx + " (add (var " + idx + ") (i64 1)))");
                }
                emit_line("  ))");
            }

            if (body_may_brk) {
                loop_brk_vars_.pop_back();
            }
            return Result<void>::success();
        }

        // Generic host statement callback
        const StmtHandler fn = engine_.stmt_handler(op);
        if (!fn) {
            return Result<void>::failure(
                make_diag(ErrorCode::MissingHandler, "No statement handler bound for custom op", id));
        }
        if (!nv.children().empty()) {
            sync_live_locals_to_frame();
        }
        const int32_t call_idx = static_cast<int32_t>(data_.host_stmt_calls.size());
        data_.host_stmt_calls.push_back(HostStmtCall{fn, id});
        const std::string hs = fresh_var("hs");
        emit_line("(let " + hs + " i32 (call_indirect (var host_stmt_cb) (var rt_ctx) (i32 " +
                  std::to_string(call_idx) + ")))");
        if (!loop_brk_vars_.empty()) {
            emit_line("(if (eq (var " + hs + ") (i32 2)) (then (set " + loop_brk_vars_.back() +
                      " (bool true))) (else (if (neq (var " + hs + ") (i32 0)) (then (ret (var " + hs + "))))))");
        } else {
            emit_line("(if (neq (var " + hs + ") (i32 0)) (then (ret (var " + hs + "))))");
        }
        return Result<void>::success();
    }

    const AstModule& mod_;
    NodeId root_;
    const Schema& schema_;
    const ExecutionEngine& engine_;
    const DialectTelosLowerer* dialect_lowerer_;
    CoreOpIds ops_;

    LoweredProgramData data_;
    std::vector<std::string> body_lines_;
    std::unordered_map<std::string, LocalInfo> locals_;
    std::unordered_set<std::string> dirty_locals_;
    std::vector<std::string> loop_brk_vars_;
    int64_t num_scratch_slots_ = 0;
    uint32_t var_counter_ = 0;
};

} // namespace

Result<LoweredProgramData> lower_ast_to_telos(
    const AstModule& mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine,
    const DialectTelosLowerer* dialect_lowerer) {
    TelosAstLowerer lowerer(mod, root, schema, engine, dialect_lowerer);
    return lowerer.run();
}

} // namespace dendron::native_detail

namespace dendron {

Result<std::string> lower_to_telos_ir(
    const AstModule& mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine,
    const DialectTelosLowerer* dialect_lowerer) {
    auto res = native_detail::lower_ast_to_telos(mod, root, schema, engine, dialect_lowerer);
    if (!res.ok()) {
        return Result<std::string>::failure(res.diagnostics());
    }
    return Result<std::string>::success(std::move(res.value().telos_ir));
}

} // namespace dendron
