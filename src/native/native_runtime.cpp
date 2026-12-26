#include "native_abi.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

namespace dendron::native_detail {

namespace {

inline bool checked_add_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    return !__builtin_add_overflow(a, b, &out);
}

inline bool checked_sub_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    return !__builtin_sub_overflow(a, b, &out);
}

inline bool checked_mul_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    return !__builtin_mul_overflow(a, b, &out);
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

// Alignment-safe non-owning reader over a 24-byte slot in Telos scratch/out buffers.
// Never invokes ~Value() on the temporary copy (managed shared_ptr ownership lives in rt.pin_managed).
struct RawSlotView {
    alignas(Value) uint8_t bytes[sizeof(Value)];

    explicit RawSlotView(const uint8_t* src) noexcept {
        std::memcpy(bytes, src, sizeof(Value));
    }

    const Value& ref() const noexcept {
        return *reinterpret_cast<const Value*>(bytes);
    }
};

inline void write_value_to_slot(NativeRuntimeCtx& rt, uint8_t* dst, Value val) noexcept {
    if (static_cast<uint8_t>(val.tag()) < kFirstManagedTag) [[likely]] {
        std::memcpy(dst, &val, sizeof(Value));
        return;
    }
    const Value& pinned = rt.pin_managed(std::move(val));
    std::memcpy(dst, &pinned, sizeof(Value));
}

inline void write_const_value_to_slot(uint8_t* dst, const Value& val) noexcept {
    // Constants in prog->constants outlive NativeProgram::run(), so raw bit-copy is safe
    // without touching refcounts or allocating in rt.pin_managed!
    std::memcpy(dst, &val, sizeof(Value));
}

inline bool slot_in_bounds(int64_t ofs, int64_t len) noexcept {
    return ofs >= 0 && len >= static_cast<int64_t>(sizeof(Value)) &&
           ofs <= len - static_cast<int64_t>(sizeof(Value));
}

inline Value extract_owning_value(const uint8_t* raw24) noexcept {
    RawSlotView view(raw24);
    return Value(view.ref());
}

} // namespace

extern "C" {

int32_t dendron_native_host_expr_cb(
    uint64_t rt_ctx, int32_t call_idx, int64_t out_ofs, TelosMutSliceU8 scratch) noexcept {
    auto* rt = reinterpret_cast<NativeRuntimeCtx*>(static_cast<uintptr_t>(rt_ctx));
    if (!rt || !rt->prog || !rt->exec_ctx || !scratch.ptr ||
        !slot_in_bounds(out_ofs, scratch.len) ||
        call_idx < 0 || static_cast<size_t>(call_idx) >= rt->prog->host_expr_calls.size()) [[unlikely]] {
        if (rt && rt->error == ErrorCode::Ok) {
            rt->error = ErrorCode::InvalidNodeId;
        }
        return static_cast<int32_t>(ExecSignal::Error);
    }

    const HostExprCall& hc = rt->prog->host_expr_calls[static_cast<size_t>(call_idx)];
    Value val = hc.fn(*rt->exec_ctx, NodeView(rt->prog->module.get(), hc.node_id));
    if (rt->exec_ctx->has_error()) [[unlikely]] {
        rt->error = rt->exec_ctx->error_code();
        rt->error_node = rt->exec_ctx->error_node();
        return static_cast<int32_t>(ExecSignal::Error);
    }
    write_value_to_slot(*rt, scratch.ptr + out_ofs, std::move(val));
    return static_cast<int32_t>(ExecSignal::Continue);
}

int32_t dendron_native_host_stmt_cb(
    uint64_t rt_ctx, int32_t call_idx, TelosMutSliceU8 out_val) noexcept {
    auto* rt = reinterpret_cast<NativeRuntimeCtx*>(static_cast<uintptr_t>(rt_ctx));
    if (!rt || !rt->prog || !rt->exec_ctx || !out_val.ptr ||
        !slot_in_bounds(0, out_val.len) ||
        call_idx < 0 || static_cast<size_t>(call_idx) >= rt->prog->host_stmt_calls.size()) [[unlikely]] {
        if (rt && rt->error == ErrorCode::Ok) {
            rt->error = ErrorCode::InvalidNodeId;
        }
        return static_cast<int32_t>(ExecSignal::Error);
    }

    const HostStmtCall& hc = rt->prog->host_stmt_calls[static_cast<size_t>(call_idx)];
    const ExecSignal sig = hc.fn(*rt->exec_ctx, NodeView(rt->prog->module.get(), hc.node_id));
    if (sig == ExecSignal::Error || rt->exec_ctx->has_error()) [[unlikely]] {
        rt->error = rt->exec_ctx->has_error() ? rt->exec_ctx->error_code() : ErrorCode::DomainValidationFailed;
        rt->error_node = rt->exec_ctx->has_error() ? rt->exec_ctx->error_node() : hc.node_id;
        return static_cast<int32_t>(ExecSignal::Error);
    }
    if (sig == ExecSignal::Return) {
        write_value_to_slot(*rt, out_val.ptr, rt->exec_ctx->take_return_value());
    }
    return static_cast<int32_t>(sig);
}

int64_t dendron_native_value_op_cb(
    uint64_t rt_ctx, int32_t op_code, int64_t a_arg, int64_t b_arg, int64_t out_ofs,
    TelosMutSliceU8 scratch) noexcept {
    auto* rt = reinterpret_cast<NativeRuntimeCtx*>(static_cast<uintptr_t>(rt_ctx));
    if (!rt || !rt->prog || !rt->frame) [[unlikely]] {
        return static_cast<int64_t>(ExecSignal::Error);
    }

    const auto op = static_cast<NativeValueOp>(op_code);
    switch (op) {
        case NativeValueOp::LoadConst: {
            if (!scratch.ptr || !slot_in_bounds(out_ofs, scratch.len) ||
                a_arg < 0 || static_cast<size_t>(a_arg) >= rt->prog->constants.size()) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            write_const_value_to_slot(scratch.ptr + out_ofs, rt->prog->constants[static_cast<size_t>(a_arg)]);
            return 0;
        }

        case NativeValueOp::ArithAdd:
        case NativeValueOp::ArithSub:
        case NativeValueOp::ArithMul:
        case NativeValueOp::ArithDiv: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(b_arg, scratch.len) || !slot_in_bounds(out_ofs, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            const RawSlotView lhs_v(scratch.ptr + a_arg);
            const RawSlotView rhs_v(scratch.ptr + b_arg);
            const Value& lhs = lhs_v.ref();
            const Value& rhs = rhs_v.ref();
            const ValueTag ta = lhs.tag();
            const ValueTag tb = rhs.tag();

            if (ta == ValueTag::Int64 && tb == ValueTag::Int64) {
                const int64_t a = lhs.as_i64();
                const int64_t b = rhs.as_i64();
                int64_t res = 0;
                bool ok = false;
                if (op == NativeValueOp::ArithAdd) ok = checked_add_i64(a, b, res);
                else if (op == NativeValueOp::ArithSub) ok = checked_sub_i64(a, b, res);
                else if (op == NativeValueOp::ArithMul) ok = checked_mul_i64(a, b, res);
                else {
                    if (b != 0 && !(a == std::numeric_limits<int64_t>::min() && b == -1)) {
                        res = a / b;
                        ok = true;
                    }
                }
                if (!ok) {
                    rt->error = ErrorCode::DomainValidationFailed;
                    return static_cast<int64_t>(ExecSignal::Error);
                }
                write_value_to_slot(*rt, scratch.ptr + out_ofs, Value::from_i64(res));
                return 0;
            }
            if ((ta == ValueTag::Int64 || ta == ValueTag::Float64) &&
                (tb == ValueTag::Int64 || tb == ValueTag::Float64)) {
                const double da = to_f64(lhs);
                const double db = to_f64(rhs);
                double res = 0.0;
                if (op == NativeValueOp::ArithAdd) res = da + db;
                else if (op == NativeValueOp::ArithSub) res = da - db;
                else if (op == NativeValueOp::ArithMul) res = da * db;
                else {
                    if (db == 0.0) {
                        rt->error = ErrorCode::DomainValidationFailed;
                        return static_cast<int64_t>(ExecSignal::Error);
                    }
                    res = da / db;
                }
                write_value_to_slot(*rt, scratch.ptr + out_ofs, Value::from_f64(res));
                return 0;
            }
            rt->error = ErrorCode::TypeMismatch;
            return static_cast<int64_t>(ExecSignal::Error);
        }

        case NativeValueOp::ArithNeg: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(out_ofs, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            const RawSlotView op_v(scratch.ptr + a_arg);
            const Value& v = op_v.ref();
            if (v.tag() == ValueTag::Int64) {
                const int64_t x = v.as_i64();
                if (x == std::numeric_limits<int64_t>::min()) {
                    rt->error = ErrorCode::DomainValidationFailed;
                    return static_cast<int64_t>(ExecSignal::Error);
                }
                write_value_to_slot(*rt, scratch.ptr + out_ofs, Value::from_i64(-x));
                return 0;
            }
            if (v.tag() == ValueTag::Float64) {
                write_value_to_slot(*rt, scratch.ptr + out_ofs, Value::from_f64(-v.as_f64()));
                return 0;
            }
            rt->error = ErrorCode::TypeMismatch;
            return static_cast<int64_t>(ExecSignal::Error);
        }

        case NativeValueOp::CheckedMulI64: {
            if (!scratch.ptr || out_ofs < 0 || scratch.len < 8 || out_ofs > scratch.len - 8) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            int64_t prod = 0;
            if (!checked_mul_i64(a_arg, b_arg, prod)) {
                rt->error = ErrorCode::DomainValidationFailed;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            std::memcpy(scratch.ptr + out_ofs, &prod, sizeof(int64_t));
            return 0;
        }

        case NativeValueOp::CmpEq:
        case NativeValueOp::CmpNeq:
        case NativeValueOp::CmpLt:
        case NativeValueOp::CmpLte:
        case NativeValueOp::CmpGt:
        case NativeValueOp::CmpGte: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(b_arg, scratch.len)) [[unlikely]] {
                return 0;
            }
            const RawSlotView lhs_v(scratch.ptr + a_arg);
            const RawSlotView rhs_v(scratch.ptr + b_arg);
            bool r = false;
            if (op == NativeValueOp::CmpEq) r = compare_values_fast<CmpKind::Eq>(lhs_v.ref(), rhs_v.ref());
            else if (op == NativeValueOp::CmpNeq) r = compare_values_fast<CmpKind::Neq>(lhs_v.ref(), rhs_v.ref());
            else if (op == NativeValueOp::CmpLt) r = compare_values_fast<CmpKind::Lt>(lhs_v.ref(), rhs_v.ref());
            else if (op == NativeValueOp::CmpLte) r = compare_values_fast<CmpKind::Lte>(lhs_v.ref(), rhs_v.ref());
            else if (op == NativeValueOp::CmpGt) r = compare_values_fast<CmpKind::Gt>(lhs_v.ref(), rhs_v.ref());
            else r = compare_values_fast<CmpKind::Gte>(lhs_v.ref(), rhs_v.ref());
            return r ? 1 : 0;
        }

        case NativeValueOp::CmpEqConst:
        case NativeValueOp::CmpNeqConst:
        case NativeValueOp::CmpLtConst:
        case NativeValueOp::CmpLteConst:
        case NativeValueOp::CmpGtConst:
        case NativeValueOp::CmpGteConst: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                b_arg < 0 || static_cast<size_t>(b_arg) >= rt->prog->constants.size()) [[unlikely]] {
                return 0;
            }
            const RawSlotView lhs_v(scratch.ptr + a_arg);
            const Value& rhs = rt->prog->constants[static_cast<size_t>(b_arg)];
            bool r = false;
            if (op == NativeValueOp::CmpEqConst) r = compare_values_fast<CmpKind::Eq>(lhs_v.ref(), rhs);
            else if (op == NativeValueOp::CmpNeqConst) r = compare_values_fast<CmpKind::Neq>(lhs_v.ref(), rhs);
            else if (op == NativeValueOp::CmpLtConst) r = compare_values_fast<CmpKind::Lt>(lhs_v.ref(), rhs);
            else if (op == NativeValueOp::CmpLteConst) r = compare_values_fast<CmpKind::Lte>(lhs_v.ref(), rhs);
            else if (op == NativeValueOp::CmpGtConst) r = compare_values_fast<CmpKind::Gt>(lhs_v.ref(), rhs);
            else r = compare_values_fast<CmpKind::Gte>(lhs_v.ref(), rhs);
            return r ? 1 : 0;
        }

        case NativeValueOp::Prefix: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(b_arg, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const RawSlotView s_v(scratch.ptr + a_arg);
            const RawSlotView p_v(scratch.ptr + b_arg);
            if (s_v.ref().type_id() != kTypeString || p_v.ref().type_id() != kTypeString) {
                rt->error = ErrorCode::TypeMismatch;
                return -1;
            }
            return s_v.ref().as_string_view().starts_with(p_v.ref().as_string_view()) ? 1 : 0;
        }

        case NativeValueOp::PrefixConst: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                b_arg < 0 || static_cast<size_t>(b_arg) >= rt->prog->constants.size()) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const RawSlotView s_v(scratch.ptr + a_arg);
            const Value& p = rt->prog->constants[static_cast<size_t>(b_arg)];
            if (s_v.ref().type_id() != kTypeString || p.type_id() != kTypeString) {
                rt->error = ErrorCode::TypeMismatch;
                return -1;
            }
            return s_v.ref().as_string_view().starts_with(p.as_string_view()) ? 1 : 0;
        }

        case NativeValueOp::InConstSet: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                b_arg < 0 || static_cast<size_t>(b_arg) >= rt->prog->constants.size()) [[unlikely]] {
                return 0;
            }
            const RawSlotView lhs_v(scratch.ptr + a_arg);
            return probe_const_set(lhs_v.ref(), rt->prog->constants[static_cast<size_t>(b_arg)]) ? 1 : 0;
        }

        case NativeValueOp::InList: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(b_arg, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const RawSlotView lhs_v(scratch.ptr + a_arg);
            const RawSlotView list_v(scratch.ptr + b_arg);
            if (list_v.ref().type_id() != kTypeList) {
                rt->error = ErrorCode::TypeMismatch;
                return -1;
            }
            const ValueList& list = list_v.ref().as_list();
            if (!list) return 0;
            for (const Value& elem : *list) {
                if (compare_values_fast<CmpKind::Eq>(lhs_v.ref(), elem)) {
                    return 1;
                }
            }
            return 0;
        }

        case NativeValueOp::Between: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(b_arg, scratch.len) || !slot_in_bounds(out_ofs, scratch.len)) [[unlikely]] {
                return 0;
            }
            const RawSlotView val_v(scratch.ptr + a_arg);
            const RawSlotView lo_v(scratch.ptr + b_arg);
            const RawSlotView hi_v(scratch.ptr + out_ofs);
            return (compare_values_fast<CmpKind::Lte>(lo_v.ref(), val_v.ref()) &&
                    compare_values_fast<CmpKind::Lte>(val_v.ref(), hi_v.ref())) ? 1 : 0;
        }

        case NativeValueOp::ListLen: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const RawSlotView list_v(scratch.ptr + a_arg);
            if (list_v.ref().type_id() != kTypeList) {
                rt->error = ErrorCode::TypeMismatch;
                return -1;
            }
            const ValueList& list = list_v.ref().as_list();
            return list ? static_cast<int64_t>(list->size()) : 0;
        }

        case NativeValueOp::ListGet: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len) ||
                !slot_in_bounds(out_ofs, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            const RawSlotView list_v(scratch.ptr + a_arg);
            if (list_v.ref().type_id() != kTypeList) {
                rt->error = ErrorCode::TypeMismatch;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            const ValueList& list = list_v.ref().as_list();
            if (!list || b_arg < 0 || static_cast<size_t>(b_arg) >= list->size()) {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            // The parent ValueList is pinned (either in constants or rt.pin_managed) so elem outlives run().
            write_const_value_to_slot(scratch.ptr + out_ofs, (*list)[static_cast<size_t>(b_arg)]);
            return 0;
        }

        case NativeValueOp::CopyToOut: {
            if (!scratch.ptr || !rt->out_val_ptr || !slot_in_bounds(a_arg, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            std::memcpy(rt->out_val_ptr, scratch.ptr + a_arg, sizeof(Value));
            return 0;
        }

        case NativeValueOp::StoreFrameI64: {
            if (a_arg < 0 || a_arg > 65535) return static_cast<int64_t>(ExecSignal::Error);
            rt->frame->slot(static_cast<uint16_t>(a_arg)) = Value::from_i64(b_arg);
            return 0;
        }

        case NativeValueOp::StoreFrameF64: {
            if (a_arg < 0 || a_arg > 65535) return static_cast<int64_t>(ExecSignal::Error);
            double d = 0.0;
            std::memcpy(&d, &b_arg, sizeof(double));
            rt->frame->slot(static_cast<uint16_t>(a_arg)) = Value::from_f64(d);
            return 0;
        }

        case NativeValueOp::StoreFrameBool: {
            if (a_arg < 0 || a_arg > 65535) return static_cast<int64_t>(ExecSignal::Error);
            rt->frame->slot(static_cast<uint16_t>(a_arg)) = Value::from_bool(b_arg != 0);
            return 0;
        }

        case NativeValueOp::StoreFrameBoxed: {
            if (a_arg < 0 || a_arg > 65535 || !scratch.ptr || !slot_in_bounds(b_arg, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            rt->frame->slot(static_cast<uint16_t>(a_arg)) = extract_owning_value(scratch.ptr + b_arg);
            return 0;
        }

        case NativeValueOp::LoadFrameBoxed: {
            if (a_arg < 0 || a_arg > 65535 || !scratch.ptr || !slot_in_bounds(out_ofs, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return static_cast<int64_t>(ExecSignal::Error);
            }
            const EvalFrame& cf = *rt->frame;
            write_value_to_slot(*rt, scratch.ptr + out_ofs, Value(cf.slot(static_cast<uint16_t>(a_arg))));
            return 0;
        }

        case NativeValueOp::SetError: {
            rt->error = static_cast<ErrorCode>(static_cast<uint16_t>(a_arg));
            rt->error_node = static_cast<NodeId>(static_cast<uint32_t>(b_arg));
            return static_cast<int64_t>(ExecSignal::Error);
        }

        case NativeValueOp::BoolFromBoxed: {
            if (!scratch.ptr || !slot_in_bounds(a_arg, scratch.len)) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const RawSlotView v(scratch.ptr + a_arg);
            if (v.ref().tag() != ValueTag::Bool) {
                rt->error = ErrorCode::TypeMismatch;
                return -1;
            }
            return v.ref().as_bool() ? 1 : 0;
        }

        case NativeValueOp::HostExprBool: {
            if (!rt->exec_ctx || a_arg < 0 ||
                static_cast<size_t>(a_arg) >= rt->prog->host_expr_calls.size()) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const HostExprCall& hc = rt->prog->host_expr_calls[static_cast<size_t>(a_arg)];
            const Value val = hc.fn(*rt->exec_ctx, NodeView(rt->prog->module.get(), hc.node_id));
            if (rt->exec_ctx->has_error()) [[unlikely]] {
                rt->error = rt->exec_ctx->error_code();
                rt->error_node = rt->exec_ctx->error_node();
                return -1;
            }
            if (val.tag() != ValueTag::Bool) [[unlikely]] {
                rt->error = ErrorCode::TypeMismatch;
                rt->error_node = hc.node_id;
                return -1;
            }
            return val.as_bool() ? 1 : 0;
        }

        case NativeValueOp::HostCmpEqConst:
        case NativeValueOp::HostCmpNeqConst:
        case NativeValueOp::HostCmpLtConst:
        case NativeValueOp::HostCmpLteConst:
        case NativeValueOp::HostCmpGtConst:
        case NativeValueOp::HostCmpGteConst: {
            if (!rt->exec_ctx || a_arg < 0 || b_arg < 0 ||
                static_cast<size_t>(a_arg) >= rt->prog->host_expr_calls.size() ||
                static_cast<size_t>(b_arg) >= rt->prog->constants.size()) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const HostExprCall& hc = rt->prog->host_expr_calls[static_cast<size_t>(a_arg)];
            const Value val = hc.fn(*rt->exec_ctx, NodeView(rt->prog->module.get(), hc.node_id));
            if (rt->exec_ctx->has_error()) [[unlikely]] {
                rt->error = rt->exec_ctx->error_code();
                rt->error_node = rt->exec_ctx->error_node();
                return -1;
            }
            const Value& rhs = rt->prog->constants[static_cast<size_t>(b_arg)];
            bool r = false;
            if (op == NativeValueOp::HostCmpEqConst) r = compare_values_fast<CmpKind::Eq>(val, rhs);
            else if (op == NativeValueOp::HostCmpNeqConst) r = compare_values_fast<CmpKind::Neq>(val, rhs);
            else if (op == NativeValueOp::HostCmpLtConst) r = compare_values_fast<CmpKind::Lt>(val, rhs);
            else if (op == NativeValueOp::HostCmpLteConst) r = compare_values_fast<CmpKind::Lte>(val, rhs);
            else if (op == NativeValueOp::HostCmpGtConst) r = compare_values_fast<CmpKind::Gt>(val, rhs);
            else r = compare_values_fast<CmpKind::Gte>(val, rhs);
            return r ? 1 : 0;
        }

        case NativeValueOp::HostPrefixConst: {
            if (!rt->exec_ctx || a_arg < 0 || b_arg < 0 ||
                static_cast<size_t>(a_arg) >= rt->prog->host_expr_calls.size() ||
                static_cast<size_t>(b_arg) >= rt->prog->constants.size()) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const HostExprCall& hc = rt->prog->host_expr_calls[static_cast<size_t>(a_arg)];
            const Value val = hc.fn(*rt->exec_ctx, NodeView(rt->prog->module.get(), hc.node_id));
            if (rt->exec_ctx->has_error()) [[unlikely]] {
                rt->error = rt->exec_ctx->error_code();
                rt->error_node = rt->exec_ctx->error_node();
                return -1;
            }
            const Value& p = rt->prog->constants[static_cast<size_t>(b_arg)];
            if (val.type_id() != kTypeString || p.type_id() != kTypeString) [[unlikely]] {
                rt->error = ErrorCode::TypeMismatch;
                return -1;
            }
            return val.as_string_view().starts_with(p.as_string_view()) ? 1 : 0;
        }

        case NativeValueOp::HostInConstSet: {
            if (!rt->exec_ctx || a_arg < 0 || b_arg < 0 ||
                static_cast<size_t>(a_arg) >= rt->prog->host_expr_calls.size() ||
                static_cast<size_t>(b_arg) >= rt->prog->constants.size()) [[unlikely]] {
                rt->error = ErrorCode::InvalidNodeId;
                return -1;
            }
            const HostExprCall& hc = rt->prog->host_expr_calls[static_cast<size_t>(a_arg)];
            const Value val = hc.fn(*rt->exec_ctx, NodeView(rt->prog->module.get(), hc.node_id));
            if (rt->exec_ctx->has_error()) [[unlikely]] {
                rt->error = rt->exec_ctx->error_code();
                rt->error_node = rt->exec_ctx->error_node();
                return -1;
            }
            return probe_const_set(val, rt->prog->constants[static_cast<size_t>(b_arg)]) ? 1 : 0;
        }
    }

    rt->error = ErrorCode::DomainValidationFailed;
    return static_cast<int64_t>(ExecSignal::Error);
}

} // extern "C"

} // namespace dendron::native_detail

namespace dendron {

NativeProgram::NativeProgram(std::shared_ptr<native_detail::NativeProgramImpl> impl) noexcept
    : impl_(std::move(impl)) {}

NativeProgram::~NativeProgram() = default;

NativeBackend NativeProgram::backend() const noexcept {
    return impl_ ? impl_->backend : NativeBackend::BytecodeFallback;
}

std::string_view NativeProgram::cache_key() const noexcept {
    return impl_ ? std::string_view(impl_->cache_key) : std::string_view{};
}

std::string_view NativeProgram::fallback_reason() const noexcept {
    return impl_ ? std::string_view(impl_->fallback_reason) : std::string_view{};
}

std::string_view NativeProgram::generated_telos_ir() const noexcept {
    return impl_ ? std::string_view(impl_->generated_telos_ir) : std::string_view{};
}

ExecResult NativeProgram::run(EvalFrame& frame,
                              HostContext& host,
                              ExecLimits limits,
                              const AsyncScheduler* scheduler) const noexcept {
    if (!impl_) [[unlikely]] {
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = ErrorCode::InvalidNodeId;
        return res;
    }

    if (impl_->backend == NativeBackend::BytecodeFallback ||
        !impl_->shared_lib || !impl_->shared_lib->entry_fn) {
        if (!impl_->fallback_prog) [[unlikely]] {
            ExecResult res;
            res.signal = ExecSignal::Error;
            res.error = ErrorCode::MissingHandler;
            return res;
        }
        return BytecodeVM::run(*impl_->fallback_prog, frame, host, limits, scheduler);
    }

    const bool has_host_calls =
        !impl_->host_expr_calls.empty() || !impl_->host_stmt_calls.empty();

    alignas(ExecContext) uint8_t exec_ctx_storage[sizeof(ExecContext)];
    ExecContext* exec_ctx_ptr = nullptr;
    if (has_host_calls) {
        exec_ctx_ptr = new (exec_ctx_storage) ExecContext(
            *impl_->engine, *impl_->module, &impl_->module, frame, host, limits, scheduler);
    }

    alignas(Value) uint8_t out_buf[sizeof(Value)];
    out_buf[16] = 0; // ValueTag::Null
    native_detail::NativeRuntimeCtx rt;
    rt.prog = impl_.get();
    rt.exec_ctx = exec_ctx_ptr;
    rt.frame = &frame;
    rt.out_val_ptr = out_buf;

    const int32_t raw_sig = impl_->shared_lib->entry_fn(
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&rt)),
        native_detail::TelosMutSliceU8{out_buf, static_cast<int64_t>(sizeof(Value))},
        static_cast<int64_t>(limits.max_steps),
        static_cast<int64_t>(limits.max_loop_iterations),
        &native_detail::dendron_native_host_expr_cb,
        &native_detail::dendron_native_host_stmt_cb,
        &native_detail::dendron_native_value_op_cb);

    ExecResult res;
    res.steps_executed = rt.steps_executed + (exec_ctx_ptr ? exec_ctx_ptr->steps_executed() : 0u);
    if (exec_ctx_ptr) {
        exec_ctx_ptr->~ExecContext();
    }

    const auto sig = (raw_sig >= 0 && raw_sig <= 4)
                         ? static_cast<ExecSignal>(raw_sig)
                         : ExecSignal::Error;
    if (sig == ExecSignal::Error || rt.error != ErrorCode::Ok) [[unlikely]] {
        res.signal = ExecSignal::Error;
        res.error = (rt.error != ErrorCode::Ok) ? rt.error : ErrorCode::DomainValidationFailed;
        res.error_node = rt.error_node;
        return res;
    }

    if (impl_->root_category == NodeCategory::Expr) {
        res.signal = ExecSignal::Continue;
        res.value = native_detail::extract_owning_value(out_buf);
        return res;
    }

    res.signal = sig;
    if (sig == ExecSignal::Return) {
        res.value = native_detail::extract_owning_value(out_buf);
    }
    return res;
}

} // namespace dendron
