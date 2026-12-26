#pragma once

#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/engine.hpp"
#include "dendron/native.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace dendron::native_detail {

inline constexpr uint32_t kDendronNativeAbiVersion = 2u;

// Matches Telos's C ABI struct telos_mut_slice_u8 exactly.
struct TelosMutSliceU8 {
    uint8_t* ptr = nullptr;
    int64_t len = 0;
};

static_assert(sizeof(TelosMutSliceU8) == 16, "TelosMutSliceU8 must be 16 bytes");
static_assert(sizeof(Value) == 24, "dendron::Value must be 24 bytes");

// Operation codes for DendronValueOpCb.
enum class NativeValueOp : int32_t {
    LoadConst = 0,      // a=const_idx, out_ofs=scratch dst -> 0 ok / 4 err
    ArithAdd = 1,       // a=lhs_ofs, b=rhs_ofs, out_ofs=dst -> 0 ok / 4 err
    ArithSub = 2,       // a=lhs_ofs, b=rhs_ofs, out_ofs=dst -> 0 ok / 4 err
    ArithMul = 3,       // a=lhs_ofs, b=rhs_ofs, out_ofs=dst -> 0 ok / 4 err
    ArithDiv = 4,       // a=lhs_ofs, b=rhs_ofs, out_ofs=dst -> 0 ok / 4 err
    ArithNeg = 5,       // a=op_ofs, out_ofs=dst -> 0 ok / 4 err
    CheckedMulI64 = 6,  // a=lhs_i64, b=rhs_i64, out_ofs=dst (writes raw 8B i64) -> 0 ok / 4 err
    CmpEq = 10,         // a=lhs_ofs, b=rhs_ofs -> 0 false / 1 true
    CmpNeq = 11,
    CmpLt = 12,
    CmpLte = 13,
    CmpGt = 14,
    CmpGte = 15,
    CmpEqConst = 16,    // a=lhs_ofs, b=const_idx -> 0 false / 1 true
    CmpNeqConst = 17,
    CmpLtConst = 18,
    CmpLteConst = 19,
    CmpGtConst = 20,
    CmpGteConst = 21,
    Prefix = 22,        // a=str_ofs, b=pfx_ofs -> 0 false / 1 true / -1 err
    PrefixConst = 23,   // a=str_ofs, b=const_idx -> 0 false / 1 true / -1 err
    InConstSet = 24,    // a=lhs_ofs, b=const_idx -> 0 false / 1 true
    InList = 25,        // a=lhs_ofs, b=list_ofs -> 0 false / 1 true / -1 err
    Between = 26,       // a=val_ofs, b=lo_ofs, out_ofs=hi_ofs -> 0 false / 1 true
    ListLen = 27,       // a=list_ofs -> len (>= 0) or -1 err
    ListGet = 28,       // a=list_ofs, b=elem_idx, out_ofs=dst -> 0 ok / 4 err
    CopyToOut = 29,     // a=src_ofs -> copies scratch[a..a+24] into rt->out_val_ptr -> 0 ok / 4 err
    StoreFrameI64 = 30, // a=slot_idx, b=val_i64 -> 0 ok
    StoreFrameF64 = 31, // a=slot_idx, b=f64_bits -> 0 ok
    StoreFrameBool = 32,// a=slot_idx, b=0|1 -> 0 ok
    StoreFrameBoxed = 33,// a=slot_idx, b=src_ofs -> 0 ok / 4 err
    LoadFrameBoxed = 34,// a=slot_idx, out_ofs=dst -> 0 ok / 4 err
    SetError = 35,      // a=ErrorCode, b=NodeId -> 4 (Error)
    BoolFromBoxed = 36, // a=src_ofs -> 0 false / 1 true / -1 err (TypeMismatch)
    HostExprBool = 37,  // a=host_expr_idx -> eval host expr & require Bool -> 0 / 1 / -1 err
    HostCmpEqConst = 38,// a=host_expr_idx, b=const_idx -> eval & cmp -> 0 / 1 / -1 err
    HostCmpNeqConst = 39,
    HostCmpLtConst = 40,
    HostCmpLteConst = 41,
    HostCmpGtConst = 42,
    HostCmpGteConst = 43,
    HostPrefixConst = 44,// a=host_expr_idx, b=const_idx -> eval & starts_with -> 0 / 1 / -1 err
    HostInConstSet = 45, // a=host_expr_idx, b=const_idx -> eval & probe_const_set -> 0 / 1 / -1 err
};

extern "C" {

using DendronNativeAbiVersionFn = uint32_t (*)();

using DendronHostExprCb = int32_t (*)(
    uint64_t rt_ctx, int32_t call_idx, int64_t out_ofs, TelosMutSliceU8 scratch);

using DendronHostStmtCb = int32_t (*)(
    uint64_t rt_ctx, int32_t call_idx, TelosMutSliceU8 out_val);

using DendronValueOpCb = int64_t (*)(
    uint64_t rt_ctx, int32_t op_code, int64_t a_arg, int64_t b_arg, int64_t out_ofs,
    TelosMutSliceU8 scratch);

using DendronNativeEntryFn = int32_t (*)(
    uint64_t rt_ctx,
    TelosMutSliceU8 out_val,
    int64_t max_steps,
    int64_t max_loop_iters,
    DendronHostExprCb host_expr_cb,
    DendronHostStmtCb host_stmt_cb,
    DendronValueOpCb value_op_cb);

int32_t dendron_native_host_expr_cb(
    uint64_t rt_ctx, int32_t call_idx, int64_t out_ofs, TelosMutSliceU8 scratch) noexcept;

int32_t dendron_native_host_stmt_cb(
    uint64_t rt_ctx, int32_t call_idx, TelosMutSliceU8 out_val) noexcept;

int64_t dendron_native_value_op_cb(
    uint64_t rt_ctx, int32_t op_code, int64_t a_arg, int64_t b_arg, int64_t out_ofs,
    TelosMutSliceU8 scratch) noexcept;

} // extern "C"

struct LoweredProgramData {
    std::string telos_ir;
    NodeCategory root_category = NodeCategory::Stmt;
    std::vector<Value> constants;
    std::vector<HostExprCall> host_expr_calls;
    std::vector<HostStmtCall> host_stmt_calls;
    int64_t num_scratch_slots = 1;
};

struct LoadedSharedLib {
    void* dl_handle = nullptr;
    DendronNativeEntryFn entry_fn = nullptr;
    std::string so_path;

    ~LoadedSharedLib();
};

struct NativeProgramImpl {
    NativeBackend backend = NativeBackend::BytecodeFallback;
    std::string cache_key;
    std::string fallback_reason;
    std::string generated_telos_ir;

    // NativeSo state:
    std::shared_ptr<const AstModule> module;
    const ExecutionEngine* engine = nullptr;
    NodeCategory root_category = NodeCategory::Stmt;
    std::vector<Value> constants;
    std::vector<HostExprCall> host_expr_calls;
    std::vector<HostStmtCall> host_stmt_calls;
    std::shared_ptr<LoadedSharedLib> shared_lib;

    // BytecodeFallback state:
    std::shared_ptr<const BytecodeProgram> fallback_prog;
};

struct NativeRuntimeCtx {
    static constexpr size_t kInlinePinned = 16;

    const NativeProgramImpl* prog = nullptr;
    ExecContext* exec_ctx = nullptr;
    EvalFrame* frame = nullptr;
    uint8_t* out_val_ptr = nullptr;
    ErrorCode error = ErrorCode::Ok;
    NodeId error_node = kInvalidNode;
    uint32_t steps_executed = 0;

    alignas(Value) uint8_t inline_pinned_storage_[sizeof(Value) * kInlinePinned];
    size_t inline_pinned_count_ = 0;
    std::vector<Value> overflow_pinned_;

    ~NativeRuntimeCtx() noexcept {
        auto* slots = reinterpret_cast<Value*>(inline_pinned_storage_);
        for (size_t i = 0; i < inline_pinned_count_; ++i) {
            slots[i].~Value();
        }
    }

    const Value& pin_managed(Value v) {
        if (inline_pinned_count_ < kInlinePinned) [[likely]] {
            auto* slots = reinterpret_cast<Value*>(inline_pinned_storage_);
            return *new (&slots[inline_pinned_count_++]) Value(std::move(v));
        }
        overflow_pinned_.push_back(std::move(v));
        return overflow_pinned_.back();
    }
};

Result<LoweredProgramData> lower_ast_to_telos(
    const AstModule& mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine,
    const DialectTelosLowerer* dialect_lowerer = nullptr);

} // namespace dendron::native_detail
