#include "dendron/lens_lite3.hpp"

#include "dendron/codec_lite3.hpp"
#include "dendron/dialects.hpp"
#include "dendron/pass.hpp"
#ifdef DENDRON_LENS_HAS_NATIVE
#include "dendron/native.hpp"
#endif

#include "exception.hpp"
#include "node.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron {

namespace {

using lite3cpp::Buffer;
using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

inline constexpr uint32_t kMaxCopyDepth = 32;
inline constexpr uint32_t kMaxCopyEntries = 65536;
inline constexpr size_t kRenameStackBufSize = 256;

inline constexpr uint32_t kHashPath = djb2_hash("path");
inline constexpr uint32_t kHashKey = djb2_hash("key");
inline constexpr uint32_t kHashSrc = djb2_hash("src");
inline constexpr uint32_t kHashDst = djb2_hash("dst");
inline constexpr uint32_t kHashKeys = djb2_hash("keys");
inline constexpr uint32_t kHashFrom = djb2_hash("from");
inline constexpr uint32_t kHashTo = djb2_hash("to");

// ============================================================================
// BufferView Validation & Zero-Allocation Dotted Path Resolution
// ============================================================================

inline bool is_valid_object_view(BufferView view) noexcept {
    if (view.empty() || view.size() < lite3cpp::config::node_size) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const lite3cpp::PackedNodeLayout*>(view.data());
    return lite3cpp::NodeView(root_packed).type() == Type::Object;
}

inline bool view_overlaps_buffer(BufferView view, const Buffer& buf) noexcept {
    if (view.empty() || view.data() == nullptr || buf.is_view()) {
        return false;
    }
    const uint8_t* bptr = buf.data();
    const size_t blen = std::max(buf.size(), buf.capacity());
    if (bptr == nullptr || blen == 0) {
        return false;
    }
    const std::uintptr_t v_lo = reinterpret_cast<std::uintptr_t>(view.data());
    const std::uintptr_t v_hi = v_lo + view.size();
    const std::uintptr_t b_lo = reinterpret_cast<std::uintptr_t>(bptr);
    const std::uintptr_t b_hi = b_lo + blen;
    return v_lo < b_hi && b_lo < v_hi;
}

struct ResolvedPath {
    size_t parent_ofs = 0;
    std::string_view leaf_key;
    bool valid = false;
};

/// Resolves a dotted path like "a.b.c" on `view` starting at root offset 0.
/// Uses only std::string_view slicing — zero heap allocations.
inline ResolvedPath resolve_dotted_path(BufferView view, std::string_view path) noexcept {
    if (path.empty() || !is_valid_object_view(view)) {
        return {};
    }

    size_t cur_ofs = 0;
    std::string_view rem = path;
    while (true) {
        const size_t dot = rem.find('.');
        if (dot == std::string_view::npos) {
            if (rem.empty()) {
                return {};
            }
            return ResolvedPath{cur_ofs, rem, true};
        }
        const std::string_view seg = rem.substr(0, dot);
        if (seg.empty()) {
            return {};
        }
        const auto next_ofs = view.try_get_obj(cur_ofs, HashedKey(seg));
        if (!next_ofs.has_value()) {
            return {};
        }
        cur_ofs = *next_ofs;
        rem.remove_prefix(dot + 1);
    }
}

inline std::string_view path_leaf_segment(std::string_view path) noexcept {
    const size_t dot = path.rfind('.');
    if (dot == std::string_view::npos) {
        return path;
    }
    return path.substr(dot + 1);
}

struct FastKeySlot {
    char bytes[32]{};
    uint8_t len = 0;
    bool has_dot = false;
    uint32_t hash = 0;
};

/// Content-verified, ABA-free thread-local cache eliminating per-record djb2 hashing
/// and '.' scanning for repeated single-segment paths (up to 32 bytes).
inline bool try_fast_simple_key(std::string_view path, HashedKey& out_hk) noexcept {
    if (path.empty() || path.size() > 32) {
        return false;
    }
    thread_local std::array<FastKeySlot, 32> cache{};
    const size_t idx =
        (static_cast<size_t>(static_cast<unsigned char>(path.front())) * 31u ^
         static_cast<size_t>(static_cast<unsigned char>(path.back())) * 17u ^
         path.size()) &
        31u;
    FastKeySlot& slot = cache[idx];
    if (slot.len == path.size() && std::memcmp(slot.bytes, path.data(), path.size()) == 0) {
        if (slot.has_dot) return false;
        out_hk = HashedKey(path, slot.hash);
        return true;
    }
    const bool has_dot = (path.find('.') != std::string_view::npos);
    std::memcpy(slot.bytes, path.data(), path.size());
    slot.len = static_cast<uint8_t>(path.size());
    slot.has_dot = has_dot;
    if (has_dot) {
        slot.hash = 0;
        return false;
    }
    const HashedKey hk(path);
    slot.hash = hk.hash;
    out_hk = hk;
    return true;
}

inline Value read_value_from_view(BufferView view,
                                  size_t obj_ofs,
                                  const HashedKey& hk) noexcept {
    const lite3cpp::ViewValue vv = view.try_get_value(obj_ofs, hk);
    switch (vv.type) {
        case Type::Null:
            return Value::null();
        case Type::Bool:
            return Value::from_bool(vv.scalar.b);
        case Type::Int64:
            return Value::from_i64(vv.scalar.i64);
        case Type::Float64:
            return Value::from_f64(vv.scalar.f64);
        case Type::String:
            return Value::from_string_view(vv.str);
        case Type::Bytes:
            return Value::from_bytes_view(BytesView{
                reinterpret_cast<const uint8_t*>(vv.bytes.data()),
                vv.bytes.size(),
            });
        default:
            return Value::null();
    }
}

// ============================================================================
// Writing dendron::Value -> lite3cpp::Buffer
// ============================================================================

ErrorCode write_value_to_obj(Buffer& out,
                             size_t obj_ofs,
                             const HashedKey& hk,
                             const Value& val,
                             uint32_t depth,
                             uint32_t& remaining_ops);

ErrorCode append_value_to_arr(Buffer& out,
                              size_t arr_ofs,
                              const Value& val,
                              uint32_t depth,
                              uint32_t& remaining_ops) {
    if (depth > kMaxCopyDepth) {
        return ErrorCode::DepthLimitExceeded;
    }
    if (remaining_ops == 0) {
        return ErrorCode::ExecStepLimitExceeded;
    }
    --remaining_ops;

    switch (val.tag()) {
        case ValueTag::Null:
            out.arr_append_null(arr_ofs);
            return ErrorCode::Ok;
        case ValueTag::Bool:
            out.arr_append_bool(arr_ofs, val.as_bool());
            return ErrorCode::Ok;
        case ValueTag::Int64:
            out.arr_append_i64(arr_ofs, val.as_i64());
            return ErrorCode::Ok;
        case ValueTag::Float64:
            out.arr_append_f64(arr_ofs, val.as_f64());
            return ErrorCode::Ok;
        case ValueTag::StringView:
        case ValueTag::OwnedString:
            out.arr_append_str(arr_ofs, val.as_string_view());
            return ErrorCode::Ok;
        case ValueTag::BytesView:
        case ValueTag::OwnedBytes: {
            const BytesView bv = val.as_bytes_view();
            out.arr_append_bytes(
                arr_ofs,
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(bv.data), bv.size));
            return ErrorCode::Ok;
        }
        case ValueTag::List: {
            if (depth >= kMaxCopyDepth) {
                return ErrorCode::DepthLimitExceeded;
            }
            const size_t child_arr = out.arr_append_arr(arr_ofs);
            if (const auto& list = val.as_list()) {
                for (const Value& elem : *list) {
                    const ErrorCode ec =
                        append_value_to_arr(out, child_arr, elem, depth + 1, remaining_ops);
                    if (ec != ErrorCode::Ok) {
                        return ec;
                    }
                }
            }
            return ErrorCode::Ok;
        }
        case ValueTag::Map: {
            if (depth >= kMaxCopyDepth) {
                return ErrorCode::DepthLimitExceeded;
            }
            const size_t child_obj = out.arr_append_obj(arr_ofs);
            if (const auto& map = val.as_map()) {
                for (const auto& [k, v] : *map) {
                    const ErrorCode ec =
                        write_value_to_obj(out, child_obj, HashedKey(k), v, depth + 1, remaining_ops);
                    if (ec != ErrorCode::Ok) {
                        return ec;
                    }
                }
            }
            return ErrorCode::Ok;
        }
        case ValueTag::Opaque:
            return ErrorCode::TypeMismatch;
    }
    return ErrorCode::TypeMismatch;
}

ErrorCode write_value_to_obj(Buffer& out,
                             size_t obj_ofs,
                             const HashedKey& hk,
                             const Value& val,
                             uint32_t depth,
                             uint32_t& remaining_ops) {
    if (depth > kMaxCopyDepth) {
        return ErrorCode::DepthLimitExceeded;
    }
    if (remaining_ops == 0) {
        return ErrorCode::ExecStepLimitExceeded;
    }
    --remaining_ops;

    switch (val.tag()) {
        case ValueTag::Null:
            out.set_null(obj_ofs, hk);
            return ErrorCode::Ok;
        case ValueTag::Bool:
            out.set_bool(obj_ofs, hk, val.as_bool());
            return ErrorCode::Ok;
        case ValueTag::Int64:
            out.set_i64(obj_ofs, hk, val.as_i64());
            return ErrorCode::Ok;
        case ValueTag::Float64:
            out.set_f64(obj_ofs, hk, val.as_f64());
            return ErrorCode::Ok;
        case ValueTag::StringView:
        case ValueTag::OwnedString:
            out.set_str(obj_ofs, hk, val.as_string_view());
            return ErrorCode::Ok;
        case ValueTag::BytesView:
        case ValueTag::OwnedBytes: {
            const BytesView bv = val.as_bytes_view();
            out.set_bytes(
                obj_ofs, hk,
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(bv.data), bv.size));
            return ErrorCode::Ok;
        }
        case ValueTag::List: {
            if (depth >= kMaxCopyDepth) {
                return ErrorCode::DepthLimitExceeded;
            }
            const size_t child_arr = out.set_arr(obj_ofs, hk);
            if (const auto& list = val.as_list()) {
                for (const Value& elem : *list) {
                    const ErrorCode ec =
                        append_value_to_arr(out, child_arr, elem, depth + 1, remaining_ops);
                    if (ec != ErrorCode::Ok) {
                        return ec;
                    }
                }
            }
            return ErrorCode::Ok;
        }
        case ValueTag::Map: {
            if (depth >= kMaxCopyDepth) {
                return ErrorCode::DepthLimitExceeded;
            }
            const size_t child_obj = out.set_obj(obj_ofs, hk);
            if (const auto& map = val.as_map()) {
                for (const auto& [k, v] : *map) {
                    const ErrorCode ec =
                        write_value_to_obj(out, child_obj, HashedKey(k), v, depth + 1, remaining_ops);
                    if (ec != ErrorCode::Ok) {
                        return ec;
                    }
                }
            }
            return ErrorCode::Ok;
        }
        case ValueTag::Opaque:
            return ErrorCode::TypeMismatch;
    }
    return ErrorCode::TypeMismatch;
}

// ============================================================================
// Recursive BufferView -> Buffer Subtree Copy (Zero-Intermediate-DOM)
// ============================================================================

ErrorCode copy_object_contents(BufferView src,
                               size_t src_ofs,
                               Buffer& dst,
                               size_t dst_ofs,
                               uint32_t depth,
                               uint32_t& remaining_ops);

ErrorCode copy_array_contents(BufferView src,
                              size_t src_ofs,
                              Buffer& dst,
                              size_t dst_ofs,
                              uint32_t depth,
                              uint32_t& remaining_ops) {
    if (depth > kMaxCopyDepth) {
        return ErrorCode::DepthLimitExceeded;
    }
    const uint32_t count = src.arr_size(src_ofs);
    for (uint32_t i = 0; i < count; ++i) {
        if (remaining_ops == 0) {
            return ErrorCode::ExecStepLimitExceeded;
        }
        --remaining_ops;

        const Type t = src.arr_get_type(src_ofs, i);
        switch (t) {
            case Type::Null:
                dst.arr_append_null(dst_ofs);
                break;
            case Type::Bool: {
                const auto v = src.arr_try_get_bool(src_ofs, i);
                if (!v.has_value()) return ErrorCode::WireDecodeError;
                dst.arr_append_bool(dst_ofs, *v);
                break;
            }
            case Type::Int64: {
                const auto v = src.arr_try_get_i64(src_ofs, i);
                if (!v.has_value()) return ErrorCode::WireDecodeError;
                dst.arr_append_i64(dst_ofs, *v);
                break;
            }
            case Type::Float64: {
                const auto v = src.arr_try_get_f64(src_ofs, i);
                if (!v.has_value()) return ErrorCode::WireDecodeError;
                dst.arr_append_f64(dst_ofs, *v);
                break;
            }
            case Type::String: {
                const auto v = src.arr_try_get_str(src_ofs, i);
                if (!v.has_value()) return ErrorCode::WireDecodeError;
                dst.arr_append_str(dst_ofs, *v);
                break;
            }
            case Type::Bytes: {
                const auto v = src.arr_try_get_bytes(src_ofs, i);
                if (!v.has_value()) return ErrorCode::WireDecodeError;
                dst.arr_append_bytes(dst_ofs, *v);
                break;
            }
            case Type::Object: {
                if (depth >= kMaxCopyDepth) return ErrorCode::DepthLimitExceeded;
                const auto sub_ofs = src.arr_try_get_obj(src_ofs, i);
                if (!sub_ofs.has_value()) return ErrorCode::WireDecodeError;
                const size_t dst_sub = dst.arr_append_obj(dst_ofs);
                const ErrorCode ec =
                    copy_object_contents(src, *sub_ofs, dst, dst_sub, depth + 1, remaining_ops);
                if (ec != ErrorCode::Ok) {
                    return ec;
                }
                break;
            }
            case Type::Array: {
                if (depth >= kMaxCopyDepth) return ErrorCode::DepthLimitExceeded;
                const auto sub_ofs = src.arr_try_get_arr(src_ofs, i);
                if (!sub_ofs.has_value()) return ErrorCode::WireDecodeError;
                const size_t dst_sub = dst.arr_append_arr(dst_ofs);
                const ErrorCode ec =
                    copy_array_contents(src, *sub_ofs, dst, dst_sub, depth + 1, remaining_ops);
                if (ec != ErrorCode::Ok) {
                    return ec;
                }
                break;
            }
            default:
                return ErrorCode::WireDecodeError;
        }
    }
    return ErrorCode::Ok;
}

ErrorCode copy_field_from_view(BufferView src,
                               size_t src_obj_ofs,
                               const HashedKey& src_hk,
                               Type src_type,
                               Buffer& dst,
                               size_t dst_obj_ofs,
                               const HashedKey& dst_hk,
                               uint32_t depth,
                               uint32_t& remaining_ops) {
    if (depth > kMaxCopyDepth) {
        return ErrorCode::DepthLimitExceeded;
    }
    if (remaining_ops == 0) {
        return ErrorCode::ExecStepLimitExceeded;
    }
    --remaining_ops;

    switch (src_type) {
        case Type::Null:
            dst.set_null(dst_obj_ofs, dst_hk);
            return ErrorCode::Ok;
        case Type::Bool: {
            const auto v = src.try_get_bool(src_obj_ofs, src_hk);
            if (!v.has_value()) return ErrorCode::WireDecodeError;
            dst.set_bool(dst_obj_ofs, dst_hk, *v);
            return ErrorCode::Ok;
        }
        case Type::Int64: {
            const auto v = src.try_get_i64(src_obj_ofs, src_hk);
            if (!v.has_value()) return ErrorCode::WireDecodeError;
            dst.set_i64(dst_obj_ofs, dst_hk, *v);
            return ErrorCode::Ok;
        }
        case Type::Float64: {
            const auto v = src.try_get_f64(src_obj_ofs, src_hk);
            if (!v.has_value()) return ErrorCode::WireDecodeError;
            dst.set_f64(dst_obj_ofs, dst_hk, *v);
            return ErrorCode::Ok;
        }
        case Type::String: {
            const auto v = src.try_get_str(src_obj_ofs, src_hk);
            if (!v.has_value()) return ErrorCode::WireDecodeError;
            dst.set_str(dst_obj_ofs, dst_hk, *v);
            return ErrorCode::Ok;
        }
        case Type::Bytes: {
            const auto v = src.try_get_bytes(src_obj_ofs, src_hk);
            if (!v.has_value()) return ErrorCode::WireDecodeError;
            dst.set_bytes(dst_obj_ofs, dst_hk, *v);
            return ErrorCode::Ok;
        }
        case Type::Object: {
            if (depth >= kMaxCopyDepth) return ErrorCode::DepthLimitExceeded;
            const auto sub_ofs = src.try_get_obj(src_obj_ofs, src_hk);
            if (!sub_ofs.has_value()) return ErrorCode::WireDecodeError;
            const size_t dst_sub = dst.set_obj(dst_obj_ofs, dst_hk);
            return copy_object_contents(src, *sub_ofs, dst, dst_sub, depth + 1, remaining_ops);
        }
        case Type::Array: {
            if (depth >= kMaxCopyDepth) return ErrorCode::DepthLimitExceeded;
            const auto sub_ofs = src.try_get_arr(src_obj_ofs, src_hk);
            if (!sub_ofs.has_value()) return ErrorCode::WireDecodeError;
            const size_t dst_sub = dst.set_arr(dst_obj_ofs, dst_hk);
            return copy_array_contents(src, *sub_ofs, dst, dst_sub, depth + 1, remaining_ops);
        }
        default:
            return ErrorCode::WireDecodeError;
    }
}

ErrorCode copy_object_contents(BufferView src,
                               size_t src_ofs,
                               Buffer& dst,
                               size_t dst_ofs,
                               uint32_t depth,
                               uint32_t& remaining_ops) {
    if (depth > kMaxCopyDepth) {
        return ErrorCode::DepthLimitExceeded;
    }
    const auto end = src.end(src_ofs);
    for (auto it = src.begin(src_ofs); it != end; ++it) {
        const HashedKey hk(it->key);
        const ErrorCode ec = copy_field_from_view(
            src, src_ofs, hk, it->value_type, dst, dst_ofs, hk, depth, remaining_ops);
        if (ec != ErrorCode::Ok) {
            return ec;
        }
    }
    return ErrorCode::Ok;
}

// ============================================================================
// Validators
// ============================================================================

void validate_copy_all_except(NodeView node, DiagnosticSink& diags) {
    const AttrEntry* keys_attr = node.find_attr_hashed(kHashKeys, "keys");
    if (!keys_attr || !keys_attr->value.is_list()) {
        return;
    }
    const ValueList& list = keys_attr->value.as_list();
    if (!list) {
        return;
    }
    for (const Value& elem : *list) {
        if (elem.type_id() != kTypeString) {
            diags.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::AttrTypeMismatch,
                "lite3.lens.copy_all_except 'keys' entries must all be strings",
                node.id(),
                {},
            });
            return;
        }
    }
}

// ============================================================================
// Op Handlers (all catch exceptions at boundary)
// ============================================================================

Value handle_lens_get(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx) return Value::null();
        const AttrEntry* attr = node.find_attr_hashed(kHashPath, "path");
        if (!attr) return Value::null();
        const std::string_view path = attr->value.as_string_view();
        HashedKey fast_hk;
        if (try_fast_simple_key(path, fast_hk)) [[likely]] {
            if (!is_valid_object_view(lctx->in)) return Value::null();
            return read_value_from_view(lctx->in, 0, fast_hk);
        }
        const ResolvedPath rp = resolve_dotted_path(lctx->in, path);
        if (!rp.valid) return Value::null();
        return read_value_from_view(lctx->in, rp.parent_ofs, HashedKey(rp.leaf_key));
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::null();
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::null();
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::null();
    }
}

Value handle_lens_has(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx) return Value::from_bool(false);
        const AttrEntry* attr = node.find_attr_hashed(kHashPath, "path");
        if (!attr) return Value::from_bool(false);
        const std::string_view path = attr->value.as_string_view();
        HashedKey fast_hk;
        if (try_fast_simple_key(path, fast_hk)) [[likely]] {
            if (!is_valid_object_view(lctx->in)) return Value::from_bool(false);
            return Value::from_bool(lctx->in.get_type_noexcept(0, fast_hk) != Type::Invalid);
        }
        const ResolvedPath rp = resolve_dotted_path(lctx->in, path);
        if (!rp.valid) return Value::from_bool(false);
        const Type t = lctx->in.get_type_noexcept(rp.parent_ofs, HashedKey(rp.leaf_key));
        return Value::from_bool(t != Type::Invalid);
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::from_bool(false);
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::from_bool(false);
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::from_bool(false);
    }
}

Value handle_lens_ctx_get(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || lctx->ctx.empty()) return Value::null();
        const AttrEntry* attr = node.find_attr_hashed(kHashPath, "path");
        if (!attr) return Value::null();
        const std::string_view path = attr->value.as_string_view();
        HashedKey fast_hk;
        if (try_fast_simple_key(path, fast_hk)) [[likely]] {
            if (!is_valid_object_view(lctx->ctx)) return Value::null();
            return read_value_from_view(lctx->ctx, 0, fast_hk);
        }
        const ResolvedPath rp = resolve_dotted_path(lctx->ctx, path);
        if (!rp.valid) return Value::null();
        return read_value_from_view(lctx->ctx, rp.parent_ofs, HashedKey(rp.leaf_key));
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::null();
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::null();
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return Value::null();
    }
}

ExecSignal handle_lens_set(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* key_attr = node.find_attr_hashed(kHashKey, "key");
        if (!key_attr) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        const auto children = node.children();
        if (children.empty()) {
            ctx.set_error(ErrorCode::ArityMismatch, node.id());
            return ExecSignal::Error;
        }
        const Value val = ctx.eval_expr(children[0]);
        if (ctx.has_error()) {
            return ExecSignal::Error;
        }
        const HashedKey hk(key_attr->value.as_string_view());
        uint32_t remaining_ops = kMaxCopyEntries;
        const ErrorCode ec = write_value_to_obj(*lctx->out, 0, hk, val, 0, remaining_ops);
        if (ec != ErrorCode::Ok) {
            ctx.set_error(ec, node.id());
            return ExecSignal::Error;
        }
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_set_if_missing(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* key_attr = node.find_attr_hashed(kHashKey, "key");
        if (!key_attr) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        const HashedKey hk(key_attr->value.as_string_view());
        if (lctx->out->get_type_noexcept(0, hk) != Type::Invalid) {
            return ExecSignal::Continue;
        }
        const auto children = node.children();
        if (children.empty()) {
            ctx.set_error(ErrorCode::ArityMismatch, node.id());
            return ExecSignal::Error;
        }
        const Value val = ctx.eval_expr(children[0]);
        if (ctx.has_error()) {
            return ExecSignal::Error;
        }
        uint32_t remaining_ops = kMaxCopyEntries;
        const ErrorCode ec = write_value_to_obj(*lctx->out, 0, hk, val, 0, remaining_ops);
        if (ec != ErrorCode::Ok) {
            ctx.set_error(ec, node.id());
            return ExecSignal::Error;
        }
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_copy_field(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* src_attr = node.find_attr_hashed(kHashSrc, "src");
        if (!src_attr) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        const std::string_view src_path = src_attr->value.as_string_view();
        const ResolvedPath rp = resolve_dotted_path(lctx->in, src_path);
        if (!rp.valid) {
            return ExecSignal::Continue;
        }
        const HashedKey src_hk(rp.leaf_key);
        const Type src_type = lctx->in.get_type_noexcept(rp.parent_ofs, src_hk);
        if (src_type == Type::Invalid) {
            return ExecSignal::Continue;
        }

        const AttrEntry* dst_attr = node.find_attr_hashed(kHashDst, "dst");
        const std::string_view dst_key =
            (dst_attr != nullptr && !dst_attr->value.as_string_view().empty())
                ? dst_attr->value.as_string_view()
                : path_leaf_segment(src_path);
        const HashedKey dst_hk(dst_key);

        uint32_t remaining_ops = kMaxCopyEntries;
        const ErrorCode ec = copy_field_from_view(
            lctx->in, rp.parent_ofs, src_hk, src_type, *lctx->out, 0, dst_hk, 0, remaining_ops);
        if (ec != ErrorCode::Ok) {
            ctx.set_error(ec, node.id());
            return ExecSignal::Error;
        }
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_copy_all(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        if (!is_valid_object_view(lctx->in)) {
            ctx.set_error(ErrorCode::WireDecodeError, node.id());
            return ExecSignal::Error;
        }
        uint32_t remaining_ops = kMaxCopyEntries;
        const ErrorCode ec = copy_object_contents(lctx->in, 0, *lctx->out, 0, 0, remaining_ops);
        if (ec != ErrorCode::Ok) {
            ctx.set_error(ec, node.id());
            return ExecSignal::Error;
        }
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_copy_all_except(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        if (!is_valid_object_view(lctx->in)) {
            ctx.set_error(ErrorCode::WireDecodeError, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* keys_attr = node.find_attr_hashed(kHashKeys, "keys");
        if (!keys_attr || !keys_attr->value.is_list()) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        const ValueList& excluded = keys_attr->value.as_list();
        uint32_t remaining_ops = kMaxCopyEntries;
        const auto end = lctx->in.end(0);
        for (auto it = lctx->in.begin(0); it != end; ++it) {
            const std::string_view key = it->key;
            bool skip = false;
            if (excluded) {
                for (const Value& ex : *excluded) {
                    if (ex.type_id() == kTypeString && ex.as_string_view() == key) {
                        skip = true;
                        break;
                    }
                }
            }
            if (skip) {
                continue;
            }
            const HashedKey hk(key);
            const ErrorCode ec = copy_field_from_view(
                lctx->in, 0, hk, it->value_type, *lctx->out, 0, hk, 0, remaining_ops);
            if (ec != ErrorCode::Ok) {
                ctx.set_error(ec, node.id());
                return ExecSignal::Error;
            }
        }
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_drop(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* key_attr = node.find_attr_hashed(kHashKey, "key");
        if (!key_attr) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        lctx->out->erase(0, HashedKey(key_attr->value.as_string_view()));
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_rename(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* from_attr = node.find_attr_hashed(kHashFrom, "from");
        const AttrEntry* to_attr = node.find_attr_hashed(kHashTo, "to");
        if (!from_attr || !to_attr) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        const std::string_view from_key = from_attr->value.as_string_view();
        const std::string_view to_key = to_attr->value.as_string_view();
        if (from_key == to_key) {
            return ExecSignal::Continue;
        }

        Buffer& out = *lctx->out;
        const HashedKey from_hk(from_key);
        const Type t = out.get_type_noexcept(0, from_hk);
        if (t == Type::Invalid) {
            return ExecSignal::Continue;
        }
        const HashedKey to_hk(to_key);

        // Copy safely without aliasing `out`'s internal buffer across reallocation.
        switch (t) {
            case Type::Null:
                out.set_null(0, to_hk);
                break;
            case Type::Bool: {
                const auto v = out.try_get_bool(0, from_hk);
                if (!v.has_value()) {
                    ctx.set_error(ErrorCode::WireDecodeError, node.id());
                    return ExecSignal::Error;
                }
                out.set_bool(0, to_hk, *v);
                break;
            }
            case Type::Int64: {
                const auto v = out.try_get_i64(0, from_hk);
                if (!v.has_value()) {
                    ctx.set_error(ErrorCode::WireDecodeError, node.id());
                    return ExecSignal::Error;
                }
                out.set_i64(0, to_hk, *v);
                break;
            }
            case Type::Float64: {
                const auto v = out.try_get_f64(0, from_hk);
                if (!v.has_value()) {
                    ctx.set_error(ErrorCode::WireDecodeError, node.id());
                    return ExecSignal::Error;
                }
                out.set_f64(0, to_hk, *v);
                break;
            }
            case Type::String: {
                const auto v = out.try_get_str(0, from_hk);
                if (!v.has_value()) {
                    ctx.set_error(ErrorCode::WireDecodeError, node.id());
                    return ExecSignal::Error;
                }
                if (v->size() <= kRenameStackBufSize) {
                    char stack_buf[kRenameStackBufSize];
                    if (!v->empty()) {
                        std::memcpy(stack_buf, v->data(), v->size());
                    }
                    out.set_str(0, to_hk, std::string_view(stack_buf, v->size()));
                } else {
                    std::string tmp(*v);
                    out.set_str(0, to_hk, tmp);
                }
                break;
            }
            case Type::Bytes: {
                const auto v = out.try_get_bytes(0, from_hk);
                if (!v.has_value()) {
                    ctx.set_error(ErrorCode::WireDecodeError, node.id());
                    return ExecSignal::Error;
                }
                if (v->size() <= kRenameStackBufSize) {
                    std::byte stack_buf[kRenameStackBufSize];
                    if (!v->empty()) {
                        std::memcpy(stack_buf, v->data(), v->size());
                    }
                    out.set_bytes(0, to_hk, std::span<const std::byte>(stack_buf, v->size()));
                } else {
                    std::vector<std::byte> tmp(v->begin(), v->end());
                    out.set_bytes(0, to_hk, std::span<const std::byte>(tmp.data(), tmp.size()));
                }
                break;
            }
            case Type::Object:
            case Type::Array: {
                Buffer tmp;
                tmp.init_object();
                uint32_t remaining_ops = kMaxCopyEntries;
                ErrorCode ec =
                    copy_field_from_view(out.view(), 0, from_hk, t, tmp, 0, to_hk, 0, remaining_ops);
                if (ec != ErrorCode::Ok) {
                    ctx.set_error(ec, node.id());
                    return ExecSignal::Error;
                }
                remaining_ops = kMaxCopyEntries;
                ec = copy_field_from_view(tmp.view(), 0, to_hk, t, out, 0, to_hk, 0, remaining_ops);
                if (ec != ErrorCode::Ok) {
                    ctx.set_error(ec, node.id());
                    return ExecSignal::Error;
                }
                break;
            }
            default:
                ctx.set_error(ErrorCode::WireDecodeError, node.id());
                return ExecSignal::Error;
        }

        out.erase(0, from_hk);
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

ExecSignal handle_lens_mask(ExecContext& ctx, NodeView node) {
    try {
        auto* lctx = ctx.host().get<LensContext>(kLensContextHostSlot);
        if (!lctx || !lctx->out) {
            ctx.set_error(ErrorCode::MissingHandler, node.id());
            return ExecSignal::Error;
        }
        const AttrEntry* key_attr = node.find_attr_hashed(kHashKey, "key");
        if (!key_attr) {
            ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
            return ExecSignal::Error;
        }
        const HashedKey hk(key_attr->value.as_string_view());
        if (lctx->out->get_type_noexcept(0, hk) == Type::Invalid) {
            // Never fabricate missing fields.
            return ExecSignal::Continue;
        }
        const auto children = node.children();
        if (children.empty()) {
            ctx.set_error(ErrorCode::ArityMismatch, node.id());
            return ExecSignal::Error;
        }
        const Value replacement = ctx.eval_expr(children[0]);
        if (ctx.has_error()) {
            return ExecSignal::Error;
        }
        uint32_t remaining_ops = kMaxCopyEntries;
        const ErrorCode ec = write_value_to_obj(*lctx->out, 0, hk, replacement, 0, remaining_ops);
        if (ec != ErrorCode::Ok) {
            ctx.set_error(ec, node.id());
            return ExecSignal::Error;
        }
        return ExecSignal::Continue;
    } catch (const lite3cpp::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (const std::exception&) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    } catch (...) {
        ctx.set_error(ErrorCode::WireDecodeError, node.id());
        return ExecSignal::Error;
    }
}

}  // namespace

// ============================================================================
// Public Registration & Binding API
// ============================================================================

void register_lite3_lens_dialect(SchemaRegistry& reg) {
    auto d = reg.dialect("lite3.lens", 1);

    d.op("lite3.lens.get", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeAny)
        .description("Zero-copy read from input buffer along dotted path");

    d.op("lite3.lens.has", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeBool)
        .description("True iff dotted path exists in input buffer");

    d.op("lite3.lens.ctx_get", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeAny)
        .description("Zero-copy read from optional context buffer along dotted path");

    d.op("lite3.lens.set", NodeCategory::Stmt)
        .attr("key", kTypeString, true)
        .child("value", NodeCategory::Expr, kTypeAny)
        .returns(kTypeStmt)
        .description("Evaluate value and write into output buffer at key");

    d.op("lite3.lens.set_if_missing", NodeCategory::Stmt)
        .attr("key", kTypeString, true)
        .child("value", NodeCategory::Expr, kTypeAny)
        .returns(kTypeStmt)
        .description("Write value into output buffer at key only if key is absent");

    d.op("lite3.lens.copy_field", NodeCategory::Stmt)
        .attr("src", kTypeString, true)
        .attr("dst", kTypeString, false)
        .returns(kTypeStmt)
        .description("Copy field or nested subtree from input dotted path to output key");

    d.op("lite3.lens.copy_all", NodeCategory::Stmt)
        .returns(kTypeStmt)
        .description("Copy all top-level fields from input buffer into output buffer");

    d.op("lite3.lens.copy_all_except", NodeCategory::Stmt)
        .attr("keys", kTypeList, true)
        .validator(&validate_copy_all_except)
        .returns(kTypeStmt)
        .description("Copy all top-level fields from input buffer except listed keys");

    d.op("lite3.lens.drop", NodeCategory::Stmt)
        .attr("key", kTypeString, true)
        .returns(kTypeStmt)
        .description("Erase key from output buffer");

    d.op("lite3.lens.rename", NodeCategory::Stmt)
        .attr("from", kTypeString, true)
        .attr("to", kTypeString, true)
        .returns(kTypeStmt)
        .description("Rename key in output buffer");

    d.op("lite3.lens.mask", NodeCategory::Stmt)
        .attr("key", kTypeString, true)
        .child("replacement", NodeCategory::Expr, kTypeAny)
        .returns(kTypeStmt)
        .description("Overwrite existing key in output buffer with replacement value");
}

void bind_lite3_lens_handlers(ExecutionEngine& engine, const Schema& schema) {
    register_core_handlers(engine, schema);

    auto bind_e = [&](std::string_view name, ExprHandler fn) {
        if (auto id = schema.find_op(name)) {
            engine.bind_expr(*id, fn);
        }
    };
    auto bind_s = [&](std::string_view name, StmtHandler fn) {
        if (auto id = schema.find_op(name)) {
            engine.bind_stmt(*id, fn);
        }
    };

    bind_e("lite3.lens.get", &handle_lens_get);
    bind_e("lite3.lens.has", &handle_lens_has);
    bind_e("lite3.lens.ctx_get", &handle_lens_ctx_get);

    bind_s("lite3.lens.set", &handle_lens_set);
    bind_s("lite3.lens.set_if_missing", &handle_lens_set_if_missing);
    bind_s("lite3.lens.copy_field", &handle_lens_copy_field);
    bind_s("lite3.lens.copy_all", &handle_lens_copy_all);
    bind_s("lite3.lens.copy_all_except", &handle_lens_copy_all_except);
    bind_s("lite3.lens.drop", &handle_lens_drop);
    bind_s("lite3.lens.rename", &handle_lens_rename);
    bind_s("lite3.lens.mask", &handle_lens_mask);
}

std::shared_ptr<const Schema> default_lens_schema() {
    static const std::shared_ptr<const Schema> kSchema = []() {
        SchemaRegistry reg;
        register_all_core_dialects(reg);
        register_lite3_lens_dialect(reg);
        auto res = reg.freeze();
        assert(res.ok());
        return std::move(res.value());
    }();
    return kSchema;
}

// ============================================================================
// CompiledLens
// ============================================================================

CompiledLens::~CompiledLens() = default;

Result<std::shared_ptr<const CompiledLens>> CompiledLens::compile(
    const AstModule& raw_ast,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits) {
    return compile(raw_ast, std::move(schema), limits, nullptr);
}

Result<std::shared_ptr<const CompiledLens>> CompiledLens::compile(
    const AstModule& raw_ast,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits,
    NativeCompiler* native_compiler) {
    try {
        if (!schema) {
            schema = default_lens_schema();
        }

        PassManager pm;
        pm.add_transform(&constant_fold);
        pm.add_transform(&normalize_in_sets);
        pm.enable_bind_locals(true);
        auto mod_res = pm.run(raw_ast, *schema);
        if (!mod_res.ok()) {
            return Result<std::shared_ptr<const CompiledLens>>::failure(mod_res.diagnostics());
        }
        auto mod = std::move(mod_res.value());

        if (mod->roots.empty()) {
            return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "Lens AST module has no root node",
                kInvalidNode,
                {},
            });
        }

        auto engine = std::make_shared<ExecutionEngine>(*schema);
        bind_lite3_lens_handlers(*engine, *schema);

        auto prog_res = compile_bytecode(mod, mod->roots[0], *schema, *engine);
        if (!prog_res.ok()) {
            return Result<std::shared_ptr<const CompiledLens>>::failure(prog_res.diagnostics());
        }

        std::shared_ptr<AsyncNativeHandle> native_handle;
#ifdef DENDRON_LENS_HAS_NATIVE
        if (native_compiler != nullptr) {
            auto nh_res = native_compiler->compile_async(mod, mod->roots[0], *schema, *engine);
            if (nh_res.ok()) {
                native_handle = std::move(nh_res.value());
            }
        }
#else
        (void)native_compiler;
#endif

        std::shared_ptr<const CompiledLens> lens(new CompiledLens(
            std::move(schema),
            std::move(engine),
            std::move(mod),
            std::move(prog_res.value()),
            std::move(native_handle),
            limits));
        return Result<std::shared_ptr<const CompiledLens>>::success(std::move(lens));
    } catch (const lite3cpp::exception& e) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, e.what(), kInvalidNode, {}});
    } catch (const std::exception& e) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, e.what(), kInvalidNode, {}});
    } catch (...) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, "Unknown exception compiling lens",
            kInvalidNode, {}});
    }
}

Result<std::shared_ptr<const CompiledLens>> CompiledLens::compile_json(
    std::string_view json,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits) {
    return compile_json(json, std::move(schema), limits, nullptr);
}

Result<std::shared_ptr<const CompiledLens>> CompiledLens::compile_json(
    std::string_view json,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits,
    NativeCompiler* native_compiler) {
    try {
        if (!schema) {
            schema = default_lens_schema();
        }
        auto dec = decode_json(json, *schema);
        if (!dec.ok()) {
            return Result<std::shared_ptr<const CompiledLens>>::failure(dec.diagnostics());
        }
        return compile(dec.value(), std::move(schema), limits, native_compiler);
    } catch (const lite3cpp::exception& e) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, e.what(), kInvalidNode, {}});
    } catch (const std::exception& e) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, e.what(), kInvalidNode, {}});
    } catch (...) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, "Unknown exception decoding lens JSON",
            kInvalidNode, {}});
    }
}

Result<std::shared_ptr<const CompiledLens>> CompiledLens::compile_lite3(
    const lite3cpp::Buffer& buf,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits) {
    return compile_lite3(buf, std::move(schema), limits, nullptr);
}

Result<std::shared_ptr<const CompiledLens>> CompiledLens::compile_lite3(
    const lite3cpp::Buffer& buf,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits,
    NativeCompiler* native_compiler) {
    try {
        if (!schema) {
            schema = default_lens_schema();
        }
        auto dec = decode_lite3(buf, *schema);
        if (!dec.ok()) {
            return Result<std::shared_ptr<const CompiledLens>>::failure(dec.diagnostics());
        }
        return compile(dec.value(), std::move(schema), limits, native_compiler);
    } catch (const lite3cpp::exception& e) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, e.what(), kInvalidNode, {}});
    } catch (const std::exception& e) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, e.what(), kInvalidNode, {}});
    } catch (...) {
        return Result<std::shared_ptr<const CompiledLens>>::failure(Diagnostic{
            Severity::Error, ErrorCode::WireDecodeError, "Unknown exception decoding lens Lite3",
            kInvalidNode, {}});
    }
}

ExecResult CompiledLens::apply(lite3cpp::BufferView in,
                               lite3cpp::Buffer& out,
                               EvalFrame& frame,
                               lite3cpp::BufferView ctx) const noexcept {
    ExecResult err;
    err.signal = ExecSignal::Error;
    err.error = ErrorCode::WireDecodeError;

    try {
        if (view_overlaps_buffer(in, out) || view_overlaps_buffer(ctx, out)) {
            err.error = ErrorCode::DomainValidationFailed;
            return err;
        }
        if (!program_) {
            out.clear();
            err.error = ErrorCode::MissingHandler;
            return err;
        }
        if (!is_valid_object_view(in)) {
            out.clear();
            return err;
        }
        if (!ctx.empty() && !is_valid_object_view(ctx)) {
            out.clear();
            return err;
        }

        out.clear();
        out.init_object();

        LensContext lens_ctx{in, &out, ctx};
        HostContext host;
        host.set(kLensContextHostSlot, &lens_ctx);

#ifdef DENDRON_LENS_HAS_NATIVE
        ExecResult res = native_handle_
                             ? native_handle_->run(frame, host, limits_)
                             : BytecodeVM::run(*program_, frame, host, limits_);
#else
        ExecResult res = BytecodeVM::run(*program_, frame, host, limits_);
#endif
        if (!res.ok()) {
            out.clear();
        }
        return res;
    } catch (const lite3cpp::exception&) {
        out.clear();
        return err;
    } catch (const std::exception&) {
        out.clear();
        return err;
    } catch (...) {
        out.clear();
        return err;
    }
}

ExecResult CompiledLens::apply(lite3cpp::BufferView in,
                               lite3cpp::Buffer& out,
                               lite3cpp::BufferView ctx) const noexcept {
    EvalFrame frame;
    return apply(in, out, frame, ctx);
}

ExecResult CompiledLens::apply(const lite3cpp::Buffer& in,
                               lite3cpp::Buffer& out,
                               const lite3cpp::Buffer* ctx) const noexcept {
    return apply(in.view(), out, ctx ? ctx->view() : lite3cpp::BufferView{});
}

}  // namespace dendron
