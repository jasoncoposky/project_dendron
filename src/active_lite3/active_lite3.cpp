#include "dendron/active_lite3.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include "dendron/dialects.hpp"
#include "dendron/pass.hpp"

#include "exception.hpp"
#include "node.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dendron {

namespace {

using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

inline constexpr uint32_t kHashPath = djb2_hash("path");
inline constexpr uint32_t kMaxInlinePropDepth = 32;
inline constexpr uint32_t kMaxInlineAstDepth = 512;
inline constexpr uint32_t kMaxInlinedNodes = 16384;

// ============================================================================
// BufferView Validation & Zero-Allocation Dotted Path Resolution
// (Mirrors src/lens_lite3/lens_lite3.cpp hot-path conventions)
// ============================================================================

inline bool is_valid_object_view(BufferView view) noexcept {
    if (view.empty() || view.size() < lite3cpp::config::node_size) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const lite3cpp::PackedNodeLayout*>(view.data());
    return lite3cpp::NodeView(root_packed).type() == Type::Object;
}

inline bool view_overlaps_buffer(BufferView view, const lite3cpp::Buffer& buf) noexcept {
    if (view.empty() || view.data() == nullptr || buf.is_view()) {
        return false;
    }
    const uint8_t* bptr = buf.data();
    const size_t blen = std::max(buf.size(), buf.capacity());
    if (bptr == nullptr || blen == 0) {
        return false;
    }
    const std::uintptr_t v_lo = reinterpret_cast<std::uintptr_t>(view.data());
    const std::uintptr_t b_lo = reinterpret_cast<std::uintptr_t>(bptr);
    if (v_lo < b_lo) {
        return (b_lo - v_lo) < view.size();
    }
    return (v_lo - b_lo) < blen;
}

inline BufferView empty_object_view() noexcept {
    static const lite3cpp::Buffer kEmptyObj = []() {
        lite3cpp::Buffer b(lite3cpp::config::node_size * 2);
        b.init_object();
        return b;
    }();
    return kEmptyObj.view();
}

inline constexpr HashedKey kHkType("__type");
inline constexpr HashedKey kHkFp("__fp");

inline bool has_type_tags(BufferView view) noexcept {
    return view.get_type_noexcept(0, kHkType) != Type::Invalid ||
           view.get_type_noexcept(0, kHkFp) != Type::Invalid;
}

inline void stamp_tags(lite3cpp::Buffer& out,
                       std::string_view qualified_name,
                       uint64_t type_fingerprint) {
    out.set_str(0, kHkType, qualified_name);
    out.set_i64(0, kHkFp, static_cast<int64_t>(type_fingerprint));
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

inline Value eval_view_get(BufferView view, NodeView node) noexcept {
    const AttrEntry* attr = node.find_attr_hashed(kHashPath, "path");
    if (!attr) return Value::null();
    const std::string_view path = attr->value.as_string_view();
    HashedKey fast_hk;
    if (try_fast_simple_key(path, fast_hk)) [[likely]] {
        if (!is_valid_object_view(view)) return Value::null();
        return read_value_from_view(view, 0, fast_hk);
    }
    const ResolvedPath rp = resolve_dotted_path(view, path);
    if (!rp.valid) return Value::null();
    return read_value_from_view(view, rp.parent_ofs, HashedKey(rp.leaf_key));
}

inline Value eval_view_has(BufferView view, NodeView node) noexcept {
    const AttrEntry* attr = node.find_attr_hashed(kHashPath, "path");
    if (!attr) return Value::from_bool(false);
    const std::string_view path = attr->value.as_string_view();
    HashedKey fast_hk;
    if (try_fast_simple_key(path, fast_hk)) [[likely]] {
        if (!is_valid_object_view(view)) return Value::from_bool(false);
        return Value::from_bool(view.get_type_noexcept(0, fast_hk) != Type::Invalid);
    }
    const ResolvedPath rp = resolve_dotted_path(view, path);
    if (!rp.valid) return Value::from_bool(false);
    const Type t = view.get_type_noexcept(rp.parent_ofs, HashedKey(rp.leaf_key));
    return Value::from_bool(t != Type::Invalid);
}

// ============================================================================
// Op Handlers (zero-alloc steady state, exception-safe at boundary)
// ============================================================================

Value handle_active_old_get(ExecContext& ctx, NodeView node) {
    try {
        auto* actx = ctx.host().get<ActiveContext>(kActiveContextHostSlot);
        if (!actx) return Value::null();
        return eval_view_get(actx->old_in, node);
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

Value handle_active_old_has(ExecContext& ctx, NodeView node) {
    try {
        auto* actx = ctx.host().get<ActiveContext>(kActiveContextHostSlot);
        if (!actx) return Value::from_bool(false);
        return eval_view_has(actx->old_in, node);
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

Value handle_active_new_get(ExecContext& ctx, NodeView node) {
    try {
        auto* actx = ctx.host().get<ActiveContext>(kActiveContextHostSlot);
        if (!actx) return Value::null();
        return eval_view_get(actx->new_in, node);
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

Value handle_active_new_has(ExecContext& ctx, NodeView node) {
    try {
        auto* actx = ctx.host().get<ActiveContext>(kActiveContextHostSlot);
        if (!actx) return Value::from_bool(false);
        return eval_view_has(actx->new_in, node);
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

Value handle_active_uninlined_prop(ExecContext& ctx, NodeView node) {
    ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
    return Value::null();
}

// ============================================================================
// Property Inlining Pass Helpers
// ============================================================================

OpId find_op_or_invalid(const Schema& schema, std::string_view name) noexcept {
    if (auto id = schema.find_op(name)) {
        return *id;
    }
    return kInvalidOp;
}

SourceSpan span_for_node(const AstModule& mod, NodeId id) {
    if (id < mod.nodes.size()) {
        const Node& n = mod.nodes[id];
        if (n.span_idx != kInvalidSpan && n.span_idx < mod.spans.size()) {
            return mod.spans[n.span_idx];
        }
    }
    return SourceSpan{};
}

bool children_slice_valid(const AstModule& mod, const Node& node) noexcept {
    const uint64_t end =
        static_cast<uint64_t>(node.child_offset) + static_cast<uint64_t>(node.child_count);
    return end <= mod.children.size();
}

bool attrs_slice_valid(const AstModule& mod, const Node& node) noexcept {
    const uint64_t end =
        static_cast<uint64_t>(node.attr_offset) + static_cast<uint64_t>(node.attr_count);
    return end <= mod.attrs.size();
}

enum class TargetView : uint8_t {
    Self = 0,
    Old = 1,
    New = 2,
};

struct PropertyInliner {
    const std::unordered_map<std::string, std::shared_ptr<const AstModule>>& props;
    AstBuilder builder;
    std::vector<std::string> active_prop_stack;
    std::vector<Diagnostic> errors;
    uint32_t emitted_nodes = 0;

    OpId op_lens_get = kInvalidOp;
    OpId op_lens_has = kInvalidOp;
    OpId op_old_get = kInvalidOp;
    OpId op_old_has = kInvalidOp;
    OpId op_new_get = kInvalidOp;
    OpId op_new_has = kInvalidOp;
    OpId op_prop = kInvalidOp;
    OpId op_old_prop = kInvalidOp;
    OpId op_new_prop = kInvalidOp;

    PropertyInliner(const Schema& schema,
                    const std::unordered_map<std::string, std::shared_ptr<const AstModule>>& p,
                    uint64_t schema_fingerprint)
        : props(p),
          op_lens_get(find_op_or_invalid(schema, "lite3.lens.get")),
          op_lens_has(find_op_or_invalid(schema, "lite3.lens.has")),
          op_old_get(find_op_or_invalid(schema, "lite3.active.old_get")),
          op_old_has(find_op_or_invalid(schema, "lite3.active.old_has")),
          op_new_get(find_op_or_invalid(schema, "lite3.active.new_get")),
          op_new_has(find_op_or_invalid(schema, "lite3.active.new_has")),
          op_prop(find_op_or_invalid(schema, "lite3.active.prop")),
          op_old_prop(find_op_or_invalid(schema, "lite3.active.old_prop")),
          op_new_prop(find_op_or_invalid(schema, "lite3.active.new_prop")) {
        builder.set_schema_fingerprint(schema_fingerprint);
    }

    NodeId clone_node(const AstModule& src_mod,
                      NodeId old_id,
                      TargetView mode,
                      uint32_t prop_depth,
                      uint32_t ast_depth,
                      std::vector<uint8_t>& visiting) {
        if (!errors.empty()) {
            return kInvalidNode;
        }
        if (emitted_nodes >= kMaxInlinedNodes) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::NodeLimitExceeded,
                "Inlined AST node count exceeded maximum (" +
                    std::to_string(kMaxInlinedNodes) + ")",
                old_id,
                span_for_node(src_mod, old_id),
            });
            return kInvalidNode;
        }
        if (old_id >= src_mod.nodes.size()) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "NodeId " + std::to_string(old_id) + " is out of bounds",
                old_id,
                SourceSpan{},
            });
            return kInvalidNode;
        }
        if (ast_depth > kMaxInlineAstDepth) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::DepthLimitExceeded,
                "AST nesting depth limit exceeded during property inlining",
                old_id,
                span_for_node(src_mod, old_id),
            });
            return kInvalidNode;
        }
        if (visiting[old_id] != 0) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::CycleDetected,
                "AST cycle detected involving NodeId " + std::to_string(old_id),
                old_id,
                span_for_node(src_mod, old_id),
            });
            return kInvalidNode;
        }

        const Node& node = src_mod.nodes[old_id];
        if (!children_slice_valid(src_mod, node)) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "Node children slice is out of bounds",
                old_id,
                span_for_node(src_mod, old_id),
            });
            return kInvalidNode;
        }
        if (!attrs_slice_valid(src_mod, node)) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::InvalidNodeId,
                "Node attrs slice is out of bounds",
                old_id,
                span_for_node(src_mod, old_id),
            });
            return kInvalidNode;
        }

        const bool is_prop = (op_prop != kInvalidOp && node.op == op_prop);
        const bool is_old_prop = (op_old_prop != kInvalidOp && node.op == op_old_prop);
        const bool is_new_prop = (op_new_prop != kInvalidOp && node.op == op_new_prop);

        if (is_prop || is_old_prop || is_new_prop) {
            if (node.category != NodeCategory::Expr) {
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::CategoryMismatch,
                    "Active property reference must have Expr category",
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }
            if (node.child_count != 0) {
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::ArityMismatch,
                    "Active property reference expects 0 children, got " +
                        std::to_string(node.child_count),
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }

            const std::span<const AttrEntry> attrs = NodeView(&src_mod, old_id).attrs();
            const AttrEntry* name_attr = nullptr;
            for (size_t i = 0; i < attrs.size(); ++i) {
                const AttrEntry& attr = attrs[i];
                for (size_t j = 0; j < i; ++j) {
                    if (attrs[j].key == attr.key) {
                        errors.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::DuplicateDefinition,
                            "Duplicate attribute '" + std::string(attr.key) +
                                "' on active property reference",
                            old_id,
                            span_for_node(src_mod, old_id),
                        });
                        return kInvalidNode;
                    }
                }
                if (attr.key == "ui") {
                    if (attr.value.type_id() != kTypeMap) {
                        errors.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::AttrTypeMismatch,
                            "Reserved attribute 'ui' must have Map type",
                            old_id,
                            span_for_node(src_mod, old_id),
                        });
                        return kInvalidNode;
                    }
                    continue;
                }
                if (attr.key == "name") {
                    if (attr.value.type_id() != kTypeString) {
                        errors.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::AttrTypeMismatch,
                            "Active property reference 'name' attribute must be a string",
                            old_id,
                            span_for_node(src_mod, old_id),
                        });
                        return kInvalidNode;
                    }
                    name_attr = &attr;
                    continue;
                }
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::UnknownAttr,
                    "Unknown attribute '" + std::string(attr.key) +
                        "' on active property reference",
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }

            if (name_attr == nullptr) {
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::MissingRequiredAttr,
                    "Active property reference is missing required 'name' attribute",
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }

            const std::string prop_name(name_attr->value.as_string_view());
            auto it = props.find(prop_name);
            if (it == props.end() || !it->second || it->second->roots.empty()) {
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DomainValidationFailed,
                    "Unknown or empty active property '" + prop_name + "'",
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }

            if (std::find(active_prop_stack.begin(), active_prop_stack.end(), prop_name) !=
                active_prop_stack.end()) {
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::CycleDetected,
                    "Cyclic active property reference involving '" + prop_name + "'",
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }

            if (prop_depth >= kMaxInlinePropDepth) {
                errors.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DepthLimitExceeded,
                    "Active property inlining depth exceeded maximum (" +
                        std::to_string(kMaxInlinePropDepth) + ")",
                    old_id,
                    span_for_node(src_mod, old_id),
                });
                return kInvalidNode;
            }

            TargetView next_mode = mode;
            if (is_old_prop) {
                next_mode = TargetView::Old;
            } else if (is_new_prop) {
                next_mode = TargetView::New;
            }

            visiting[old_id] = 1;
            active_prop_stack.push_back(prop_name);
            const AstModule& prop_mod = *it->second;
            std::vector<uint8_t> prop_visiting(prop_mod.nodes.size(), 0);
            const NodeId inlined_root = clone_node(
                prop_mod, prop_mod.roots[0], next_mode, prop_depth + 1, ast_depth + 1, prop_visiting);
            active_prop_stack.pop_back();
            visiting[old_id] = 0;
            return inlined_root;
        }

        OpId rewritten_op = node.op;
        if (mode == TargetView::Old) {
            if (op_lens_get != kInvalidOp && node.op == op_lens_get) {
                if (op_old_get == kInvalidOp) {
                    errors.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::UnknownOp,
                        "Schema does not define 'lite3.active.old_get'",
                        old_id,
                        span_for_node(src_mod, old_id),
                    });
                    return kInvalidNode;
                }
                rewritten_op = op_old_get;
            } else if (op_lens_has != kInvalidOp && node.op == op_lens_has) {
                if (op_old_has == kInvalidOp) {
                    errors.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::UnknownOp,
                        "Schema does not define 'lite3.active.old_has'",
                        old_id,
                        span_for_node(src_mod, old_id),
                    });
                    return kInvalidNode;
                }
                rewritten_op = op_old_has;
            }
        } else if (mode == TargetView::New) {
            if (op_lens_get != kInvalidOp && node.op == op_lens_get) {
                if (op_new_get == kInvalidOp) {
                    errors.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::UnknownOp,
                        "Schema does not define 'lite3.active.new_get'",
                        old_id,
                        span_for_node(src_mod, old_id),
                    });
                    return kInvalidNode;
                }
                rewritten_op = op_new_get;
            } else if (op_lens_has != kInvalidOp && node.op == op_lens_has) {
                if (op_new_has == kInvalidOp) {
                    errors.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::UnknownOp,
                        "Schema does not define 'lite3.active.new_has'",
                        old_id,
                        span_for_node(src_mod, old_id),
                    });
                    return kInvalidNode;
                }
                rewritten_op = op_new_has;
            }
        }

        visiting[old_id] = 1;
        const std::span<const NodeId> orig_children = NodeView(&src_mod, old_id).children();
        std::vector<NodeId> rebuilt_children;
        rebuilt_children.reserve(orig_children.size());
        for (NodeId cid : orig_children) {
            const NodeId new_cid =
                clone_node(src_mod, cid, mode, prop_depth, ast_depth + 1, visiting);
            if (!errors.empty()) {
                visiting[old_id] = 0;
                return kInvalidNode;
            }
            rebuilt_children.push_back(new_cid);
        }

        if (emitted_nodes >= kMaxInlinedNodes) {
            errors.push_back(Diagnostic{
                Severity::Error,
                ErrorCode::NodeLimitExceeded,
                "Inlined AST node count exceeded maximum (" +
                    std::to_string(kMaxInlinedNodes) + ")",
                old_id,
                span_for_node(src_mod, old_id),
            });
            visiting[old_id] = 0;
            return kInvalidNode;
        }

        auto nb = builder.node(rewritten_op, node.category);
        for (NodeId cid : rebuilt_children) {
            nb.child(cid);
        }
        const std::span<const AttrEntry> orig_attrs = NodeView(&src_mod, old_id).attrs();
        for (const AttrEntry& attr : orig_attrs) {
            nb.attr(attr.key, attr.value);
        }
        if (const SourceSpan* sp = NodeView(&src_mod, old_id).span()) {
            nb.span(*sp);
        }
        const NodeId new_id = nb.build();
        ++emitted_nodes;
        visiting[old_id] = 0;
        return new_id;
    }
};

}  // namespace

// ============================================================================
// Public Dialect Registration, Binding & Property Inlining API
// ============================================================================

void register_lite3_active_dialect(SchemaRegistry& reg) {
    auto d = reg.dialect("lite3.active", 1);

    d.op("lite3.active.old_get", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeAny)
        .description("Zero-copy dotted-path lookup on ActiveContext::old_in");

    d.op("lite3.active.old_has", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeBool)
        .description("True iff dotted path exists in ActiveContext::old_in");

    d.op("lite3.active.new_get", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeAny)
        .description("Zero-copy dotted-path lookup on ActiveContext::new_in");

    d.op("lite3.active.new_has", NodeCategory::Expr)
        .attr("path", kTypeString, true)
        .returns(kTypeBool)
        .description("True iff dotted path exists in ActiveContext::new_in");

    d.op("lite3.active.prop", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeAny)
        .description("Computed property reference on self (inlined at compile time)");

    d.op("lite3.active.old_prop", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeAny)
        .description("Computed property reference on old_in (inlined at compile time)");

    d.op("lite3.active.new_prop", NodeCategory::Expr)
        .attr("name", kTypeString, true)
        .returns(kTypeAny)
        .description("Computed property reference on new_in (inlined at compile time)");
}

std::shared_ptr<const Schema> default_active_schema() {
    static const std::shared_ptr<const Schema> kSchema = []() {
        SchemaRegistry reg;
        register_all_core_dialects(reg);
        register_lite3_lens_dialect(reg);
        register_lite3_active_dialect(reg);
        auto res = reg.freeze();
        assert(res.ok());
        return std::move(res.value());
    }();
    return kSchema;
}

void bind_lite3_active_handlers(ExecutionEngine& engine, const Schema& schema) {
    bind_lite3_lens_handlers(engine, schema);

    auto bind_e = [&](std::string_view name, ExprHandler fn) {
        if (auto id = schema.find_op(name)) {
            engine.bind_expr(*id, fn);
        }
    };

    bind_e("lite3.active.old_get", &handle_active_old_get);
    bind_e("lite3.active.old_has", &handle_active_old_has);
    bind_e("lite3.active.new_get", &handle_active_new_get);
    bind_e("lite3.active.new_has", &handle_active_new_has);
    bind_e("lite3.active.prop", &handle_active_uninlined_prop);
    bind_e("lite3.active.old_prop", &handle_active_uninlined_prop);
    bind_e("lite3.active.new_prop", &handle_active_uninlined_prop);
}

Result<AstModule> inline_active_properties(
    const AstModule& mod,
    const Schema& schema,
    const std::unordered_map<std::string, std::shared_ptr<const AstModule>>& props) {
    PropertyInliner inliner(schema, props, mod.schema_fingerprint);
    std::vector<uint8_t> visiting(mod.nodes.size(), 0);

    for (NodeId root : mod.roots) {
        const NodeId new_root =
            inliner.clone_node(mod, root, TargetView::Self, 0, 0, visiting);
        if (!inliner.errors.empty()) {
            return Result<AstModule>::failure(std::move(inliner.errors));
        }
        inliner.builder.add_root(new_root);
    }

    return Result<AstModule>::success(inliner.builder.build_mutable());
}

// ============================================================================
// ActiveType Compilation, Fingerprinting, Validation & Computed Properties
// ============================================================================

namespace {

inline Diagnostic make_error(ErrorCode code, std::string msg, NodeId node_id = kInvalidNode) {
    return Diagnostic{Severity::Error, code, std::move(msg), node_id, {}};
}

class Fnv1a64 {
public:
    static constexpr uint64_t kOffsetBasis = 14695981039346656037ULL;
    static constexpr uint64_t kPrime = 1099511628211ULL;

    void update_bytes(const void* data, size_t len) noexcept {
        const auto* bytes = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i) {
            hash_ ^= static_cast<uint64_t>(bytes[i]);
            hash_ *= kPrime;
        }
    }

    void update_u8(uint8_t v) noexcept {
        hash_ ^= static_cast<uint64_t>(v);
        hash_ *= kPrime;
    }

    void update_u16(uint16_t v) noexcept {
        uint8_t buf[2] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8u) & 0xFFu),
        };
        update_bytes(buf, sizeof(buf));
    }

    void update_u64(uint64_t v) noexcept {
        uint8_t buf[8] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8u) & 0xFFu),
            static_cast<uint8_t>((v >> 16u) & 0xFFu),
            static_cast<uint8_t>((v >> 24u) & 0xFFu),
            static_cast<uint8_t>((v >> 32u) & 0xFFu),
            static_cast<uint8_t>((v >> 40u) & 0xFFu),
            static_cast<uint8_t>((v >> 48u) & 0xFFu),
            static_cast<uint8_t>((v >> 56u) & 0xFFu),
        };
        update_bytes(buf, sizeof(buf));
    }

    void update_f64(double d) noexcept {
        if (std::isnan(d)) {
            update_u64(0x7FF8000000000000ULL);
            return;
        }
        if (d == 0.0) {
            d = 0.0;  // normalize -0.0 to +0.0
        }
        update_u64(std::bit_cast<uint64_t>(d));
    }

    void update_string(std::string_view s) noexcept {
        update_u64(static_cast<uint64_t>(s.size()));
        if (!s.empty()) {
            update_bytes(s.data(), s.size());
        }
    }

    uint64_t finish() const noexcept { return hash_; }

private:
    uint64_t hash_ = kOffsetBasis;
};

void hash_type_id(Fnv1a64& h, TypeId id, const Schema& schema) noexcept {
    const std::string_view name = schema.type_name(id);
    if (!name.empty()) {
        h.update_u8(1);
        h.update_string(name);
    } else {
        h.update_u8(0);
        h.update_u16(id);
    }
}

void hash_value(Fnv1a64& h, const Value& v, const Schema& schema) {
    const TypeId tid = v.type_id();
    hash_type_id(h, tid, schema);

    if (v.is_null()) {
        return;
    }

    switch (tid) {
        case kTypeBool:
            h.update_u8(v.as_bool() ? 1u : 0u);
            break;
        case kTypeInt64:
            h.update_u64(static_cast<uint64_t>(v.as_i64()));
            break;
        case kTypeFloat64:
            h.update_f64(v.as_f64());
            break;
        case kTypeString:
            h.update_string(v.as_string_view());
            break;
        case kTypeBytes: {
            const BytesView bv = v.as_bytes_view();
            h.update_u64(static_cast<uint64_t>(bv.size));
            if (bv.size > 0) {
                h.update_bytes(bv.data, bv.size);
            }
            break;
        }
        case kTypeList: {
            const ValueList& list = v.as_list();
            const size_t count = list ? list->size() : 0;
            h.update_u64(static_cast<uint64_t>(count));
            if (list) {
                for (const Value& elem : *list) {
                    hash_value(h, elem, schema);
                }
            }
            break;
        }
        case kTypeMap: {
            const ValueMap& map = v.as_map();
            const size_t count = map ? map->size() : 0;
            h.update_u64(static_cast<uint64_t>(count));
            if (map && !map->empty()) {
                std::vector<const std::pair<std::string, Value>*> sorted;
                sorted.reserve(map->size());
                for (const auto& kv : *map) {
                    sorted.push_back(&kv);
                }
                std::sort(sorted.begin(), sorted.end(), [](const auto* a, const auto* b) {
                    return a->first < b->first;
                });
                for (const auto* kv : sorted) {
                    h.update_string(kv->first);
                    hash_value(h, kv->second, schema);
                }
            }
            break;
        }
        default:
            h.update_u8(0xFFu);
            break;
    }
}

void hash_ast_node(Fnv1a64& h,
                   const AstModule& mod,
                   NodeId id,
                   const Schema& schema,
                   uint32_t depth) {
    if (id >= mod.nodes.size() || depth > kMaxInlineAstDepth) {
        h.update_u8(0xFEu);
        return;
    }
    const Node& node = mod.nodes[id];
    if (node.op < schema.op_count()) {
        h.update_u8(1u);
        h.update_string(schema.op_def(node.op).name);
    } else {
        h.update_u8(0u);
        h.update_u16(node.op);
    }
    h.update_u8(static_cast<uint8_t>(node.category));

    const NodeView nv(&mod, id);
    const std::span<const AttrEntry> attrs = nv.attrs();
    h.update_u64(static_cast<uint64_t>(attrs.size()));
    if (!attrs.empty()) {
        std::vector<const AttrEntry*> sorted_attrs;
        sorted_attrs.reserve(attrs.size());
        for (const AttrEntry& attr : attrs) {
            sorted_attrs.push_back(&attr);
        }
        std::sort(sorted_attrs.begin(), sorted_attrs.end(), [](const AttrEntry* a, const AttrEntry* b) {
            return a->key < b->key;
        });
        for (const AttrEntry* attr : sorted_attrs) {
            h.update_string(attr->key);
            hash_value(h, attr->value, schema);
        }
    }

    const std::span<const NodeId> children = nv.children();
    h.update_u64(static_cast<uint64_t>(children.size()));
    for (NodeId cid : children) {
        hash_ast_node(h, mod, cid, schema, depth + 1);
    }
}

void hash_ast_module(Fnv1a64& h, const std::shared_ptr<const AstModule>& mod, const Schema& schema) {
    if (!mod || mod->roots.empty()) {
        h.update_u8(0u);
        return;
    }
    h.update_u8(1u);
    h.update_u64(static_cast<uint64_t>(mod->roots.size()));
    for (NodeId root : mod->roots) {
        hash_ast_node(h, *mod, root, schema, 0);
    }
}

void hash_field_spec(Fnv1a64& h, const FieldSpec& f, const Schema& schema) {
    h.update_string(f.name);
    hash_type_id(h, f.type, schema);
    h.update_u8(f.required ? 1u : 0u);

    h.update_u8(f.min_i64.has_value() ? 1u : 0u);
    if (f.min_i64.has_value()) {
        h.update_u64(static_cast<uint64_t>(*f.min_i64));
    }
    h.update_u8(f.max_i64.has_value() ? 1u : 0u);
    if (f.max_i64.has_value()) {
        h.update_u64(static_cast<uint64_t>(*f.max_i64));
    }
    h.update_u8(f.min_f64.has_value() ? 1u : 0u);
    if (f.min_f64.has_value()) {
        h.update_f64(*f.min_f64);
    }
    h.update_u8(f.max_f64.has_value() ? 1u : 0u);
    if (f.max_f64.has_value()) {
        h.update_f64(*f.max_f64);
    }

    std::vector<std::string_view> sorted_enum;
    sorted_enum.reserve(f.enum_values.size());
    for (const std::string& ev : f.enum_values) {
        sorted_enum.emplace_back(ev);
    }
    std::sort(sorted_enum.begin(), sorted_enum.end());
    h.update_u64(static_cast<uint64_t>(sorted_enum.size()));
    for (std::string_view ev : sorted_enum) {
        h.update_string(ev);
    }
}

int compare_versions(std::string_view a, std::string_view b) noexcept {
    size_t pa = 0;
    size_t pb = 0;
    while (pa < a.size() || pb < b.size()) {
        if (pa >= a.size()) return -1;
        if (pb >= b.size()) return 1;

        const size_t da = a.find('.', pa);
        const size_t db = b.find('.', pb);
        const std::string_view sa = (da == std::string_view::npos) ? a.substr(pa) : a.substr(pa, da - pa);
        const std::string_view sb = (db == std::string_view::npos) ? b.substr(pb) : b.substr(pb, db - pb);

        uint64_t na = 0;
        uint64_t nb = 0;
        const auto ra = std::from_chars(sa.data(), sa.data() + sa.size(), na);
        const auto rb = std::from_chars(sb.data(), sb.data() + sb.size(), nb);
        const bool a_num = !sa.empty() && ra.ec == std::errc{} && ra.ptr == sa.data() + sa.size();
        const bool b_num = !sb.empty() && rb.ec == std::errc{} && rb.ptr == sb.data() + sb.size();

        if (a_num && b_num) {
            if (na != nb) return na < nb ? -1 : 1;
        } else if (a_num != b_num) {
            // Consistent strict weak order: numeric segments sort after non-numeric/pre-release segments.
            return a_num ? 1 : -1;
        } else {
            const int cmp = sa.compare(sb);
            if (cmp != 0) return cmp < 0 ? -1 : 1;
        }

        pa = (da == std::string_view::npos) ? a.size() : da + 1;
        pb = (db == std::string_view::npos) ? b.size() : db + 1;
    }
    return 0;
}

bool is_supported_field_type(TypeId t) noexcept {
    switch (t) {
        case kTypeAny:
        case kTypeBool:
        case kTypeInt64:
        case kTypeFloat64:
        case kTypeString:
        case kTypeBytes:
        case kTypeList:
        case kTypeMap:
            return true;
        default:
            return false;
    }
}

bool split_field_segments(std::string_view path, std::vector<std::string>& out_segments) {
    out_segments.clear();
    if (path.empty()) {
        return false;
    }
    size_t pos = 0;
    while (true) {
        const size_t dot = path.find('.', pos);
        if (dot == std::string_view::npos) {
            const std::string_view seg = path.substr(pos);
            if (seg.empty()) {
                return false;
            }
            out_segments.emplace_back(seg);
            return true;
        }
        const std::string_view seg = path.substr(pos, dot - pos);
        if (seg.empty()) {
            return false;
        }
        out_segments.emplace_back(seg);
        pos = dot + 1;
    }
}

Result<void> validate_field_spec(const FieldSpec& spec, std::vector<std::string>* out_segments = nullptr) {
    std::vector<std::string> local_segs;
    std::vector<std::string>& segs = out_segments ? *out_segments : local_segs;
    if (!split_field_segments(spec.name, segs)) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Invalid field path '" + spec.name + "' (empty or contains empty dotted segment)"));
    }
    if (!is_supported_field_type(spec.type)) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Unsupported FieldSpec type for field '" + spec.name + "'"));
    }
    if ((spec.min_i64.has_value() || spec.max_i64.has_value()) &&
        spec.type != kTypeInt64 && spec.type != kTypeAny) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Field '" + spec.name + "' specifies int64 bounds on an incompatible field type"));
    }
    if (spec.min_i64.has_value() && spec.max_i64.has_value() && *spec.min_i64 > *spec.max_i64) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Field '" + spec.name + "' has min_i64 > max_i64"));
    }
    if ((spec.min_f64.has_value() || spec.max_f64.has_value()) &&
        spec.type != kTypeFloat64 && spec.type != kTypeInt64 && spec.type != kTypeAny) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Field '" + spec.name + "' specifies float64 bounds on an incompatible field type"));
    }
    if ((spec.min_f64.has_value() && !std::isfinite(*spec.min_f64)) ||
        (spec.max_f64.has_value() && !std::isfinite(*spec.max_f64))) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Field '" + spec.name + "' has non-finite float bound"));
    }
    if (spec.min_f64.has_value() && spec.max_f64.has_value() && *spec.min_f64 > *spec.max_f64) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Field '" + spec.name + "' has min_f64 > max_f64"));
    }
    if (!spec.enum_values.empty() && spec.type != kTypeString && spec.type != kTypeAny) {
        return Result<void>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Field '" + spec.name + "' specifies enum_values on a non-string field"));
    }
    return Result<void>::success();
}

/// Merge rule for fields with the same name during mixin flattening:
/// - Type must agree unless one side is kTypeAny (tightened to the concrete type); else TypeMismatch.
/// - required is OR'd monotonically (once required, stays required).
/// - Numeric bounds tighten: min = max(a, b), max = min(a, b).
/// - Non-empty enum_values intersect when both sides specify enums (empty intersection fails).
/// - The merged FieldSpec is re-validated (catching incompatible bounds or enum/type conflicts).
Result<void> merge_field_spec(FieldSpec& dst, const FieldSpec& src) {
    if (dst.type != kTypeAny && src.type != kTypeAny && dst.type != src.type) {
        return Result<void>::failure(make_error(
            ErrorCode::TypeMismatch,
            "Conflicting field type for '" + dst.name + "' across mixins/definition"));
    }
    if (dst.type == kTypeAny && src.type != kTypeAny) {
        dst.type = src.type;
    }
    dst.required = dst.required || src.required;

    if (src.min_i64.has_value()) {
        dst.min_i64 = dst.min_i64.has_value() ? std::max(*dst.min_i64, *src.min_i64) : *src.min_i64;
    }
    if (src.max_i64.has_value()) {
        dst.max_i64 = dst.max_i64.has_value() ? std::min(*dst.max_i64, *src.max_i64) : *src.max_i64;
    }
    if (src.min_f64.has_value()) {
        dst.min_f64 = dst.min_f64.has_value() ? std::max(*dst.min_f64, *src.min_f64) : *src.min_f64;
    }
    if (src.max_f64.has_value()) {
        dst.max_f64 = dst.max_f64.has_value() ? std::min(*dst.max_f64, *src.max_f64) : *src.max_f64;
    }
    if (!src.enum_values.empty()) {
        if (dst.enum_values.empty()) {
            dst.enum_values = src.enum_values;
        } else {
            std::vector<std::string> narrowed;
            for (const std::string& val : src.enum_values) {
                if (std::find(dst.enum_values.begin(), dst.enum_values.end(), val) != dst.enum_values.end() &&
                    std::find(narrowed.begin(), narrowed.end(), val) == narrowed.end()) {
                    narrowed.push_back(val);
                }
            }
            if (narrowed.empty()) {
                return Result<void>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Field '" + dst.name + "' enum intersection across mixins is empty"));
            }
            dst.enum_values = std::move(narrowed);
        }
    }

    return validate_field_spec(dst);
}

Result<void> merge_def_into(ActiveTypeDef& target, const ActiveTypeDef& src) {
    // 1. Fields
    for (const FieldSpec& f : src.fields) {
        auto vr = validate_field_spec(f);
        if (!vr.ok()) {
            return vr;
        }
        auto it = std::find_if(target.fields.begin(), target.fields.end(), [&](const FieldSpec& existing) {
            return existing.name == f.name;
        });
        if (it == target.fields.end()) {
            target.fields.push_back(f);
        } else {
            auto mr = merge_field_spec(*it, f);
            if (!mr.ok()) {
                return mr;
            }
        }
    }

    auto merge_named_asts = [](std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& dst,
                               const std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& in,
                               std::string_view kind) -> Result<void> {
        for (const auto& [name, ast] : in) {
            if (name.empty()) {
                return Result<void>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Empty " + std::string(kind) + " name"));
            }
            if (!ast || ast->roots.empty()) {
                return Result<void>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Null or empty AST for " + std::string(kind) + " '" + name + "'"));
            }
            auto it = std::find_if(dst.begin(), dst.end(), [&](const auto& kv) { return kv.first == name; });
            if (it == dst.end()) {
                dst.emplace_back(name, ast);
            } else {
                it->second = ast;
            }
        }
        return Result<void>::success();
    };

    if (auto r = merge_named_asts(target.invariants, src.invariants, "invariant"); !r.ok()) return r;
    if (auto r = merge_named_asts(target.properties, src.properties, "property"); !r.ok()) return r;
    if (auto r = merge_named_asts(target.transition_guards, src.transition_guards, "transition_guard"); !r.ok()) {
        return r;
    }
    if (auto r = merge_named_asts(target.migrations, src.migrations, "migration"); !r.ok()) return r;

    if (src.constructor.has_value()) {
        if (!src.constructor->body || src.constructor->body->roots.empty()) {
            return Result<void>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Constructor has null or empty body AST"));
        }
        target.constructor = src.constructor;
    }

    for (const ActiveMethodDef& m : src.methods) {
        if (m.name.empty()) {
            return Result<void>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Method has empty name"));
        }
        if (!m.body || m.body->roots.empty()) {
            return Result<void>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Method '" + m.name + "' has null or empty body AST"));
        }
        auto it = std::find_if(target.methods.begin(), target.methods.end(), [&](const ActiveMethodDef& existing) {
            return existing.name == m.name;
        });
        if (it == target.methods.end()) {
            target.methods.push_back(m);
        } else {
            *it = m;
        }
    }

    return Result<void>::success();
}

enum class MixinCollectStatus : uint8_t {
    Ok = 0,
    MissingTransitive = 1,
    Error = 2,
};

struct MixinCollector {
    const ActiveTypeRegistry* registry = nullptr;
    std::string self_name;
    std::string self_qname;
    std::unordered_set<std::string> visiting;
    std::unordered_set<std::string> visited;
    std::vector<std::shared_ptr<const ActiveType>> pinned;
    std::vector<const ActiveTypeDef*> ordered_defs;
    Diagnostic error;

    MixinCollectStatus collect(const std::vector<std::string>& refs, uint32_t depth) {
        bool missing_transitive = false;
        for (const std::string& ref : refs) {
            if (ref.empty()) {
                error = make_error(ErrorCode::DomainValidationFailed, "Empty mixin reference");
                return MixinCollectStatus::Error;
            }
            const bool has_at = (ref.find('@') != std::string::npos);
            if (has_at && visiting.count(ref) != 0) {
                error = make_error(ErrorCode::CycleDetected,
                                   "Cyclic mixin reference involving '" + ref + "'");
                return MixinCollectStatus::Error;
            }
            if (!has_at && ref == self_name && (!registry || !registry->find_latest(ref))) {
                error = make_error(ErrorCode::CycleDetected,
                                   "Cyclic self mixin reference '" + ref + "'");
                return MixinCollectStatus::Error;
            }
            if (!registry) {
                if (depth == 0) {
                    error = make_error(ErrorCode::DomainValidationFailed,
                                       "Mixin '" + ref + "' requires a non-null ActiveTypeRegistry");
                    return MixinCollectStatus::Error;
                }
                missing_transitive = true;
                continue;
            }

            std::shared_ptr<const ActiveType> resolved =
                has_at ? registry->find_by_name_version(ref) : registry->find_latest(ref);
            if (!resolved) {
                if (depth == 0) {
                    error = make_error(ErrorCode::DomainValidationFailed,
                                       "Mixin '" + ref + "' not found in ActiveTypeRegistry");
                    return MixinCollectStatus::Error;
                }
                missing_transitive = true;
                continue;
            }

            const std::string& qname = resolved->qualified_name();
            if (visiting.count(qname) != 0) {
                error = make_error(ErrorCode::CycleDetected,
                                   "Cyclic mixin inheritance involving '" + qname + "'");
                return MixinCollectStatus::Error;
            }
            if (visited.count(qname) != 0) {
                continue;
            }

            pinned.push_back(resolved);
            const size_t defs_checkpoint = ordered_defs.size();
            visiting.insert(qname);
            const MixinCollectStatus sub = collect(resolved->def().mixins, depth + 1);
            visiting.erase(qname);

            if (sub == MixinCollectStatus::Error) {
                return MixinCollectStatus::Error;
            }
            visited.insert(qname);
            if (sub == MixinCollectStatus::MissingTransitive) {
                // Fallback cleanly to the mixin's already-flattened definition when an ancestor
                // mixin is no longer present in the registry.
                ordered_defs.resize(defs_checkpoint);
                ordered_defs.push_back(&resolved->flattened_def());
            } else {
                ordered_defs.push_back(&resolved->def());
            }
        }
        return missing_transitive ? MixinCollectStatus::MissingTransitive : MixinCollectStatus::Ok;
    }
};

struct CompiledAstPair {
    std::shared_ptr<const AstModule> ast;
    std::shared_ptr<const BytecodeProgram> program;
};

Result<CompiledAstPair> compile_single_ast(
    const AstModule& raw_ast,
    NodeCategory expected_category,
    const Schema& schema,
    const ExecutionEngine& engine,
    const PassManager& pm,
    const std::unordered_map<std::string, std::shared_ptr<const AstModule>>& prop_map,
    std::string_view label) {
    if (raw_ast.roots.size() != 1) {
        return Result<CompiledAstPair>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "AST for '" + std::string(label) + "' must have exactly 1 root node"));
    }
    const NodeId raw_root = raw_ast.roots[0];
    if (raw_root >= raw_ast.nodes.size()) {
        return Result<CompiledAstPair>::failure(make_error(
            ErrorCode::InvalidNodeId,
            "AST root NodeId out of bounds for '" + std::string(label) + "'",
            raw_root));
    }

    auto inlined = inline_active_properties(raw_ast, schema, prop_map);
    if (!inlined.ok()) {
        return Result<CompiledAstPair>::failure(inlined.diagnostics());
    }

    auto sealed = pm.run(inlined.value(), schema);
    if (!sealed.ok()) {
        return Result<CompiledAstPair>::failure(sealed.diagnostics());
    }

    const std::shared_ptr<const AstModule>& mod = sealed.value();
    if (mod->roots.empty()) {
        return Result<CompiledAstPair>::failure(make_error(
            ErrorCode::InvalidNodeId,
            "Compiled AST for '" + std::string(label) + "' has no root node"));
    }
    const NodeId root_id = mod->roots[0];
    if (root_id >= mod->nodes.size()) {
        return Result<CompiledAstPair>::failure(make_error(
            ErrorCode::InvalidNodeId,
            "Compiled AST root out of bounds for '" + std::string(label) + "'",
            root_id));
    }
    if (mod->nodes[root_id].category != expected_category) {
        return Result<CompiledAstPair>::failure(make_error(
            ErrorCode::CategoryMismatch,
            "AST root for '" + std::string(label) + "' has wrong NodeCategory",
            root_id));
    }

    auto prog = compile_bytecode(mod, root_id, schema, engine);
    if (!prog.ok()) {
        return Result<CompiledAstPair>::failure(prog.diagnostics());
    }

    return Result<CompiledAstPair>::success(CompiledAstPair{std::move(mod), std::move(prog.value())});
}

}  // namespace

Result<std::shared_ptr<const ActiveType>> ActiveType::compile(
    const ActiveTypeDef& def,
    const ActiveTypeRegistry* mixin_registry,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits) {
    try {
        if (def.name.empty() || def.version.empty()) {
            return Result<std::shared_ptr<const ActiveType>>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ActiveTypeDef name and version must be non-empty"));
        }
        if (def.name.find('@') != std::string::npos || def.version.find('@') != std::string::npos) {
            return Result<std::shared_ptr<const ActiveType>>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ActiveTypeDef name and version must not contain '@'"));
        }

        if (!schema) {
            schema = default_active_schema();
        }

        const std::string qname = def.name + "@" + def.version;

        // 1. Resolve and flatten transitive mixins with cycle detection
        MixinCollector collector;
        collector.registry = mixin_registry;
        collector.self_name = def.name;
        collector.self_qname = qname;
        collector.visiting.insert(qname);
        if (collector.collect(def.mixins, 0) == MixinCollectStatus::Error) {
            return Result<std::shared_ptr<const ActiveType>>::failure(std::move(collector.error));
        }

        ActiveTypeDef flattened;
        flattened.name = def.name;
        flattened.version = def.version;
        flattened.description = def.description;

        for (const ActiveTypeDef* mdef : collector.ordered_defs) {
            auto mr = merge_def_into(flattened, *mdef);
            if (!mr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(mr.diagnostics());
            }
        }
        if (auto mr = merge_def_into(flattened, def); !mr.ok()) {
            return Result<std::shared_ptr<const ActiveType>>::failure(mr.diagnostics());
        }

        // 2. Build merged property map and pre-validate property roots are Expr
        std::unordered_map<std::string, std::shared_ptr<const AstModule>> prop_map;
        prop_map.reserve(flattened.properties.size());
        for (const auto& [pname, past] : flattened.properties) {
            if (!past || past->roots.size() != 1) {
                return Result<std::shared_ptr<const ActiveType>>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Property '" + pname + "' must have exactly 1 root node"));
            }
            const NodeId root_id = past->roots[0];
            if (root_id >= past->nodes.size()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(make_error(
                    ErrorCode::InvalidNodeId,
                    "Property '" + pname + "' root NodeId out of bounds",
                    root_id));
            }
            if (past->nodes[root_id].category != NodeCategory::Expr) {
                return Result<std::shared_ptr<const ActiveType>>::failure(make_error(
                    ErrorCode::CategoryMismatch,
                    "Property '" + pname + "' root must have Expr category",
                    root_id));
            }
            prop_map[pname] = past;
        }

        // 3. Allocate immutable ActiveType on heap so compiled_fields_ addresses stay stable
        std::shared_ptr<ActiveType> type(new ActiveType());
        type->def_ = def;
        type->flattened_def_ = std::move(flattened);
        type->qualified_name_ = qname;
        type->schema_ = schema;
        type->limits_ = limits;

        auto engine = std::make_shared<ExecutionEngine>(*schema);
        bind_lite3_active_handlers(*engine, *schema);
        type->engine_ = engine;

        // 4. Pre-compile FieldSpecs into pre-split & pre-hashed CompiledFieldSpecs
        type->compiled_fields_.reserve(type->flattened_def_.fields.size());
        for (const FieldSpec& fs : type->flattened_def_.fields) {
            CompiledFieldSpec cf;
            cf.spec = fs;
            auto vr = validate_field_spec(cf.spec, &cf.segments);
            if (!vr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(vr.diagnostics());
            }
            type->compiled_fields_.push_back(std::move(cf));
        }
        // Final pass after compiled_fields_ will never move/reallocate: build HashedKeys
        for (CompiledFieldSpec& cf : type->compiled_fields_) {
            cf.hashed_segments.reserve(cf.segments.size());
            for (const std::string& seg : cf.segments) {
                cf.hashed_segments.emplace_back(std::string_view(seg));
            }
        }

        // 5. Compile all ASTs via inline_active_properties -> PassManager -> BytecodeVM
        PassManager pm;
        pm.add_transform(&constant_fold);
        pm.add_transform(&normalize_in_sets);
        pm.enable_bind_locals(true);

        type->compiled_properties_.reserve(type->flattened_def_.properties.size());
        type->property_index_.reserve(type->flattened_def_.properties.size());
        for (const auto& [pname, past] : type->flattened_def_.properties) {
            auto cr = compile_single_ast(*past, NodeCategory::Expr, *schema, *engine, pm, prop_map, pname);
            if (!cr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(cr.diagnostics());
            }
            const size_t idx = type->compiled_properties_.size();
            type->compiled_properties_.push_back(CompiledNamedProgram{
                pname,
                std::move(cr.value().ast),
                std::move(cr.value().program),
            });
            type->property_index_[pname] = idx;
        }

        type->compiled_invariants_.reserve(type->flattened_def_.invariants.size());
        for (const auto& [iname, iast] : type->flattened_def_.invariants) {
            auto cr = compile_single_ast(*iast, NodeCategory::Expr, *schema, *engine, pm, prop_map, iname);
            if (!cr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(cr.diagnostics());
            }
            type->compiled_invariants_.push_back(CompiledNamedProgram{
                iname,
                std::move(cr.value().ast),
                std::move(cr.value().program),
            });
        }

        type->compiled_guards_.reserve(type->flattened_def_.transition_guards.size());
        for (const auto& [gname, gast] : type->flattened_def_.transition_guards) {
            auto cr = compile_single_ast(*gast, NodeCategory::Expr, *schema, *engine, pm, prop_map, gname);
            if (!cr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(cr.diagnostics());
            }
            type->compiled_guards_.push_back(CompiledNamedProgram{
                gname,
                std::move(cr.value().ast),
                std::move(cr.value().program),
            });
        }

        auto compile_method = [&](const ActiveMethodDef& mdef, std::string_view fallback_name)
            -> Result<CompiledMethod> {
            CompiledMethod cm;
            cm.name = mdef.name.empty() ? std::string(fallback_name) : mdef.name;
            cm.description = mdef.description;
            if (mdef.precondition) {
                auto pr = compile_single_ast(
                    *mdef.precondition, NodeCategory::Expr, *schema, *engine, pm, prop_map, cm.name);
                if (!pr.ok()) {
                    return Result<CompiledMethod>::failure(pr.diagnostics());
                }
                cm.precondition_ast = std::move(pr.value().ast);
                cm.precondition = std::move(pr.value().program);
            }
            auto br = compile_single_ast(
                *mdef.body, NodeCategory::Stmt, *schema, *engine, pm, prop_map, cm.name);
            if (!br.ok()) {
                return Result<CompiledMethod>::failure(br.diagnostics());
            }
            cm.body_ast = std::move(br.value().ast);
            cm.body = std::move(br.value().program);
            return Result<CompiledMethod>::success(std::move(cm));
        };

        if (type->flattened_def_.constructor.has_value()) {
            auto cr = compile_method(*type->flattened_def_.constructor, "$constructor");
            if (!cr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(cr.diagnostics());
            }
            type->compiled_constructor_.emplace(std::move(cr.value()));
        }

        type->compiled_methods_.reserve(type->flattened_def_.methods.size());
        type->method_index_.reserve(type->flattened_def_.methods.size());
        for (const ActiveMethodDef& mdef : type->flattened_def_.methods) {
            auto cr = compile_method(mdef, mdef.name);
            if (!cr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(cr.diagnostics());
            }
            const size_t idx = type->compiled_methods_.size();
            type->compiled_methods_.push_back(std::move(cr.value()));
            type->method_index_[mdef.name] = idx;
        }

        type->compiled_migrations_.reserve(type->flattened_def_.migrations.size());
        type->migration_index_.reserve(type->flattened_def_.migrations.size());
        for (const auto& [from_ver, mast] : type->flattened_def_.migrations) {
            auto cr = compile_single_ast(*mast, NodeCategory::Stmt, *schema, *engine, pm, prop_map, from_ver);
            if (!cr.ok()) {
                return Result<std::shared_ptr<const ActiveType>>::failure(cr.diagnostics());
            }
            const size_t idx = type->compiled_migrations_.size();
            type->compiled_migrations_.push_back(CompiledNamedProgram{
                from_ver,
                std::move(cr.value().ast),
                std::move(cr.value().program),
            });
            type->migration_index_[from_ver] = idx;
        }

        // 6. Compute deterministic FNV-1a 64-bit type fingerprint over canonicalized content
        Fnv1a64 h;
        h.update_string("dendron.active_type.v1");
        h.update_string(type->flattened_def_.name);
        h.update_string(type->flattened_def_.version);

        // Canonicalized fields sorted by name
        {
            std::vector<const FieldSpec*> sorted_fields;
            sorted_fields.reserve(type->flattened_def_.fields.size());
            for (const FieldSpec& fs : type->flattened_def_.fields) {
                sorted_fields.push_back(&fs);
            }
            std::sort(sorted_fields.begin(), sorted_fields.end(), [](const FieldSpec* a, const FieldSpec* b) {
                return a->name < b->name;
            });
            h.update_u64(static_cast<uint64_t>(sorted_fields.size()));
            for (const FieldSpec* fs : sorted_fields) {
                hash_field_spec(h, *fs, *schema);
            }
        }

        auto hash_named_programs = [&](const std::vector<CompiledNamedProgram>& progs) {
            std::vector<const CompiledNamedProgram*> sorted;
            sorted.reserve(progs.size());
            for (const CompiledNamedProgram& p : progs) {
                sorted.push_back(&p);
            }
            std::sort(sorted.begin(), sorted.end(), [](const CompiledNamedProgram* a, const CompiledNamedProgram* b) {
                return a->name < b->name;
            });
            h.update_u64(static_cast<uint64_t>(sorted.size()));
            for (const CompiledNamedProgram* p : sorted) {
                h.update_string(p->name);
                hash_ast_module(h, p->ast, *schema);
            }
        };

        hash_named_programs(type->compiled_invariants_);
        hash_named_programs(type->compiled_properties_);
        hash_named_programs(type->compiled_guards_);

        h.update_u8(type->compiled_constructor_.has_value() ? 1u : 0u);
        if (type->compiled_constructor_.has_value()) {
            hash_ast_module(h, type->compiled_constructor_->precondition_ast, *schema);
            hash_ast_module(h, type->compiled_constructor_->body_ast, *schema);
        }

        {
            std::vector<const CompiledMethod*> sorted_methods;
            sorted_methods.reserve(type->compiled_methods_.size());
            for (const CompiledMethod& m : type->compiled_methods_) {
                sorted_methods.push_back(&m);
            }
            std::sort(sorted_methods.begin(), sorted_methods.end(), [](const CompiledMethod* a, const CompiledMethod* b) {
                return a->name < b->name;
            });
            h.update_u64(static_cast<uint64_t>(sorted_methods.size()));
            for (const CompiledMethod* m : sorted_methods) {
                h.update_string(m->name);
                hash_ast_module(h, m->precondition_ast, *schema);
                hash_ast_module(h, m->body_ast, *schema);
            }
        }

        hash_named_programs(type->compiled_migrations_);
        type->type_fingerprint_ = h.finish();

        return Result<std::shared_ptr<const ActiveType>>::success(std::move(type));
    } catch (const lite3cpp::exception& e) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, e.what()));
    } catch (const std::exception& e) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::DomainValidationFailed, e.what()));
    } catch (...) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::DomainValidationFailed, "Unknown exception compiling ActiveType"));
    }
}

ActiveValidationResult ActiveType::validate_shape(lite3cpp::BufferView view) const noexcept {
    try {
        if (!is_valid_object_view(view)) {
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Root Lite3 buffer is not a valid Object",
            };
        }

        for (const CompiledFieldSpec& cf : compiled_fields_) {
            size_t cur_ofs = 0;
            bool parent_ok = true;
            const size_t seg_count = cf.hashed_segments.size();
            for (size_t i = 0; i + 1 < seg_count; ++i) {
                const auto next_ofs = view.try_get_obj(cur_ofs, cf.hashed_segments[i]);
                if (!next_ofs.has_value()) {
                    parent_ok = false;
                    break;
                }
                cur_ofs = *next_ofs;
            }

            if (!parent_ok) {
                if (cf.spec.required) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::MissingRequiredAttr,
                        cf.spec.name,
                        "Required dotted field parent object is missing",
                    };
                }
                continue;
            }

            const lite3cpp::ViewValue vv = view.try_get_value(cur_ofs, cf.hashed_segments.back());
            if (!vv.valid() || vv.type == Type::Null) {
                if (cf.spec.required) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::MissingRequiredAttr,
                        cf.spec.name,
                        "Required field is missing or null",
                    };
                }
                continue;
            }

            switch (cf.spec.type) {
                case kTypeAny:
                    break;
                case kTypeBool:
                    if (vv.type != Type::Bool) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected bool"};
                    }
                    break;
                case kTypeInt64:
                    if (vv.type != Type::Int64) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected int64"};
                    }
                    break;
                case kTypeFloat64:
                    if (vv.type != Type::Float64 && vv.type != Type::Int64) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected float64"};
                    }
                    break;
                case kTypeString:
                    if (vv.type != Type::String) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected string"};
                    }
                    break;
                case kTypeBytes:
                    if (vv.type != Type::Bytes) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected bytes"};
                    }
                    break;
                case kTypeMap:
                    if (vv.type != Type::Object) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected object"};
                    }
                    break;
                case kTypeList:
                    if (vv.type != Type::Array) {
                        return ActiveValidationResult{
                            false, ErrorCode::TypeMismatch, cf.spec.name, "Expected array"};
                    }
                    break;
                default:
                    return ActiveValidationResult{
                        false, ErrorCode::TypeMismatch, cf.spec.name, "Unsupported field type"};
            }

            // Enum constraint (applies to string values, or rejects non-string on kTypeAny with enum)
            if (!cf.spec.enum_values.empty()) {
                if (vv.type != Type::String) {
                    return ActiveValidationResult{
                        false, ErrorCode::TypeMismatch, cf.spec.name, "Expected string for enum field"};
                }
                bool matched = false;
                for (const std::string& allowed : cf.spec.enum_values) {
                    if (vv.str == allowed) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::EnumConstraintViolation,
                        cf.spec.name,
                        "Value is not in allowed enum set",
                    };
                }
            }

            // Int64 bounds
            if (vv.type == Type::Int64) {
#ifdef DENDRON_USE_TELOS
                const int32_t ir = dendron_active_check_i64_range(
                    vv.scalar.i64,
                    cf.spec.min_i64.has_value() ? 1 : 0,
                    cf.spec.min_i64.value_or(0),
                    cf.spec.max_i64.has_value() ? 1 : 0,
                    cf.spec.max_i64.value_or(0));
                if (ir == 1) {
                    return ActiveValidationResult{
                        false, ErrorCode::DomainValidationFailed, cf.spec.name,
                        "Int64 value below min_i64"};
                }
                if (ir == 2) {
                    return ActiveValidationResult{
                        false, ErrorCode::DomainValidationFailed, cf.spec.name,
                        "Int64 value above max_i64"};
                }
#else
                if (cf.spec.min_i64.has_value() && vv.scalar.i64 < *cf.spec.min_i64) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::DomainValidationFailed,
                        cf.spec.name,
                        "Int64 value below min_i64",
                    };
                }
                if (cf.spec.max_i64.has_value() && vv.scalar.i64 > *cf.spec.max_i64) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::DomainValidationFailed,
                        cf.spec.name,
                        "Int64 value above max_i64",
                    };
                }
#endif
            }

            // Float64 bounds (also applies to Int64 promoted to double for kTypeFloat64 / kTypeAny)
            if ((cf.spec.min_f64.has_value() || cf.spec.max_f64.has_value()) &&
                (vv.type == Type::Float64 || vv.type == Type::Int64)) {
                const double d =
                    (vv.type == Type::Float64) ? vv.scalar.f64 : static_cast<double>(vv.scalar.i64);
#ifdef DENDRON_USE_TELOS
                const int32_t fr = dendron_active_check_f64_range(
                    d,
                    cf.spec.min_f64.has_value() ? 1 : 0,
                    cf.spec.min_f64.value_or(0.0),
                    cf.spec.max_f64.has_value() ? 1 : 0,
                    cf.spec.max_f64.value_or(0.0));
                if (fr == 3) {
                    return ActiveValidationResult{
                        false, ErrorCode::DomainValidationFailed, cf.spec.name,
                        "Float64 value is NaN"};
                }
                if (fr == 1) {
                    return ActiveValidationResult{
                        false, ErrorCode::DomainValidationFailed, cf.spec.name,
                        "Float64 value below min_f64"};
                }
                if (fr == 2) {
                    return ActiveValidationResult{
                        false, ErrorCode::DomainValidationFailed, cf.spec.name,
                        "Float64 value above max_f64"};
                }
#else
                if (std::isnan(d)) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::DomainValidationFailed,
                        cf.spec.name,
                        "Float64 value is NaN",
                    };
                }
                if (cf.spec.min_f64.has_value() && d < *cf.spec.min_f64) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::DomainValidationFailed,
                        cf.spec.name,
                        "Float64 value below min_f64",
                    };
                }
                if (cf.spec.max_f64.has_value() && d > *cf.spec.max_f64) {
                    return ActiveValidationResult{
                        false,
                        ErrorCode::DomainValidationFailed,
                        cf.spec.name,
                        "Float64 value above max_f64",
                    };
                }
#endif
            }
        }

        // Zero heap allocations on success path (default empty std::strings)
        return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
    } catch (...) {
        return ActiveValidationResult{
            false,
            ErrorCode::WireDecodeError,
            {},
            "Exception during shape validation",
        };
    }
}

ActiveValidationResult ActiveType::validate(lite3cpp::BufferView view,
                                            EvalFrame& frame,
                                            lite3cpp::BufferView ctx) const noexcept {
    try {
        if (!ctx.empty() && !is_valid_object_view(ctx)) {
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Context Lite3 buffer is not a valid Object",
            };
        }

        ActiveValidationResult shape = validate_shape(view);
        if (!shape.ok) {
            return shape;
        }

        if (compiled_invariants_.empty()) {
            return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
        }

        LensContext lctx{view, nullptr, ctx};
        HostContext host;
        host.set(kLensContextHostSlot, &lctx);

        for (const CompiledNamedProgram& inv : compiled_invariants_) {
            frame.reset();
            const ExecResult r = BytecodeVM::run(*inv.program, frame, host, limits_);
            if (!r.ok()) {
                return ActiveValidationResult{
                    false,
                    r.error,
                    inv.name,
                    "Invariant evaluation failed",
                };
            }
            if (r.value.tag() != ValueTag::Bool) {
                return ActiveValidationResult{
                    false,
                    ErrorCode::TypeMismatch,
                    inv.name,
                    "Invariant did not return a bool",
                };
            }
            if (!r.value.as_bool()) {
                return ActiveValidationResult{
                    false,
                    ErrorCode::DomainValidationFailed,
                    inv.name,
                    "Invariant violated",
                };
            }
        }

        return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
    } catch (...) {
        return ActiveValidationResult{
            false,
            ErrorCode::WireDecodeError,
            {},
            "Exception during ActiveType validation",
        };
    }
}

ExecResult ActiveType::eval_property(lite3cpp::BufferView view,
                                     std::string_view prop_name,
                                     EvalFrame& frame,
                                     lite3cpp::BufferView ctx) const noexcept {
    ExecResult err;
    err.signal = ExecSignal::Error;
    err.value = Value::null();
    err.error = ErrorCode::WireDecodeError;
    err.error_node = kInvalidNode;

    try {
        if (!is_valid_object_view(view)) {
            return err;
        }
        if (!ctx.empty() && !is_valid_object_view(ctx)) {
            return err;
        }

        const auto it = property_index_.find(prop_name);
        if (it == property_index_.end()) {
            err.error = ErrorCode::UnknownOp;
            return err;
        }

        const CompiledNamedProgram& prop = compiled_properties_[it->second];
        if (!prop.program) {
            err.error = ErrorCode::MissingHandler;
            return err;
        }

        frame.reset();
        LensContext lctx{view, nullptr, ctx};
        HostContext host;
        host.set(kLensContextHostSlot, &lctx);

        return BytecodeVM::run(*prop.program, frame, host, limits_);
    } catch (...) {
        return err;
    }
}

ActiveValidationResult ActiveType::create_object(lite3cpp::Buffer& out,
                                                 EvalFrame& frame,
                                                 lite3cpp::BufferView args_ctx,
                                                 bool stamp_type_tags) const noexcept {
    const bool aliased = view_overlaps_buffer(args_ctx, out);
    try {
        if (aliased) {
            return ActiveValidationResult{
                false,
                ErrorCode::DomainValidationFailed,
                compiled_constructor_ ? compiled_constructor_->name : std::string("$constructor"),
                "Input args_ctx view aliases output buffer",
            };
        }

        if (!args_ctx.empty() && !is_valid_object_view(args_ctx)) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Constructor args_ctx is not a valid Lite3 Object",
            };
        }

        const BufferView empty_in = empty_object_view();

        if (compiled_constructor_.has_value()) {
            const CompiledMethod& ctor = *compiled_constructor_;
            if (ctor.precondition) {
                frame.reset();
                LensContext pre_lctx{empty_in, nullptr, args_ctx};
                ActiveContext pre_actx{empty_in, empty_in};
                HostContext host;
                host.set(kLensContextHostSlot, &pre_lctx);
                host.set(kActiveContextHostSlot, &pre_actx);

                const ExecResult pr = BytecodeVM::run(*ctor.precondition, frame, host, limits_);
                if (!pr.ok()) {
                    out.clear();
                    return ActiveValidationResult{
                        false,
                        pr.error,
                        ctor.name,
                        "Constructor precondition evaluation failed",
                    };
                }
                if (pr.value.tag() != ValueTag::Bool) {
                    out.clear();
                    return ActiveValidationResult{
                        false,
                        ErrorCode::TypeMismatch,
                        ctor.name,
                        "Constructor precondition did not return a bool",
                    };
                }
                if (!pr.value.as_bool()) {
                    out.clear();
                    return ActiveValidationResult{
                        false,
                        ErrorCode::DomainValidationFailed,
                        ctor.name,
                        "Constructor precondition failed",
                    };
                }
            }
            if (!ctor.body) {
                out.clear();
                return ActiveValidationResult{
                    false,
                    ErrorCode::MissingHandler,
                    ctor.name,
                    "Constructor body program is missing",
                };
            }
        }

        out.clear();
        out.init_object();

        if (compiled_constructor_.has_value()) {
            const CompiledMethod& ctor = *compiled_constructor_;
            frame.reset();
            LensContext body_lctx{empty_in, &out, args_ctx};
            ActiveContext body_actx{empty_in, empty_in};
            HostContext host;
            host.set(kLensContextHostSlot, &body_lctx);
            host.set(kActiveContextHostSlot, &body_actx);

            const ExecResult br = BytecodeVM::run(*ctor.body, frame, host, limits_);
            if (!br.ok()) {
                out.clear();
                return ActiveValidationResult{
                    false,
                    br.error,
                    ctor.name,
                    "Constructor body execution failed",
                };
            }
        }

        if (stamp_type_tags) {
            stamp_tags(out, qualified_name_, type_fingerprint_);
        }

        ActiveValidationResult vr = validate(out.view(), frame, args_ctx);
        if (!vr.ok) {
            out.clear();
            return vr;
        }

        return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
    } catch (...) {
        if (!aliased) {
            out.clear();
        }
        return ActiveValidationResult{
            false,
            ErrorCode::WireDecodeError,
            {},
            "Exception during ActiveType::create_object",
        };
    }
}

ActiveValidationResult ActiveType::can_transition(lite3cpp::BufferView old_view,
                                                  lite3cpp::BufferView new_view,
                                                  EvalFrame& frame,
                                                  lite3cpp::BufferView ctx) const noexcept {
    try {
        if (!is_valid_object_view(old_view)) {
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Old Lite3 buffer is not a valid Object",
            };
        }
        if (!is_valid_object_view(new_view)) {
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "New Lite3 buffer is not a valid Object",
            };
        }
        if (!ctx.empty() && !is_valid_object_view(ctx)) {
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Context Lite3 buffer is not a valid Object",
            };
        }

        if (compiled_guards_.empty()) {
            return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
        }

        LensContext lctx{new_view, nullptr, ctx};
        ActiveContext actx{old_view, new_view};
        HostContext host;
        host.set(kLensContextHostSlot, &lctx);
        host.set(kActiveContextHostSlot, &actx);

        for (const CompiledNamedProgram& guard : compiled_guards_) {
            if (!guard.program) {
                return ActiveValidationResult{
                    false,
                    ErrorCode::MissingHandler,
                    guard.name,
                    "Transition guard program is missing",
                };
            }
            frame.reset();
            const ExecResult r = BytecodeVM::run(*guard.program, frame, host, limits_);
            if (!r.ok()) {
                return ActiveValidationResult{
                    false,
                    r.error,
                    guard.name,
                    "Transition guard evaluation failed",
                };
            }
            if (r.value.tag() != ValueTag::Bool) {
                return ActiveValidationResult{
                    false,
                    ErrorCode::TypeMismatch,
                    guard.name,
                    "Transition guard did not return a bool",
                };
            }
            if (!r.value.as_bool()) {
                return ActiveValidationResult{
                    false,
                    ErrorCode::DomainValidationFailed,
                    guard.name,
                    "Transition guard violated",
                };
            }
        }

        return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
    } catch (...) {
        return ActiveValidationResult{
            false,
            ErrorCode::WireDecodeError,
            {},
            "Exception during ActiveType::can_transition",
        };
    }
}

ActiveValidationResult ActiveType::invoke_method(lite3cpp::BufferView old_view,
                                                 std::string_view method_name,
                                                 lite3cpp::Buffer& out,
                                                 EvalFrame& frame,
                                                 lite3cpp::BufferView ctx) const noexcept {
    const bool aliased = view_overlaps_buffer(old_view, out) || view_overlaps_buffer(ctx, out);
    try {
        if (aliased) {
            return ActiveValidationResult{
                false,
                ErrorCode::DomainValidationFailed,
                std::string(method_name),
                "Input view aliases output buffer",
            };
        }

        if (!is_valid_object_view(old_view)) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Input Lite3 buffer is not a valid Object",
            };
        }
        if (!ctx.empty() && !is_valid_object_view(ctx)) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Context Lite3 buffer is not a valid Object",
            };
        }

        const auto it = method_index_.find(method_name);
        if (it == method_index_.end()) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::UnknownOp,
                std::string(method_name),
                "Unknown ActiveType method",
            };
        }

        const CompiledMethod& method = compiled_methods_[it->second];
        if (method.precondition) {
            frame.reset();
            LensContext pre_lctx{old_view, nullptr, ctx};
            ActiveContext pre_actx{old_view, old_view};
            HostContext host;
            host.set(kLensContextHostSlot, &pre_lctx);
            host.set(kActiveContextHostSlot, &pre_actx);

            const ExecResult pr = BytecodeVM::run(*method.precondition, frame, host, limits_);
            if (!pr.ok()) {
                out.clear();
                return ActiveValidationResult{
                    false,
                    pr.error,
                    method.name,
                    "Method precondition evaluation failed",
                };
            }
            if (pr.value.tag() != ValueTag::Bool) {
                out.clear();
                return ActiveValidationResult{
                    false,
                    ErrorCode::TypeMismatch,
                    method.name,
                    "Method precondition did not return a bool",
                };
            }
            if (!pr.value.as_bool()) {
                out.clear();
                return ActiveValidationResult{
                    false,
                    ErrorCode::DomainValidationFailed,
                    method.name,
                    "Method precondition failed",
                };
            }
        }

        if (!method.body) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::MissingHandler,
                method.name,
                "Method body program is missing",
            };
        }

        out.clear();
        out.init_object();

        frame.reset();
        LensContext body_lctx{old_view, &out, ctx};
        ActiveContext body_actx{old_view, old_view};
        HostContext host;
        host.set(kLensContextHostSlot, &body_lctx);
        host.set(kActiveContextHostSlot, &body_actx);

        const ExecResult br = BytecodeVM::run(*method.body, frame, host, limits_);
        if (!br.ok()) {
            out.clear();
            return ActiveValidationResult{
                false,
                br.error,
                method.name,
                "Method body execution failed",
            };
        }

        if (has_type_tags(old_view)) {
            stamp_tags(out, qualified_name_, type_fingerprint_);
        }

        ActiveValidationResult vr = validate(out.view(), frame, ctx);
        if (!vr.ok) {
            out.clear();
            return vr;
        }

        ActiveValidationResult gr = can_transition(old_view, out.view(), frame, ctx);
        if (!gr.ok) {
            out.clear();
            return gr;
        }

        return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
    } catch (...) {
        if (!aliased) {
            out.clear();
        }
        return ActiveValidationResult{
            false,
            ErrorCode::WireDecodeError,
            {},
            "Exception during ActiveType::invoke_method",
        };
    }
}

ActiveValidationResult ActiveType::migrate(lite3cpp::BufferView old_view,
                                           std::string_view from_version,
                                           lite3cpp::Buffer& out,
                                           EvalFrame& frame,
                                           lite3cpp::BufferView ctx) const noexcept {
    const bool aliased = view_overlaps_buffer(old_view, out) || view_overlaps_buffer(ctx, out);
    try {
        if (aliased) {
            return ActiveValidationResult{
                false,
                ErrorCode::DomainValidationFailed,
                std::string(from_version),
                "Input view aliases output buffer",
            };
        }

        if (!is_valid_object_view(old_view)) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Input Lite3 buffer is not a valid Object",
            };
        }
        if (!ctx.empty() && !is_valid_object_view(ctx)) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::WireDecodeError,
                {},
                "Context Lite3 buffer is not a valid Object",
            };
        }

        const auto it = migration_index_.find(from_version);
        if (it == migration_index_.end()) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::UnknownOp,
                std::string(from_version),
                "No migration defined for source version",
            };
        }

        const CompiledNamedProgram& mig = compiled_migrations_[it->second];
        if (!mig.program) {
            out.clear();
            return ActiveValidationResult{
                false,
                ErrorCode::MissingHandler,
                mig.name,
                "Migration program is missing",
            };
        }

        out.clear();
        out.init_object();

        frame.reset();
        LensContext lctx{old_view, &out, ctx};
        ActiveContext actx{old_view, old_view};
        HostContext host;
        host.set(kLensContextHostSlot, &lctx);
        host.set(kActiveContextHostSlot, &actx);

        const ExecResult mr = BytecodeVM::run(*mig.program, frame, host, limits_);
        if (!mr.ok()) {
            out.clear();
            return ActiveValidationResult{
                false,
                mr.error,
                mig.name,
                "Migration execution failed",
            };
        }

        if (has_type_tags(old_view)) {
            stamp_tags(out, qualified_name_, type_fingerprint_);
        }

        ActiveValidationResult vr = validate(out.view(), frame, ctx);
        if (!vr.ok) {
            out.clear();
            return vr;
        }

        return ActiveValidationResult{true, ErrorCode::Ok, {}, {}};
    } catch (...) {
        if (!aliased) {
            out.clear();
        }
        return ActiveValidationResult{
            false,
            ErrorCode::WireDecodeError,
            {},
            "Exception during ActiveType::migrate",
        };
    }
}

size_t ActiveType::max_program_bytecode_ops() const noexcept {
    size_t max_ops = 0;
    auto consider = [&](const std::shared_ptr<const BytecodeProgram>& p) noexcept {
        if (p && p->code.size() > max_ops) {
            max_ops = p->code.size();
        }
    };
    for (const CompiledNamedProgram& c : compiled_invariants_) consider(c.program);
    for (const CompiledNamedProgram& c : compiled_properties_) consider(c.program);
    for (const CompiledNamedProgram& c : compiled_guards_) consider(c.program);
    if (compiled_constructor_.has_value()) {
        consider(compiled_constructor_->precondition);
        consider(compiled_constructor_->body);
    }
    for (const CompiledMethod& m : compiled_methods_) {
        consider(m.precondition);
        consider(m.body);
    }
    for (const CompiledNamedProgram& c : compiled_migrations_) consider(c.program);
    return max_ops;
}

size_t ActiveType::total_bytecode_ops() const noexcept {
    size_t total = 0;
    auto add = [&](const std::shared_ptr<const BytecodeProgram>& p) noexcept {
        if (p) {
            total += p->code.size();
        }
    };
    for (const CompiledNamedProgram& c : compiled_invariants_) add(c.program);
    for (const CompiledNamedProgram& c : compiled_properties_) add(c.program);
    for (const CompiledNamedProgram& c : compiled_guards_) add(c.program);
    if (compiled_constructor_.has_value()) {
        add(compiled_constructor_->precondition);
        add(compiled_constructor_->body);
    }
    for (const CompiledMethod& m : compiled_methods_) {
        add(m.precondition);
        add(m.body);
    }
    for (const CompiledNamedProgram& c : compiled_migrations_) add(c.program);
    return total;
}

// ============================================================================
// ActiveTypeRegistry
// ============================================================================

bool ActiveTypeRegistry::register_type(std::shared_ptr<const ActiveType> type) {
    if (!type || type->name().empty() || type->version().empty()) {
        return false;
    }

    std::unique_lock lock(mu_);
    const std::string& qname = type->qualified_name();

    if (auto old_it = by_name_ver_.find(qname); old_it != by_name_ver_.end()) {
        const auto old_type = old_it->second;
        const uint64_t old_fp = old_type->type_fingerprint();
        old_it->second = type;

        if (auto fp_it = by_fp_.find(old_fp); fp_it != by_fp_.end() && fp_it->second == old_type) {
            by_fp_.erase(fp_it);
            for (const auto& [k, v] : by_name_ver_) {
                if (v->type_fingerprint() == old_fp) {
                    by_fp_[old_fp] = v;
                    break;
                }
            }
        }
    } else {
        by_name_ver_.emplace(qname, type);
    }

    by_fp_[type->type_fingerprint()] = type;

    auto lat_it = latest_by_name_.find(type->name());
    if (lat_it == latest_by_name_.end() ||
        compare_versions(type->version(), lat_it->second->version()) >= 0) {
        latest_by_name_[type->name()] = type;
    }

    return true;
}

bool ActiveTypeRegistry::unregister_type(std::string_view name, std::string_view version) {
    if (name.empty() || version.empty()) {
        return false;
    }

    std::unique_lock lock(mu_);

    std::array<char, 128> stack_buf{};
    std::string heap_buf;
    std::string_view qname;
    const size_t total = name.size() + 1 + version.size();
    if (total <= stack_buf.size()) {
        std::memcpy(stack_buf.data(), name.data(), name.size());
        stack_buf[name.size()] = '@';
        std::memcpy(stack_buf.data() + name.size() + 1, version.data(), version.size());
        qname = std::string_view(stack_buf.data(), total);
    } else {
        heap_buf.reserve(total);
        heap_buf.append(name);
        heap_buf.push_back('@');
        heap_buf.append(version);
        qname = heap_buf;
    }

    auto it = by_name_ver_.find(qname);
    if (it == by_name_ver_.end()) {
        return false;
    }

    const std::shared_ptr<const ActiveType> removed = std::move(it->second);
    by_name_ver_.erase(it);

    const uint64_t fp = removed->type_fingerprint();
    if (auto fp_it = by_fp_.find(fp); fp_it != by_fp_.end() && fp_it->second == removed) {
        by_fp_.erase(fp_it);
        for (const auto& [k, v] : by_name_ver_) {
            if (v->type_fingerprint() == fp) {
                by_fp_[fp] = v;
                break;
            }
        }
    }

    auto lat_it = latest_by_name_.find(name);
    if (lat_it != latest_by_name_.end() && lat_it->second == removed) {
        std::shared_ptr<const ActiveType> best;
        for (const auto& [k, v] : by_name_ver_) {
            if (v->name() == name) {
                if (!best || compare_versions(v->version(), best->version()) > 0) {
                    best = v;
                }
            }
        }
        if (best) {
            lat_it->second = std::move(best);
        } else {
            latest_by_name_.erase(lat_it);
        }
    }

    return true;
}

std::shared_ptr<const ActiveType> ActiveTypeRegistry::find_by_name_version(
    std::string_view name_version) const {
    std::shared_lock lock(mu_);
    const auto it = by_name_ver_.find(name_version);
    return it != by_name_ver_.end() ? it->second : nullptr;
}

std::shared_ptr<const ActiveType> ActiveTypeRegistry::find_by_name_version(
    std::string_view name,
    std::string_view version) const {
    if (name.empty() || version.empty()) {
        return nullptr;
    }
    std::array<char, 128> stack_buf{};
    const size_t total = name.size() + 1 + version.size();
    if (total <= stack_buf.size()) {
        std::memcpy(stack_buf.data(), name.data(), name.size());
        stack_buf[name.size()] = '@';
        std::memcpy(stack_buf.data() + name.size() + 1, version.data(), version.size());
        return find_by_name_version(std::string_view(stack_buf.data(), total));
    }
    std::string heap_buf;
    heap_buf.reserve(total);
    heap_buf.append(name);
    heap_buf.push_back('@');
    heap_buf.append(version);
    return find_by_name_version(heap_buf);
}

std::shared_ptr<const ActiveType> ActiveTypeRegistry::find_latest(std::string_view name) const {
    std::shared_lock lock(mu_);
    const auto it = latest_by_name_.find(name);
    return it != latest_by_name_.end() ? it->second : nullptr;
}

std::shared_ptr<const ActiveType> ActiveTypeRegistry::find_by_fingerprint(uint64_t fp) const {
    std::shared_lock lock(mu_);
    const auto it = by_fp_.find(fp);
    return it != by_fp_.end() ? it->second : nullptr;
}

std::shared_ptr<const ActiveType> ActiveTypeRegistry::resolve_from_buffer(
    lite3cpp::BufferView view) const {
    try {
        if (!is_valid_object_view(view)) {
            return nullptr;
        }
        static constexpr HashedKey kHkFp("__fp");
        static constexpr HashedKey kHkType("__type");

        const auto fp_opt = view.try_get_i64(0, kHkFp);
        std::shared_lock lock(mu_);
        if (fp_opt.has_value()) {
            const auto it = by_fp_.find(static_cast<uint64_t>(*fp_opt));
            if (it != by_fp_.end()) {
                return it->second;
            }
        }

        const auto type_opt = view.try_get_str(0, kHkType);
        if (type_opt.has_value() && !type_opt->empty()) {
            if (type_opt->find('@') != std::string_view::npos) {
                const auto it = by_name_ver_.find(*type_opt);
                if (it != by_name_ver_.end()) {
                    return it->second;
                }
            } else {
                const auto it = latest_by_name_.find(*type_opt);
                if (it != latest_by_name_.end()) {
                    return it->second;
                }
            }
        }
        return nullptr;
    } catch (...) {
        return nullptr;
    }
}

std::vector<std::shared_ptr<const ActiveType>> ActiveTypeRegistry::list_types() const {
    std::shared_lock lock(mu_);
    std::vector<std::shared_ptr<const ActiveType>> out;
    out.reserve(by_name_ver_.size());
    for (const auto& [k, v] : by_name_ver_) {
        out.push_back(v);
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a->qualified_name() < b->qualified_name();
    });
    return out;
}

size_t ActiveTypeRegistry::size() const {
    std::shared_lock lock(mu_);
    return by_name_ver_.size();
}

void ActiveTypeRegistry::clear() {
    std::unique_lock lock(mu_);
    by_name_ver_.clear();
    by_fp_.clear();
    latest_by_name_.clear();
}

}  // namespace dendron
