#include "dendron/active_lite3.hpp"

#include "dendron/dialects.hpp"

#include "exception.hpp"
#include "node.hpp"

#include <algorithm>
#include <array>
#include <cassert>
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

}  // namespace dendron
