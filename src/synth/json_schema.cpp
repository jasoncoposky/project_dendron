#include "dendron/synth.hpp"

#include <algorithm>
#include <charconv>
#include <cinttypes>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

inline constexpr uint32_t kMaxInlineDepth = 16;
inline constexpr std::string_view kDraft202012SchemaUri =
    "https://json-schema.org/draft/2020-12/schema";

Diagnostic make_error(ErrorCode code, std::string message) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(message);
    d.node_id = kInvalidNode;
    return d;
}

std::string format_fingerprint_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

std::string sanitize_ident(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_';
        out.push_back(ok ? c : '_');
    }
    return out;
}

// ============================================================================
// Minimal Deterministic JSON Writer (Zero External Dependencies)
// ============================================================================

class JsonWriter {
public:
    explicit JsonWriter(size_t reserve_bytes = 2048) { out_.reserve(reserve_bytes); }

    void raw(std::string_view sv) { out_.append(sv); }
    void ch(char c) { out_.push_back(c); }

    void str(std::string_view sv) {
        out_.push_back('"');
        for (unsigned char c : sv) {
            switch (c) {
                case '"':  out_.append("\\\""); break;
                case '\\': out_.append("\\\\"); break;
                case '\b': out_.append("\\b"); break;
                case '\f': out_.append("\\f"); break;
                case '\n': out_.append("\\n"); break;
                case '\r': out_.append("\\r"); break;
                case '\t': out_.append("\\t"); break;
                default:
                    if (c < 0x20u) {
                        char esc[7];
                        std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
                        out_.append(esc, 6);
                    } else {
                        out_.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out_.push_back('"');
    }

    void key(std::string_view k) {
        str(k);
        out_.push_back(':');
    }

    void boolean(bool v) { out_.append(v ? "true" : "false"); }

    void i64(int64_t v) {
        char buf[32];
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) {
            out_.append(buf, static_cast<size_t>(ptr - buf));
        }
    }

    void u64(uint64_t v) {
        char buf[32];
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) {
            out_.append(buf, static_cast<size_t>(ptr - buf));
        }
    }

    void f64(double v) {
        if (!std::isfinite(v)) {
            out_.append("null");
            return;
        }
        if (v == 0.0) {
            v = 0.0;  // normalize -0.0
        }
        char buf[64];
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec != std::errc{}) {
            out_.append("0.0");
            return;
        }
        const std::string_view sv(buf, static_cast<size_t>(ptr - buf));
        out_.append(sv);
        if (sv.find_first_of(".eE") == std::string_view::npos) {
            out_.append(".0");
        }
    }

    void value(const Value& v) {
        switch (v.type_id()) {
            case kTypeVoid:
                out_.append("null");
                break;
            case kTypeBool:
                boolean(v.as_bool());
                break;
            case kTypeInt64:
                i64(v.as_i64());
                break;
            case kTypeFloat64:
                f64(v.as_f64());
                break;
            case kTypeString:
                str(v.as_string_view());
                break;
            case kTypeBytes: {
                const BytesView bv = v.as_bytes_view();
                str(base64_encode(std::span<const uint8_t>(bv.data, bv.size)));
                break;
            }
            case kTypeList: {
                ch('[');
                if (const auto& list = v.as_list()) {
                    for (size_t i = 0; i < list->size(); ++i) {
                        if (i > 0) ch(',');
                        value((*list)[i]);
                    }
                }
                ch(']');
                break;
            }
            case kTypeMap: {
                ch('{');
                if (const auto& map = v.as_map()) {
                    for (size_t i = 0; i < map->size(); ++i) {
                        if (i > 0) ch(',');
                        key((*map)[i].first);
                        value((*map)[i].second);
                    }
                }
                ch('}');
                break;
            }
            default:
                out_.append("null");
                break;
        }
    }

    std::string finish() && { return std::move(out_); }

private:
    std::string out_;
};

// ============================================================================
// Type Stratification Helpers
// ============================================================================

struct BucketKey {
    NodeCategory category = NodeCategory::Expr;
    TypeId type = kTypeAny;

    bool operator==(const BucketKey&) const = default;
    bool operator<(const BucketKey& o) const noexcept {
        if (category != o.category) {
            return static_cast<uint8_t>(category) < static_cast<uint8_t>(o.category);
        }
        return type < o.type;
    }
};

struct BucketKeyHash {
    size_t operator()(const BucketKey& k) const noexcept {
        return (static_cast<size_t>(k.category) << 16u) | static_cast<size_t>(k.type);
    }
};

BucketKey normalize_bucket(NodeCategory cat, TypeId type) noexcept {
    if (cat == NodeCategory::Stmt &&
        (type == kTypeAny || type == kTypeStmt || type == kTypeVoid)) {
        return BucketKey{NodeCategory::Stmt, kTypeAny};
    }
    return BucketKey{cat, type};
}

std::string bucket_base_name(BucketKey bk, const Schema& schema) {
    std::string prefix = (bk.category == NodeCategory::Expr) ? "Expr_" : "Stmt_";
    switch (bk.type) {
        case kTypeAny:     return prefix + "Any";
        case kTypeBool:    return prefix + "Bool";
        case kTypeInt64:   return prefix + "Int64";
        case kTypeFloat64: return prefix + "Float64";
        case kTypeString:  return prefix + "String";
        case kTypeBytes:   return prefix + "Bytes";
        case kTypeList:    return prefix + "List";
        case kTypeMap:     return prefix + "Map";
        case kTypeVoid:    return prefix + "Void";
        case kTypeStmt:    return prefix + "Stmt";
        default: {
            const std::string_view tname = schema.type_name(bk.type);
            if (!tname.empty()) {
                return prefix + sanitize_ident(tname);
            }
            return prefix + "Type_" + std::to_string(bk.type);
        }
    }
}

std::string bucket_def_name(BucketKey bk, const Schema& schema, uint32_t max_depth, uint32_t depth) {
    const std::string base = bucket_base_name(bk, schema);
    if (max_depth == 0) {
        return base;
    }
    return "d" + std::to_string(depth) + "_" + base;
}

std::string op_def_name(const OpDef& op, uint32_t max_depth, uint32_t depth) {
    const std::string base = "op_" + sanitize_ident(op.name);
    if (max_depth == 0) {
        return base;
    }
    return "d" + std::to_string(depth) + "_" + base;
}

bool op_matches_bucket(const OpDef& op, BucketKey bk) noexcept {
    if (op.category != bk.category) {
        return false;
    }
    if (bk.type == kTypeAny) {
        return true;
    }
    if (op.return_type == kTypeAny) {
        return true;
    }
    return op.return_type == bk.type;
}

bool is_leaf_op(const OpDef& op) noexcept {
    if (op.children.mode == ChildSpec::Mode::Fixed) {
        for (const ChildSlot& slot : op.children.slots) {
            if (!slot.optional) {
                return false;
            }
        }
        return true;
    }
    return op.children.min_count == 0;
}

std::string_view json_type_for_attr(TypeId t) noexcept {
    switch (t) {
        case kTypeBool:    return "boolean";
        case kTypeInt64:   return "integer";
        case kTypeFloat64: return "number";
        case kTypeString:  return "string";
        case kTypeBytes:   return "string";
        case kTypeList:    return "array";
        case kTypeMap:     return "object";
        case kTypeVoid:    return "null";
        default:           return {};
    }
}

bool is_field_path_narrowing_op(std::string_view op_name) noexcept {
    return op_name == "lite3.lens.get" || op_name == "lite3.lens.has" ||
           op_name == "lite3.active.old_get" || op_name == "lite3.active.old_has" ||
           op_name == "lite3.active.new_get" || op_name == "lite3.active.new_has";
}

bool is_active_prop_narrowing_op(std::string_view op_name) noexcept {
    return op_name == "lite3.active.prop" || op_name == "lite3.active.old_prop" ||
           op_name == "lite3.active.new_prop";
}

std::vector<NodeCategory> resolve_root_categories(const SynthesisProfile& profile,
                                                  const std::vector<const OpDef*>& ops) {
    std::vector<NodeCategory> out;
    if (!profile.allowed_root_categories.empty()) {
        for (NodeCategory cat : profile.allowed_root_categories) {
            if (std::find(out.begin(), out.end(), cat) == out.end()) {
                out.push_back(cat);
            }
        }
        return out;
    }

    if (profile.expected_root_type == kTypeStmt) {
        out.push_back(NodeCategory::Stmt);
        return out;
    }
    if (profile.expected_root_type != kTypeAny) {
        out.push_back(NodeCategory::Expr);
        return out;
    }

    bool has_expr = false;
    bool has_stmt = false;
    for (const OpDef* op : ops) {
        if (op->category == NodeCategory::Expr) has_expr = true;
        if (op->category == NodeCategory::Stmt) has_stmt = true;
    }
    if (has_expr) out.push_back(NodeCategory::Expr);
    if (has_stmt) out.push_back(NodeCategory::Stmt);
    if (out.empty()) out.push_back(NodeCategory::Expr);
    return out;
}

std::vector<BucketKey> collect_buckets(const SynthesisProfile& profile,
                                       const Schema& schema,
                                       const std::vector<const OpDef*>& ops,
                                       const std::vector<NodeCategory>& root_cats) {
    std::unordered_set<BucketKey, BucketKeyHash> referenced;

    for (const OpDef* op : ops) {
        if (op->children.mode == ChildSpec::Mode::Fixed) {
            for (const ChildSlot& slot : op->children.slots) {
                referenced.insert(normalize_bucket(slot.category, slot.expected_type));
            }
        } else {
            referenced.insert(
                normalize_bucket(op->children.variadic_category, op->children.variadic_type));
        }
    }

    if (profile.artifact_kind == ArtifactKind::AstModule) {
        for (NodeCategory cat : root_cats) {
            const TypeId expected =
                (cat == NodeCategory::Stmt) ? kTypeAny : profile.expected_root_type;
            referenced.insert(normalize_bucket(cat, expected));
        }
    } else {
        // ActiveTypeSpec and CustomEnvelope commonly reference these core buckets.
        referenced.insert(BucketKey{NodeCategory::Expr, kTypeBool});
        referenced.insert(BucketKey{NodeCategory::Expr, kTypeAny});
        referenced.insert(BucketKey{NodeCategory::Stmt, kTypeAny});
    }

    std::vector<BucketKey> standard = {
        {NodeCategory::Expr, kTypeBool},
        {NodeCategory::Expr, kTypeInt64},
        {NodeCategory::Expr, kTypeFloat64},
        {NodeCategory::Expr, kTypeString},
        {NodeCategory::Expr, kTypeBytes},
        {NodeCategory::Expr, kTypeList},
        {NodeCategory::Expr, kTypeMap},
        {NodeCategory::Expr, kTypeAny},
        {NodeCategory::Stmt, kTypeAny},
    };
    for (const TypeInfo& custom : schema.custom_types()) {
        standard.push_back(BucketKey{NodeCategory::Expr, custom.id});
    }

    auto has_any_match = [&](BucketKey bk) {
        for (const OpDef* op : ops) {
            if (op_matches_bucket(*op, bk)) {
                return true;
            }
        }
        return false;
    };

    std::vector<BucketKey> result;
    std::unordered_set<BucketKey, BucketKeyHash> added;
    for (BucketKey bk : standard) {
        if (added.count(bk)) continue;
        if (referenced.count(bk) || has_any_match(bk)) {
            result.push_back(bk);
            added.insert(bk);
        }
    }

    std::vector<BucketKey> extra;
    for (BucketKey bk : referenced) {
        if (!added.count(bk)) {
            extra.push_back(bk);
        }
    }
    std::sort(extra.begin(), extra.end());
    for (BucketKey bk : extra) {
        result.push_back(bk);
    }

    return result;
}

// ============================================================================
// Op & Bucket Schema Writers
// ============================================================================

void write_attr_schema(JsonWriter& w,
                       const OpDef& op,
                       const AttrSpec& attr,
                       const JsonSchemaOptions& opts) {
    w.ch('{');
    bool first = true;

    const std::string_view jtype = json_type_for_attr(attr.expected_type);
    if (!jtype.empty()) {
        w.key("type");
        w.str(jtype);
        first = false;
    }

    // ActiveType enum narrowing takes precedence for lens field paths & active.prop names.
    bool emitted_narrowed_enum = false;
    if (opts.target_active_type != nullptr) {
        if (is_field_path_narrowing_op(op.name) &&
            (attr.name == "path" || attr.name == "field") &&
            !opts.target_active_type->fields().empty()) {
            if (!first) w.ch(',');
            w.key("enum");
            w.ch('[');
            const auto& fields = opts.target_active_type->fields();
            for (size_t i = 0; i < fields.size(); ++i) {
                if (i > 0) w.ch(',');
                w.str(fields[i].name);
            }
            w.ch(']');
            emitted_narrowed_enum = true;
            first = false;
        } else if (is_active_prop_narrowing_op(op.name) &&
                   attr.name == "name" &&
                   !opts.target_active_type->flattened_def().properties.empty()) {
            if (!first) w.ch(',');
            w.key("enum");
            w.ch('[');
            const auto& props = opts.target_active_type->flattened_def().properties;
            for (size_t i = 0; i < props.size(); ++i) {
                if (i > 0) w.ch(',');
                w.str(props[i].first);
            }
            w.ch(']');
            emitted_narrowed_enum = true;
            first = false;
        }
    }

    if (!emitted_narrowed_enum && !attr.allowed_values.empty()) {
        if (!first) w.ch(',');
        w.key("enum");
        w.ch('[');
        for (size_t i = 0; i < attr.allowed_values.size(); ++i) {
            if (i > 0) w.ch(',');
            w.value(attr.allowed_values[i]);
        }
        w.ch(']');
    }

    w.ch('}');
}

void write_op_schema(JsonWriter& w,
                     const OpDef& op,
                     const Schema& schema,
                     const JsonSchemaOptions& opts,
                     uint32_t depth,
                     bool at_leaf_depth) {
    w.ch('{');
    w.key("type");
    w.str("object");

    if (opts.include_descriptions && !op.description.empty()) {
        w.ch(',');
        w.key("description");
        w.str(op.description);
    }

    std::vector<std::string_view> required_top;
    required_top.push_back("op");

    w.ch(',');
    w.key("properties");
    w.ch('{');

    // "op": {"const": "<op.name>"}
    w.key("op");
    w.ch('{');
    w.key("const");
    w.str(op.name);
    w.ch('}');

    // "attrs"
    if (!op.attrs.empty()) {
        std::vector<std::string_view> req_attrs;
        w.ch(',');
        w.key("attrs");
        w.ch('{');
        w.key("type");
        w.str("object");
        w.ch(',');
        w.key("properties");
        w.ch('{');
        for (size_t i = 0; i < op.attrs.size(); ++i) {
            if (i > 0) w.ch(',');
            const AttrSpec& a = op.attrs[i];
            w.key(a.name);
            write_attr_schema(w, op, a, opts);
            if (a.required) {
                req_attrs.push_back(a.name);
            }
        }
        w.ch('}');
        if (!req_attrs.empty()) {
            w.ch(',');
            w.key("required");
            w.ch('[');
            for (size_t i = 0; i < req_attrs.size(); ++i) {
                if (i > 0) w.ch(',');
                w.str(req_attrs[i]);
            }
            w.ch(']');
            required_top.push_back("attrs");
        }
        if (opts.strict_mode) {
            w.ch(',');
            w.key("additionalProperties");
            w.boolean(false);
        }
        w.ch('}');
    }

    // "children" (omitted completely at leaf depth to guarantee acyclic DAG with zero child $refs)
    if (!at_leaf_depth) {
        const uint32_t child_depth = (opts.max_inline_depth > 0) ? (depth + 1) : 0;
        if (op.children.mode == ChildSpec::Mode::Fixed) {
            if (!op.children.slots.empty()) {
                std::vector<std::string_view> req_slots;
                w.ch(',');
                w.key("children");
                w.ch('{');
                w.key("type");
                w.str("object");
                w.ch(',');
                w.key("properties");
                w.ch('{');
                for (size_t i = 0; i < op.children.slots.size(); ++i) {
                    if (i > 0) w.ch(',');
                    const ChildSlot& slot = op.children.slots[i];
                    const BucketKey child_bk = normalize_bucket(slot.category, slot.expected_type);
                    const std::string ref_target =
                        "#/$defs/" + bucket_def_name(child_bk, schema, opts.max_inline_depth, child_depth);
                    w.key(slot.name);
                    w.ch('{');
                    w.key("$ref");
                    w.str(ref_target);
                    w.ch('}');
                    if (!slot.optional) {
                        req_slots.push_back(slot.name);
                    }
                }
                w.ch('}');
                if (!req_slots.empty()) {
                    w.ch(',');
                    w.key("required");
                    w.ch('[');
                    for (size_t i = 0; i < req_slots.size(); ++i) {
                        if (i > 0) w.ch(',');
                        w.str(req_slots[i]);
                    }
                    w.ch(']');
                    required_top.push_back("children");
                }
                if (opts.strict_mode) {
                    w.ch(',');
                    w.key("additionalProperties");
                    w.boolean(false);
                }
                w.ch('}');
            }
        } else {
            // Variadic children array
            const BucketKey child_bk =
                normalize_bucket(op.children.variadic_category, op.children.variadic_type);
            const std::string ref_target =
                "#/$defs/" + bucket_def_name(child_bk, schema, opts.max_inline_depth, child_depth);
            w.ch(',');
            w.key("children");
            w.ch('{');
            w.key("type");
            w.str("array");
            w.ch(',');
            w.key("minItems");
            w.u64(op.children.min_count);
            if (op.children.max_count >= op.children.min_count &&
                op.children.max_count < std::numeric_limits<uint16_t>::max()) {
                w.ch(',');
                w.key("maxItems");
                w.u64(op.children.max_count);
            }
            w.ch(',');
            w.key("items");
            w.ch('{');
            w.key("$ref");
            w.str(ref_target);
            w.ch('}');
            w.ch('}');
            if (op.children.min_count > 0) {
                required_top.push_back("children");
            }
        }
    }

    w.ch('}');  // end properties

    w.ch(',');
    w.key("required");
    w.ch('[');
    for (size_t i = 0; i < required_top.size(); ++i) {
        if (i > 0) w.ch(',');
        w.str(required_top[i]);
    }
    w.ch(']');

    if (opts.strict_mode) {
        w.ch(',');
        w.key("additionalProperties");
        w.boolean(false);
    }

    w.ch('}');
}

void write_bucket_schema(JsonWriter& w,
                         BucketKey bk,
                         const std::vector<const OpDef*>& ops,
                         const JsonSchemaOptions& opts,
                         uint32_t depth,
                         bool at_leaf_depth) {
    std::vector<const OpDef*> matching;
    for (const OpDef* op : ops) {
        if (!op_matches_bucket(*op, bk)) {
            continue;
        }
        if (at_leaf_depth && !is_leaf_op(*op)) {
            continue;
        }
        matching.push_back(op);
    }

    if (matching.empty()) {
        w.raw(R"({"not":{}})");
        return;
    }

    w.ch('{');
    w.key(opts.strict_mode ? "anyOf" : "oneOf");
    w.ch('[');
    for (size_t i = 0; i < matching.size(); ++i) {
        if (i > 0) w.ch(',');
        w.ch('{');
        w.key("$ref");
        w.str("#/$defs/" + op_def_name(*matching[i], opts.max_inline_depth, depth));
        w.ch('}');
    }
    w.ch(']');
    w.ch('}');
}

void write_stratified_defs_entries(JsonWriter& w,
                                   const Schema& schema,
                                   const std::vector<const OpDef*>& ops,
                                   const std::vector<BucketKey>& buckets,
                                   const JsonSchemaOptions& opts,
                                   bool& need_comma) {
    if (opts.max_inline_depth == 0) {
        for (const OpDef* op : ops) {
            if (need_comma) w.ch(',');
            w.key(op_def_name(*op, 0, 0));
            write_op_schema(w, *op, schema, opts, 0, false);
            need_comma = true;
        }
        for (BucketKey bk : buckets) {
            if (need_comma) w.ch(',');
            w.key(bucket_def_name(bk, schema, 0, 0));
            write_bucket_schema(w, bk, ops, opts, 0, false);
            need_comma = true;
        }
        return;
    }

    for (uint32_t d = 0; d <= opts.max_inline_depth; ++d) {
        const bool at_leaf = (d == opts.max_inline_depth);
        for (const OpDef* op : ops) {
            if (at_leaf && !is_leaf_op(*op)) {
                continue;
            }
            if (need_comma) w.ch(',');
            w.key(op_def_name(*op, opts.max_inline_depth, d));
            write_op_schema(w, *op, schema, opts, d, at_leaf);
            need_comma = true;
        }
        for (BucketKey bk : buckets) {
            if (need_comma) w.ch(',');
            w.key(bucket_def_name(bk, schema, opts.max_inline_depth, d));
            write_bucket_schema(w, bk, ops, opts, d, at_leaf);
            need_comma = true;
        }
    }

    // Unprefixed alias buckets pointing to depth-0 buckets (strictly acyclic DAG)
    // so ActiveTypeSpec and CustomEnvelope schemas can uniformly reference #/$defs/<Bucket>.
    for (BucketKey bk : buckets) {
        if (need_comma) w.ch(',');
        w.key(bucket_base_name(bk, schema));
        w.ch('{');
        w.key("$ref");
        w.str("#/$defs/" + bucket_def_name(bk, schema, opts.max_inline_depth, 0));
        w.ch('}');
        need_comma = true;
    }
}

void write_ast_module_envelope_body(JsonWriter& w,
                                    const Schema& schema,
                                    const JsonSchemaOptions& opts,
                                    uint32_t min_roots,
                                    uint32_t max_roots,
                                    const std::vector<std::string>& root_bucket_refs,
                                    bool require_version = false) {
    w.key("type");
    w.str("object");

    w.ch(',');
    w.key("properties");
    w.ch('{');

    // version
    w.key("version");
    w.raw(R"({"const":1})");

    // schema_fingerprint
    w.ch(',');
    w.key("schema_fingerprint");
    w.ch('{');
    w.key("const");
    w.str(format_fingerprint_hex(schema.fingerprint()));
    w.ch('}');

    // dialects
    w.ch(',');
    w.key("dialects");
    w.raw(R"({"type":"array","items":{"type":"string"}})");

    // roots
    w.ch(',');
    w.key("roots");
    w.ch('{');
    w.key("type");
    w.str("array");
    w.ch(',');
    w.key("minItems");
    w.u64(min_roots);
    w.ch(',');
    w.key("maxItems");
    w.u64(max_roots);
    w.ch(',');
    w.key("items");
    if (root_bucket_refs.size() == 1) {
        w.ch('{');
        w.key("$ref");
        w.str(root_bucket_refs[0]);
        w.ch('}');
    } else {
        w.ch('{');
        w.key(opts.strict_mode ? "anyOf" : "oneOf");
        w.ch('[');
        for (size_t i = 0; i < root_bucket_refs.size(); ++i) {
            if (i > 0) w.ch(',');
            w.ch('{');
            w.key("$ref");
            w.str(root_bucket_refs[i]);
            w.ch('}');
        }
        w.ch(']');
        w.ch('}');
    }
    w.ch('}');

    w.ch('}');  // end properties

    w.ch(',');
    w.key("required");
    if (!opts.allow_omit_fingerprint) {
        w.raw(R"(["version","schema_fingerprint","dialects","roots"])");
    } else if (require_version) {
        w.raw(R"(["version","roots"])");
    } else {
        w.raw(R"(["roots"])");
    }

    if (opts.strict_mode) {
        w.ch(',');
        w.key("additionalProperties");
        w.boolean(false);
    }
}

void write_active_type_extra_defs(JsonWriter& w,
                                  const Schema& schema,
                                  const JsonSchemaOptions& opts,
                                  bool& need_comma) {
    auto add_def = [&](std::string_view name) {
        if (need_comma) w.ch(',');
        w.key(name);
        need_comma = true;
    };

    // ActiveFieldSpec matching active_codec.cpp decode_field_spec()
    add_def("ActiveFieldSpec");
    w.ch('{');
    w.key("type");
    w.str("object");
    w.ch(',');
    w.key("properties");
    w.ch('{');
    w.key("name");
    w.raw(R"({"type":"string","minLength":1})");
    w.ch(',');
    w.key("type");
    w.raw(R"({"type":"string","enum":["any","bool","i64","f64","str","bytes","list","map"]})");
    w.ch(',');
    w.key("required");
    w.raw(R"({"type":"boolean"})");
    w.ch(',');
    w.key("enum");
    w.raw(R"({"type":"array","items":{"type":"string"}})");
    w.ch(',');
    w.key("min_i64");
    w.raw(R"({"type":"integer"})");
    w.ch(',');
    w.key("max_i64");
    w.raw(R"({"type":"integer"})");
    w.ch(',');
    w.key("min_f64");
    w.raw(R"({"type":"number"})");
    w.ch(',');
    w.key("max_f64");
    w.raw(R"({"type":"number"})");
    w.ch('}');
    w.ch(',');
    w.key("required");
    w.raw(R"(["name","type"])");
    if (opts.strict_mode) {
        w.ch(',');
        w.key("additionalProperties");
        w.boolean(false);
    }
    w.ch('}');

    // Embedded single-root AstModule wrappers matching ActiveType::compile_json()
    auto emit_ast_wrapper = [&](std::string_view def_name, std::string_view bucket_ref) {
        add_def(def_name);
        w.ch('{');
        std::vector<std::string> refs{std::string(bucket_ref)};
        write_ast_module_envelope_body(w, schema, opts, 1, 1, refs, /*require_version=*/true);
        w.ch('}');
    };
    emit_ast_wrapper("AstModule_Expr_Bool", "#/$defs/Expr_Bool");
    emit_ast_wrapper("AstModule_Expr_Any", "#/$defs/Expr_Any");
    emit_ast_wrapper("AstModule_Stmt_Any", "#/$defs/Stmt_Any");

    // ActiveConstructorDef (name optional, body required)
    add_def("ActiveConstructorDef");
    w.ch('{');
    w.key("type");
    w.str("object");
    w.ch(',');
    w.key("properties");
    w.ch('{');
    w.key("name");
    w.raw(R"({"type":"string"})");
    w.ch(',');
    w.key("description");
    w.raw(R"({"type":"string"})");
    w.ch(',');
    w.key("precondition");
    w.raw(R"({"$ref":"#/$defs/AstModule_Expr_Bool"})");
    w.ch(',');
    w.key("body");
    w.raw(R"({"$ref":"#/$defs/AstModule_Stmt_Any"})");
    w.ch('}');
    w.ch(',');
    w.key("required");
    w.raw(R"(["body"])");
    if (opts.strict_mode) {
        w.ch(',');
        w.key("additionalProperties");
        w.boolean(false);
    }
    w.ch('}');

    // ActiveMethodDef (name and body required)
    add_def("ActiveMethodDef");
    w.ch('{');
    w.key("type");
    w.str("object");
    w.ch(',');
    w.key("properties");
    w.ch('{');
    w.key("name");
    w.raw(R"({"type":"string","minLength":1})");
    w.ch(',');
    w.key("description");
    w.raw(R"({"type":"string"})");
    w.ch(',');
    w.key("precondition");
    w.raw(R"({"$ref":"#/$defs/AstModule_Expr_Bool"})");
    w.ch(',');
    w.key("body");
    w.raw(R"({"$ref":"#/$defs/AstModule_Stmt_Any"})");
    w.ch('}');
    w.ch(',');
    w.key("required");
    w.raw(R"(["name","body"])");
    if (opts.strict_mode) {
        w.ch(',');
        w.key("additionalProperties");
        w.boolean(false);
    }
    w.ch('}');
}

}  // namespace

// ============================================================================
// Public API Implementations
// ============================================================================

std::vector<const OpDef*> effective_ops(const SynthesisProfile& profile,
                                        const ActiveType* target_active_type) {
    std::vector<const OpDef*> out;
    if (!profile.schema) {
        return out;
    }

    std::unordered_set<std::string_view> denied;
    denied.reserve(profile.denied_ops.size());
    for (const std::string& name : profile.denied_ops) {
        denied.insert(name);
    }

    std::unordered_set<std::string_view> allowed;
    const bool has_allowlist = !profile.allowed_ops.empty();
    if (has_allowlist) {
        allowed.reserve(profile.allowed_ops.size());
        for (const std::string& name : profile.allowed_ops) {
            allowed.insert(name);
        }
    }

    const bool has_bound_active_props =
        target_active_type != nullptr &&
        !target_active_type->flattened_def().properties.empty();

    const auto& all_ops = profile.schema->ops();
    out.reserve(has_allowlist ? std::min(all_ops.size(), allowed.size()) : all_ops.size());

    for (const OpDef& op : all_ops) {
        if (denied.count(op.name)) {
            continue;
        }
        if (has_allowlist && !allowed.count(op.name)) {
            continue;
        }
        if (is_active_prop_narrowing_op(op.name) &&
            profile.artifact_kind != ArtifactKind::ActiveTypeSpec &&
            !has_bound_active_props) {
            continue;
        }
        out.push_back(&op);
    }

    return out;
}

Result<std::string> export_json_schema(const SynthesisProfile& profile, JsonSchemaOptions opts) {
    if (!profile.schema) {
        return Result<std::string>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "SynthesisProfile '" + profile.name + "' schema must not be null"));
    }
    if (opts.max_inline_depth > kMaxInlineDepth) {
        return Result<std::string>::failure(
            make_error(ErrorCode::DepthLimitExceeded,
                       "max_inline_depth (" + std::to_string(opts.max_inline_depth) +
                           ") exceeds maximum supported depth (" + std::to_string(kMaxInlineDepth) +
                           ")"));
    }
    if (profile.artifact_kind == ArtifactKind::AstModule &&
        (profile.min_roots == 0 || profile.min_roots > profile.max_roots)) {
        return Result<std::string>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "SynthesisProfile '" + profile.name +
                           "' requires min_roots >= 1 and min_roots <= max_roots"));
    }
    if (profile.artifact_kind == ArtifactKind::CustomEnvelope && !profile.custom_schema_builder) {
        return Result<std::string>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "CustomEnvelope profile '" + profile.name +
                           "' is missing custom_schema_builder"));
    }

    const Schema& schema = *profile.schema;
    const std::vector<const OpDef*> ops = effective_ops(profile, opts.target_active_type);
    const std::vector<NodeCategory> root_cats = resolve_root_categories(profile, ops);
    const std::vector<BucketKey> buckets = collect_buckets(profile, schema, ops, root_cats);

    if (profile.artifact_kind == ArtifactKind::CustomEnvelope) {
        JsonWriter defs_writer(4096);
        defs_writer.ch('{');
        bool need_comma = false;
        write_stratified_defs_entries(defs_writer, schema, ops, buckets, opts, need_comma);
        defs_writer.ch('}');
        const std::string stratified_defs_json = std::move(defs_writer).finish();
        return profile.custom_schema_builder(profile, opts, stratified_defs_json);
    }

    JsonWriter w(8192);
    w.ch('{');
    w.key("$schema");
    w.str(kDraft202012SchemaUri);

    if (!profile.name.empty()) {
        w.ch(',');
        w.key("title");
        w.str(profile.name);
    }
    if (opts.include_descriptions && !profile.description.empty()) {
        w.ch(',');
        w.key("description");
        w.str(profile.description);
    }

    if (profile.artifact_kind == ArtifactKind::AstModule) {
        std::vector<std::string> root_refs;
        root_refs.reserve(root_cats.size());
        for (NodeCategory cat : root_cats) {
            const TypeId expected =
                (cat == NodeCategory::Stmt) ? kTypeAny : profile.expected_root_type;
            const BucketKey bk = normalize_bucket(cat, expected);
            root_refs.push_back(
                "#/$defs/" + bucket_def_name(bk, schema, opts.max_inline_depth, 0));
        }

        w.ch(',');
        write_ast_module_envelope_body(
            w, schema, opts, profile.min_roots, profile.max_roots, root_refs);

        w.ch(',');
        w.key("$defs");
        w.ch('{');
        bool need_comma = false;
        write_stratified_defs_entries(w, schema, ops, buckets, opts, need_comma);
        w.ch('}');
    } else {
        // ArtifactKind::ActiveTypeSpec matching ActiveType::compile_json()
        w.ch(',');
        w.key("type");
        w.str("object");

        w.ch(',');
        w.key("properties");
        w.ch('{');

        w.key("name");
        w.raw(R"({"type":"string","minLength":1})");
        w.ch(',');
        w.key("version");
        w.raw(R"({"type":"string","minLength":1})");
        w.ch(',');
        w.key("description");
        w.raw(R"({"type":"string"})");
        w.ch(',');
        w.key("mixins");
        w.raw(R"({"type":"array","items":{"type":"string","minLength":1}})");
        w.ch(',');
        w.key("fields");
        w.raw(R"({"type":"array","items":{"$ref":"#/$defs/ActiveFieldSpec"}})");
        w.ch(',');
        w.key("invariants");
        w.raw(R"({"type":"object","additionalProperties":{"$ref":"#/$defs/AstModule_Expr_Bool"}})");
        w.ch(',');
        w.key("properties");
        w.raw(R"({"type":"object","additionalProperties":{"$ref":"#/$defs/AstModule_Expr_Any"}})");
        w.ch(',');
        w.key("transition_guards");
        w.raw(R"({"type":"object","additionalProperties":{"$ref":"#/$defs/AstModule_Expr_Bool"}})");
        w.ch(',');
        w.key("constructor");
        w.raw(R"({"$ref":"#/$defs/ActiveConstructorDef"})");
        w.ch(',');
        w.key("methods");
        w.raw(R"({"type":"array","items":{"$ref":"#/$defs/ActiveMethodDef"}})");
        w.ch(',');
        w.key("migrations");
        w.raw(R"({"type":"object","additionalProperties":{"$ref":"#/$defs/AstModule_Stmt_Any"}})");

        w.ch('}');  // end properties

        w.ch(',');
        w.key("required");
        w.raw(R"(["name"])");

        if (opts.strict_mode) {
            w.ch(',');
            w.key("additionalProperties");
            w.boolean(false);
        }

        w.ch(',');
        w.key("$defs");
        w.ch('{');
        bool need_comma = false;
        write_stratified_defs_entries(w, schema, ops, buckets, opts, need_comma);
        write_active_type_extra_defs(w, schema, opts, need_comma);
        w.ch('}');
    }

    w.ch('}');
    return Result<std::string>::success(std::move(w).finish());
}

Result<std::string> SynthesisRegistry::export_json_schema(std::string_view profile_name,
                                                          JsonSchemaOptions opts) const {
    std::shared_ptr<const SynthesisProfile> prof;
    SchemaCacheKey key;

    {
        std::shared_lock lock(mu_);
        auto it = profiles_.find(profile_name);
        if (it == profiles_.end()) {
            return Result<std::string>::failure(
                make_error(ErrorCode::DomainValidationFailed,
                           "SynthesisProfile not found: " + std::string(profile_name)));
        }
        prof = it->second;

        key.profile_name = prof->name;
        key.schema_fingerprint = prof->schema ? prof->schema->fingerprint() : 0;
        key.target_active_type_fp =
            opts.target_active_type ? opts.target_active_type->type_fingerprint() : 0;
        key.strict_mode = opts.strict_mode;
        key.max_inline_depth = opts.max_inline_depth;
        key.allow_omit_fingerprint = opts.allow_omit_fingerprint;
        key.include_descriptions = opts.include_descriptions;

        auto cache_it = schema_cache_.find(key);
        if (cache_it != schema_cache_.end()) {
            return Result<std::string>::success(cache_it->second);
        }
    }

    auto generated = ::dendron::synth::export_json_schema(*prof, opts);
    if (!generated.ok()) {
        return generated;
    }

    {
        std::unique_lock lock(mu_);
        auto pit = profiles_.find(profile_name);
        if (pit != profiles_.end() && pit->second == prof) {
            if (schema_cache_.find(key) == schema_cache_.end()) {
                if (schema_cache_.size() >= kMaxSchemaCacheEntries) {
                    schema_cache_.erase(schema_cache_.begin());
                }
                schema_cache_.emplace(std::move(key), generated.value());
            }
        }
    }

    return generated;
}

}  // namespace dendron::synth
