#include "dendron/codec_lite3.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include "json.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <optional>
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

inline constexpr int64_t kWireVersion = 1;
inline constexpr uint32_t kMaxEncodeDepth = 256;
inline constexpr uint32_t kMaxEncodeNodes = 65536;
inline constexpr uint32_t kMaxValueElements = 65536;
inline constexpr uint32_t kInitialReserveCap = 256;

// Pre-computed hashed keys for canonical envelope and node fields.
inline constexpr HashedKey kKeyVersion("version");
inline constexpr HashedKey kKeySchemaFingerprint("schema_fingerprint");
inline constexpr HashedKey kKeyDialects("dialects");
inline constexpr HashedKey kKeyRoots("roots");

inline constexpr HashedKey kKeyOp("op");
inline constexpr HashedKey kKeyAttrs("attrs");
inline constexpr HashedKey kKeyChildren("children");
inline constexpr HashedKey kKeyUi("ui");

// Pre-computed hashed keys for schema export fields.
inline constexpr HashedKey kKeyCustomTypes("custom_types");
inline constexpr HashedKey kKeyOps("ops");
inline constexpr HashedKey kKeyId("id");
inline constexpr HashedKey kKeyName("name");
inline constexpr HashedKey kKeyDialect("dialect");
inline constexpr HashedKey kKeyCategory("category");
inline constexpr HashedKey kKeyReturnType("return_type");
inline constexpr HashedKey kKeyMode("mode");
inline constexpr HashedKey kKeySlots("slots");
inline constexpr HashedKey kKeyExpectedType("expected_type");
inline constexpr HashedKey kKeyOptional("optional");
inline constexpr HashedKey kKeyMinCount("min_count");
inline constexpr HashedKey kKeyMaxCount("max_count");
inline constexpr HashedKey kKeyRequired("required");
inline constexpr HashedKey kKeyDefaultValue("default_value");
inline constexpr HashedKey kKeyAllowedValues("allowed_values");
inline constexpr HashedKey kKeyDescription("description");
inline constexpr HashedKey kKeyTags("tags");

std::string format_fingerprint(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

std::optional<uint64_t> parse_fingerprint_hex(std::string_view sv) noexcept {
#ifdef DENDRON_USE_TELOS
    uint64_t val = 0;
    telos_slice_u8 in_s{reinterpret_cast<const uint8_t*>(sv.data()), static_cast<int64_t>(sv.size())};
    if (dendron_codec_parse_fp_hex(in_s, telos_mut_slice_u64{&val, 1}) != 0) {
        return val;
    }
    return std::nullopt;
#else
    if (sv.size() >= 2 && sv[0] == '0' && (sv[1] == 'x' || sv[1] == 'X')) {
        sv.remove_prefix(2);
    }
    if (sv.empty() || sv.size() > 16) {
        return std::nullopt;
    }
    uint64_t val = 0;
    for (char c : sv) {
        uint64_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint64_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint64_t>(10 + (c - 'a'));
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<uint64_t>(10 + (c - 'A'));
        } else {
            return std::nullopt;
        }
        val = (val << 4) | digit;
    }
    return val;
#endif
}

class PathTokenScope {
public:
    PathTokenScope(std::string& buf, std::string_view token)
        : buf_(buf), saved_len_(buf.size()) {
        buf_.push_back('/');
        if (token.find_first_of("~/") == std::string_view::npos) {
            buf_.append(token);
        } else {
            for (char c : token) {
                if (c == '~') {
                    buf_.append("~0", 2);
                } else if (c == '/') {
                    buf_.append("~1", 2);
                } else {
                    buf_.push_back(c);
                }
            }
        }
    }

    ~PathTokenScope() { buf_.resize(saved_len_); }

    PathTokenScope(const PathTokenScope&) = delete;
    PathTokenScope& operator=(const PathTokenScope&) = delete;

private:
    std::string& buf_;
    size_t saved_len_;
};

class PathIndexScope {
public:
    PathIndexScope(std::string& buf, uint32_t index)
        : buf_(buf), saved_len_(buf.size()) {
        char tmp[12];
        tmp[0] = '/';
        auto [ptr, ec] = std::to_chars(tmp + 1, tmp + sizeof(tmp), index);
        (void)ec;
        buf_.append(tmp, static_cast<size_t>(ptr - tmp));
    }

    ~PathIndexScope() { buf_.resize(saved_len_); }

    PathIndexScope(const PathIndexScope&) = delete;
    PathIndexScope& operator=(const PathIndexScope&) = delete;

private:
    std::string& buf_;
    size_t saved_len_;
};

std::string_view category_to_string(NodeCategory cat) noexcept {
    return cat == NodeCategory::Expr ? "expr" : "stmt";
}

Diagnostic make_error(ErrorCode code, std::string message, std::string path = {}) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(message);
    d.node_id = kInvalidNode;
    d.span = SourceSpan{0, 0, std::move(path)};
    return d;
}

class Lite3Decoder {
public:
    Lite3Decoder(const Buffer& buf, const Schema& schema, const DecodeOptions& opts)
        : buf_(buf), view_(buf.view()), schema_(schema), opts_(opts) {
        path_buf_.reserve(256);
    }

    Result<AstModule> decode() {
        if (buf_.size() < lite3cpp::config::node_size) {
            return Result<AstModule>::failure(
                make_error(ErrorCode::WireDecodeError, "Empty or truncated Lite3 buffer", "/"));
        }

        const auto* root_packed =
            reinterpret_cast<const lite3cpp::PackedNodeLayout*>(buf_.data());
        if (lite3cpp::NodeView(root_packed).type() != Type::Object) {
            return Result<AstModule>::failure(
                make_error(ErrorCode::WireDecodeError, "Envelope root must be an object", "/"));
        }

        // 1. Version
        const auto version_opt = buf_.try_get_i64(0, kKeyVersion);
        if (!version_opt.has_value()) {
            return Result<AstModule>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Missing or non-integer 'version' field in envelope",
                "/version"));
        }
        if (*version_opt != kWireVersion) {
            return Result<AstModule>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Unsupported wire format version " + std::to_string(*version_opt),
                "/version"));
        }

        // 2. Schema fingerprint
        uint64_t decoded_fp = 0;
        bool has_fp = false;
        const Type fp_type = buf_.get_type_noexcept(0, kKeySchemaFingerprint);
        if (fp_type == Type::String) {
            const auto fp_sv = buf_.try_get_str(0, kKeySchemaFingerprint);
            if (!fp_sv.has_value()) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Failed to read 'schema_fingerprint' string",
                    "/schema_fingerprint"));
            }
            const auto parsed = parse_fingerprint_hex(*fp_sv);
            if (!parsed.has_value()) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Invalid hex 'schema_fingerprint': " + std::string(*fp_sv),
                    "/schema_fingerprint"));
            }
            decoded_fp = *parsed;
            has_fp = true;
        } else if (fp_type == Type::Int64) {
            const auto fp_i64 = buf_.try_get_i64(0, kKeySchemaFingerprint);
            if (!fp_i64.has_value()) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Failed to read 'schema_fingerprint' integer",
                    "/schema_fingerprint"));
            }
            decoded_fp = static_cast<uint64_t>(*fp_i64);
            has_fp = true;
        } else if (fp_type != Type::Invalid) {
            return Result<AstModule>::failure(make_error(
                ErrorCode::WireDecodeError,
                "'schema_fingerprint' must be a hex string or int64",
                "/schema_fingerprint"));
        }

        if (opts_.verify_fingerprint) {
            if (!has_fp || decoded_fp != schema_.fingerprint()) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::SchemaFingerprintMismatch,
                    "Schema fingerprint mismatch (expected " +
                        format_fingerprint(schema_.fingerprint()) + ", got " +
                        (has_fp ? format_fingerprint(decoded_fp) : std::string("<missing>")) + ")",
                    "/schema_fingerprint"));
            }
        }
        builder_.set_schema_fingerprint(has_fp ? decoded_fp : schema_.fingerprint());

        // 3. Dialects (optional, informational)
        const Type dialects_type = buf_.get_type_noexcept(0, kKeyDialects);
        if (dialects_type != Type::Invalid) {
            if (dialects_type != Type::Array) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "'dialects' field must be an array of strings",
                    "/dialects"));
            }
            const auto dialects_ofs = buf_.try_get_arr(0, kKeyDialects);
            if (!dialects_ofs.has_value()) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Failed to access 'dialects' array",
                    "/dialects"));
            }
            const uint32_t dcount = view_.arr_size(*dialects_ofs);
            if (dcount > kMaxValueElements) {
                return Result<AstModule>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "'dialects' array size exceeds limit",
                    "/dialects"));
            }
            for (uint32_t i = 0; i < dcount; ++i) {
                if (!buf_.arr_try_get_str(*dialects_ofs, i).has_value()) {
                    PathTokenScope dialects_scope(path_buf_, "dialects");
                    PathIndexScope idx_scope(path_buf_, i);
                    return Result<AstModule>::failure(make_error(
                        ErrorCode::WireDecodeError,
                        "Dialect entry must be a string",
                        path_buf_));
                }
            }
        }

        // 4. Roots
        const auto roots_ofs = buf_.try_get_arr(0, kKeyRoots);
        if (!roots_ofs.has_value()) {
            return Result<AstModule>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Missing or non-array 'roots' field in envelope",
                "/roots"));
        }

        const size_t est_nodes = std::min<size_t>(buf_.size() / 96 + 4, opts_.limits.max_nodes);
        const size_t est_children = est_nodes;
        const size_t est_attrs = est_nodes * 2;
        const size_t est_string_bytes = std::min<size_t>(buf_.size() / 4, 65536);
        builder_.reserve(est_nodes, est_children, est_attrs, est_string_bytes);

        const uint32_t root_count = view_.arr_size(*roots_ofs);
        {
            PathTokenScope roots_scope(path_buf_, "roots");
            for (uint32_t i = 0; i < root_count; ++i) {
                PathIndexScope root_idx_scope(path_buf_, i);
                if (node_count_ >= opts_.limits.max_nodes) {
                    diags_.push_back(make_error(
                        ErrorCode::NodeLimitExceeded,
                        "AST node count exceeds limit " + std::to_string(opts_.limits.max_nodes),
                        path_buf_));
                    break;
                }
                const auto root_node_ofs = buf_.arr_try_get_obj(*roots_ofs, i);
                if (!root_node_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Root entry must be a node object", path_buf_));
                    break;
                }
                const NodeId root_id = decode_node(*root_node_ofs, 1);
                if (root_id != kInvalidNode) {
                    builder_.add_root(root_id);
                }
            }
        }

        if (!diags_.empty()) {
            return Result<AstModule>::failure(std::move(diags_));
        }

        AstModule mod = builder_.build_mutable();
        if (opts_.validate_on_decode) {
            ValidationResult vr = Validator::validate(mod, schema_, opts_.limits);
            if (!vr.ok()) {
                return Result<AstModule>::failure(std::move(vr.diagnostics));
            }
        }

        return Result<AstModule>::success(std::move(mod));
    }

private:
    NodeId decode_node(size_t node_ofs, uint32_t depth) {
        if (depth > opts_.limits.max_depth) {
            diags_.push_back(make_error(
                ErrorCode::DepthLimitExceeded,
                "AST depth " + std::to_string(depth) + " exceeds limit " +
                    std::to_string(opts_.limits.max_depth),
                path_buf_));
            return kInvalidNode;
        }
        if (node_count_ >= opts_.limits.max_nodes) {
            diags_.push_back(make_error(
                ErrorCode::NodeLimitExceeded,
                "AST node count exceeds limit " + std::to_string(opts_.limits.max_nodes),
                path_buf_));
            return kInvalidNode;
        }
        ++node_count_;

        const auto op_name = buf_.try_get_str(node_ofs, kKeyOp);
        if (!op_name.has_value()) {
            PathTokenScope op_scope(path_buf_, "op");
            diags_.push_back(make_error(
                ErrorCode::WireDecodeError,
                "Node missing required string field 'op'",
                path_buf_));
            return kInvalidNode;
        }

        const auto op_id_opt = schema_.find_op(*op_name);
        if (!op_id_opt.has_value()) {
            diags_.push_back(make_error(
                ErrorCode::UnknownOp, "Unknown op '" + std::string(*op_name) + "'", path_buf_));
            return kInvalidNode;
        }

        const OpDef& op_def = schema_.op_def(*op_id_opt);
        auto nb = builder_.node(op_def.id, op_def.category);
        if (opts_.record_spans) {
            nb.span(SourceSpan{0, 0, path_buf_});
        }

        // Decode optional "attrs" object.
        uint32_t attr_count = 0;
        const Type attrs_type = buf_.get_type_noexcept(node_ofs, kKeyAttrs);
        if (attrs_type != Type::Invalid) {
            PathTokenScope attrs_scope(path_buf_, "attrs");
            if (attrs_type != Type::Object) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError, "'attrs' must be an object", path_buf_));
            } else {
                const auto attrs_ofs = buf_.try_get_obj(node_ofs, kKeyAttrs);
                if (!attrs_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to access 'attrs' object", path_buf_));
                } else {
                    for (auto it = view_.begin(*attrs_ofs); it != view_.end(*attrs_ofs); ++it) {
                        const std::string_view key = it->key;
                        PathTokenScope attr_scope(path_buf_, key);
                        if (key == "ui") {
                            diags_.push_back(make_error(
                                ErrorCode::WireDecodeError,
                                "Reserved 'ui' metadata must be placed at node top-level, not inside 'attrs'",
                                path_buf_));
                            continue;
                        }
                        if (attr_count >= std::numeric_limits<uint16_t>::max()) {
                            diags_.push_back(make_error(
                                ErrorCode::WireDecodeError,
                                "Node attribute count exceeds maximum (65535)",
                                path_buf_));
                            break;
                        }
                        auto val_opt = decode_obj_field(
                            *attrs_ofs, HashedKey(key), it->value_type, 1);
                        if (val_opt.has_value()) {
                            nb.attr(key, std::move(*val_opt));
                            ++attr_count;
                        }
                    }
                }
            }
        }

        // Decode optional "ui" object -> stored as reserved "ui" (kTypeMap) attr.
        const Type ui_type = buf_.get_type_noexcept(node_ofs, kKeyUi);
        if (ui_type != Type::Invalid) {
            PathTokenScope ui_scope(path_buf_, "ui");
            if (ui_type != Type::Object) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError, "'ui' must be an object", path_buf_));
            } else if (attr_count >= std::numeric_limits<uint16_t>::max()) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError,
                    "Node attribute count exceeds maximum (65535)",
                    path_buf_));
            } else {
                const auto ui_ofs = buf_.try_get_obj(node_ofs, kKeyUi);
                if (!ui_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to access 'ui' object", path_buf_));
                } else {
                    auto ui_val = decode_map(*ui_ofs, 1);
                    if (ui_val.has_value()) {
                        nb.attr("ui", std::move(*ui_val));
                        ++attr_count;
                    }
                }
            }
        }

        // Decode optional "children".
        const Type children_type = buf_.get_type_noexcept(node_ofs, kKeyChildren);
        if (children_type != Type::Invalid) {
            PathTokenScope children_scope(path_buf_, "children");
            if (op_def.children.mode == ChildSpec::Mode::Fixed) {
                if (children_type == Type::Object) {
                    const auto children_ofs = buf_.try_get_obj(node_ofs, kKeyChildren);
                    if (!children_ofs.has_value()) {
                        diags_.push_back(make_error(ErrorCode::WireDecodeError,
                                                    "Failed to access 'children' object",
                                                    path_buf_));
                    } else {
                        decode_fixed_named_children(*children_ofs, op_def, depth, nb);
                    }
                } else if (children_type == Type::Array) {
                    const auto children_ofs = buf_.try_get_arr(node_ofs, kKeyChildren);
                    if (!children_ofs.has_value()) {
                        diags_.push_back(make_error(ErrorCode::WireDecodeError,
                                                    "Failed to access 'children' array",
                                                    path_buf_));
                    } else {
                        decode_array_children(*children_ofs, depth, nb);
                    }
                } else {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError,
                        "'children' for fixed op must be an object or array",
                        path_buf_));
                }
            } else {
                if (children_type != Type::Array) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError,
                        "'children' for variadic op must be an array",
                        path_buf_));
                } else {
                    const auto children_ofs = buf_.try_get_arr(node_ofs, kKeyChildren);
                    if (!children_ofs.has_value()) {
                        diags_.push_back(make_error(ErrorCode::WireDecodeError,
                                                    "Failed to access 'children' array",
                                                    path_buf_));
                    } else {
                        decode_array_children(*children_ofs, depth, nb);
                    }
                }
            }
        }

        return nb.build();
    }

    void decode_fixed_named_children(size_t children_ofs,
                                     const OpDef& op_def,
                                     uint32_t depth,
                                     AstBuilder::NodeBuilder& nb) {
        const size_t slot_count = op_def.children.slots.size();
        constexpr size_t kInlineSlots = 8;
        std::array<NodeId, kInlineSlots> inline_nodes{};
        std::array<uint8_t, kInlineSlots> inline_present{};
        std::vector<NodeId> heap_nodes;
        std::vector<uint8_t> heap_present;
        NodeId* slot_nodes = nullptr;
        uint8_t* slot_present = nullptr;
        if (slot_count <= kInlineSlots) {
            inline_nodes.fill(kInvalidNode);
            slot_nodes = inline_nodes.data();
            slot_present = inline_present.data();
        } else {
            heap_nodes.assign(slot_count, kInvalidNode);
            heap_present.assign(slot_count, 0);
            slot_nodes = heap_nodes.data();
            slot_present = heap_present.data();
        }

        for (auto it = view_.begin(children_ofs); it != view_.end(children_ofs); ++it) {
            const std::string_view slot_name = it->key;
            PathTokenScope slot_scope(path_buf_, slot_name);
            const auto slot_idx = op_def.find_slot_index(slot_name);
            if (!slot_idx.has_value()) {
                diags_.push_back(make_error(ErrorCode::WireDecodeError,
                                            "Unknown child slot '" + std::string(slot_name) +
                                                "' on op '" + op_def.name + "'",
                                            path_buf_));
                continue;
            }
            if (it->value_type != Type::Object) {
                diags_.push_back(make_error(ErrorCode::WireDecodeError,
                                            "Child slot '" + std::string(slot_name) +
                                                "' must be a node object",
                                            path_buf_));
                continue;
            }
            const auto child_ofs = buf_.try_get_obj(children_ofs, HashedKey(slot_name));
            if (!child_ofs.has_value()) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError, "Failed to access child node object", path_buf_));
                continue;
            }
            slot_present[*slot_idx] = 1;
            const NodeId child_id = decode_node(*child_ofs, depth + 1);
            if (child_id != kInvalidNode) {
                slot_nodes[*slot_idx] = child_id;
            }
        }

        // Reject gaps where an earlier slot is omitted while a later slot is provided.
        bool seen_missing = false;
        size_t first_missing_idx = 0;
        for (size_t i = 0; i < slot_count; ++i) {
            if (!slot_present[i]) {
                if (!seen_missing) {
                    seen_missing = true;
                    first_missing_idx = i;
                }
            } else if (seen_missing) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError,
                    "Gap in named children on op '" + op_def.name + "': slot '" +
                        op_def.children.slots[i].name + "' provided while earlier slot '" +
                        op_def.children.slots[first_missing_idx].name + "' is omitted",
                    path_buf_));
                break;
            }
        }

        uint32_t added_children = 0;
        for (size_t i = 0; i < slot_count; ++i) {
            if (slot_nodes[i] != kInvalidNode) {
                if (added_children >= std::numeric_limits<uint16_t>::max()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError,
                        "Node child count exceeds maximum (65535)",
                        path_buf_));
                    break;
                }
                nb.child(slot_nodes[i]);
                ++added_children;
            }
        }
    }

    void decode_array_children(size_t arr_ofs,
                               uint32_t depth,
                               AstBuilder::NodeBuilder& nb) {
        const uint32_t count = view_.arr_size(arr_ofs);
        uint32_t child_count = 0;
        for (uint32_t i = 0; i < count; ++i) {
            PathIndexScope child_scope(path_buf_, i);
            if (child_count >= std::numeric_limits<uint16_t>::max()) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError,
                    "Node child count exceeds maximum (65535)",
                    path_buf_));
                break;
            }
            if (node_count_ >= opts_.limits.max_nodes) {
                diags_.push_back(make_error(
                    ErrorCode::NodeLimitExceeded,
                    "AST node count exceeds limit " + std::to_string(opts_.limits.max_nodes),
                    path_buf_));
                break;
            }
            const auto child_ofs = buf_.arr_try_get_obj(arr_ofs, i);
            if (!child_ofs.has_value()) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError, "Child element must be a node object", path_buf_));
                break;
            }
            const NodeId child_id = decode_node(*child_ofs, depth + 1);
            if (child_id != kInvalidNode) {
                nb.child(child_id);
                ++child_count;
            }
        }
    }

    std::optional<Value> decode_obj_field(size_t obj_ofs,
                                          const HashedKey& key,
                                          Type type,
                                          uint32_t value_depth) {
        if (value_depth > opts_.limits.max_depth) {
            diags_.push_back(make_error(
                ErrorCode::DepthLimitExceeded, "Value nesting depth limit exceeded", path_buf_));
            return std::nullopt;
        }

        switch (type) {
            case Type::Null:
                return Value::null();
            case Type::Bool: {
                const auto v = buf_.try_get_bool(obj_ofs, key);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read bool value", path_buf_));
                    return std::nullopt;
                }
                return Value::from_bool(*v);
            }
            case Type::Int64: {
                const auto v = buf_.try_get_i64(obj_ofs, key);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read int64 value", path_buf_));
                    return std::nullopt;
                }
                return Value::from_i64(*v);
            }
            case Type::Float64: {
                const auto v = buf_.try_get_f64(obj_ofs, key);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read float64 value", path_buf_));
                    return std::nullopt;
                }
                return Value::from_f64(*v);
            }
            case Type::String: {
                const auto v = buf_.try_get_str(obj_ofs, key);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read string value", path_buf_));
                    return std::nullopt;
                }
                return Value::from_string_view(*v);
            }
            case Type::Bytes: {
                const auto v = buf_.try_get_bytes(obj_ofs, key);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read bytes value", path_buf_));
                    return std::nullopt;
                }
                return Value::from_bytes_view(
                    BytesView{reinterpret_cast<const uint8_t*>(v->data()), v->size()});
            }
            case Type::Array: {
                const auto arr_ofs = buf_.try_get_arr(obj_ofs, key);
                if (!arr_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read array value", path_buf_));
                    return std::nullopt;
                }
                return decode_list(*arr_ofs, value_depth + 1);
            }
            case Type::Object: {
                const auto sub_ofs = buf_.try_get_obj(obj_ofs, key);
                if (!sub_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read object value", path_buf_));
                    return std::nullopt;
                }
                return decode_map(*sub_ofs, value_depth + 1);
            }
            default:
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError, "Unsupported Lite3 value type", path_buf_));
                return std::nullopt;
        }
    }

    std::optional<Value> decode_arr_elem(size_t arr_ofs,
                                         uint32_t index,
                                         uint32_t value_depth) {
        if (value_depth > opts_.limits.max_depth) {
            diags_.push_back(make_error(
                ErrorCode::DepthLimitExceeded, "Value nesting depth limit exceeded", path_buf_));
            return std::nullopt;
        }

        const Type type = buf_.arr_get_type(arr_ofs, index);
        switch (type) {
            case Type::Null:
                return Value::null();
            case Type::Bool: {
                const auto v = buf_.arr_try_get_bool(arr_ofs, index);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read array bool element", path_buf_));
                    return std::nullopt;
                }
                return Value::from_bool(*v);
            }
            case Type::Int64: {
                const auto v = buf_.arr_try_get_i64(arr_ofs, index);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read array int64 element", path_buf_));
                    return std::nullopt;
                }
                return Value::from_i64(*v);
            }
            case Type::Float64: {
                const auto v = buf_.arr_try_get_f64(arr_ofs, index);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read array float64 element", path_buf_));
                    return std::nullopt;
                }
                return Value::from_f64(*v);
            }
            case Type::String: {
                const auto v = buf_.arr_try_get_str(arr_ofs, index);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read array string element", path_buf_));
                    return std::nullopt;
                }
                return Value::from_string(std::string(*v));
            }
            case Type::Bytes: {
                const auto v = buf_.arr_try_get_bytes(arr_ofs, index);
                if (!v.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read array bytes element", path_buf_));
                    return std::nullopt;
                }
                const auto* ptr = reinterpret_cast<const uint8_t*>(v->data());
                return Value::from_bytes(std::vector<uint8_t>(ptr, ptr + v->size()));
            }
            case Type::Array: {
                const auto sub_ofs = buf_.arr_try_get_arr(arr_ofs, index);
                if (!sub_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read nested array element", path_buf_));
                    return std::nullopt;
                }
                return decode_list(*sub_ofs, value_depth + 1);
            }
            case Type::Object: {
                const auto sub_ofs = buf_.arr_try_get_obj(arr_ofs, index);
                if (!sub_ofs.has_value()) {
                    diags_.push_back(make_error(
                        ErrorCode::WireDecodeError, "Failed to read nested object element", path_buf_));
                    return std::nullopt;
                }
                return decode_map(*sub_ofs, value_depth + 1);
            }
            default:
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError, "Unsupported Lite3 array element type", path_buf_));
                return std::nullopt;
        }
    }

    std::optional<Value> decode_list(size_t arr_ofs, uint32_t value_depth) {
        if (value_depth > opts_.limits.max_depth) {
            diags_.push_back(make_error(
                ErrorCode::DepthLimitExceeded, "Value nesting depth limit exceeded", path_buf_));
            return std::nullopt;
        }
        const uint32_t count = view_.arr_size(arr_ofs);
        if (count > kMaxValueElements) {
            diags_.push_back(make_error(
                ErrorCode::WireDecodeError, "List element count exceeds limit", path_buf_));
            return std::nullopt;
        }
        ValueListEntries entries;
        entries.reserve(std::min<uint32_t>(count, kInitialReserveCap));
        for (uint32_t i = 0; i < count; ++i) {
            PathIndexScope idx_scope(path_buf_, i);
            if (value_elements_ >= kMaxValueElements) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError,
                    "Total decoded collection element budget exceeded",
                    path_buf_));
                return std::nullopt;
            }
            ++value_elements_;
            auto elem = decode_arr_elem(arr_ofs, i, value_depth);
            if (!elem.has_value()) {
                return std::nullopt;
            }
            entries.push_back(std::move(*elem));
        }
        return Value::from_list(std::move(entries));
    }

    std::optional<Value> decode_map(size_t obj_ofs, uint32_t value_depth) {
        if (value_depth > opts_.limits.max_depth) {
            diags_.push_back(make_error(
                ErrorCode::DepthLimitExceeded, "Value nesting depth limit exceeded", path_buf_));
            return std::nullopt;
        }
        ValueMapEntries entries;
        for (auto it = view_.begin(obj_ofs); it != view_.end(obj_ofs); ++it) {
            const std::string_view key = it->key;
            PathTokenScope key_scope(path_buf_, key);
            if (value_elements_ >= kMaxValueElements) {
                diags_.push_back(make_error(
                    ErrorCode::WireDecodeError,
                    "Total decoded collection element budget exceeded",
                    path_buf_));
                return std::nullopt;
            }
            ++value_elements_;
            auto val = decode_obj_field(obj_ofs, HashedKey(key), it->value_type, value_depth);
            if (!val.has_value()) {
                return std::nullopt;
            }
            entries.emplace_back(std::string(key), val->materialize());
        }
        return Value::from_map(std::move(entries));
    }

    const Buffer& buf_;
    BufferView view_;
    const Schema& schema_;
    const DecodeOptions& opts_;
    AstBuilder builder_;
    std::vector<Diagnostic> diags_;
    std::string path_buf_;
    uint32_t node_count_ = 0;
    uint32_t value_elements_ = 0;
};

Result<void> encode_value_into_obj(Buffer& out,
                                   size_t obj_ofs,
                                   const HashedKey& key,
                                   const Value& val,
                                   uint32_t depth);

Result<void> encode_value_into_arr(Buffer& out,
                                   size_t arr_ofs,
                                   const Value& val,
                                   uint32_t depth);

Result<void> encode_map_entries(Buffer& out,
                                size_t obj_ofs,
                                const ValueMap& map,
                                uint32_t depth) {
    if (depth > kMaxEncodeDepth) {
        return Result<void>::failure(
            make_error(ErrorCode::DepthLimitExceeded, "Encode value nesting depth exceeded"));
    }
    if (!map) {
        return Result<void>::success();
    }
    for (const auto& [k, v] : *map) {
        auto r = encode_value_into_obj(out, obj_ofs, HashedKey(k), v, depth + 1);
        if (!r.ok()) {
            return r;
        }
    }
    return Result<void>::success();
}

Result<void> encode_list_entries(Buffer& out,
                                 size_t arr_ofs,
                                 const ValueList& list,
                                 uint32_t depth) {
    if (depth > kMaxEncodeDepth) {
        return Result<void>::failure(
            make_error(ErrorCode::DepthLimitExceeded, "Encode value nesting depth exceeded"));
    }
    if (!list) {
        return Result<void>::success();
    }
    for (const auto& elem : *list) {
        auto r = encode_value_into_arr(out, arr_ofs, elem, depth + 1);
        if (!r.ok()) {
            return r;
        }
    }
    return Result<void>::success();
}

Result<void> encode_value_into_obj(Buffer& out,
                                   size_t obj_ofs,
                                   const HashedKey& key,
                                   const Value& val,
                                   uint32_t depth) {
    switch (val.type_id()) {
        case kTypeVoid:
            out.set_null(obj_ofs, key);
            return Result<void>::success();
        case kTypeBool:
            out.set_bool(obj_ofs, key, val.as_bool());
            return Result<void>::success();
        case kTypeInt64:
            out.set_i64(obj_ofs, key, val.as_i64());
            return Result<void>::success();
        case kTypeFloat64:
            out.set_f64(obj_ofs, key, val.as_f64());
            return Result<void>::success();
        case kTypeString:
            out.set_str(obj_ofs, key, val.as_string_view());
            return Result<void>::success();
        case kTypeBytes: {
            const BytesView bv = val.as_bytes_view();
            out.set_bytes(obj_ofs,
                          key,
                          std::span<const std::byte>(
                              reinterpret_cast<const std::byte*>(bv.data), bv.size));
            return Result<void>::success();
        }
        case kTypeList: {
            const size_t arr_ofs = out.set_arr(obj_ofs, key);
            return encode_list_entries(out, arr_ofs, val.as_list(), depth);
        }
        case kTypeMap: {
            const size_t sub_ofs = out.set_obj(obj_ofs, key);
            return encode_map_entries(out, sub_ofs, val.as_map(), depth);
        }
        default:
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError, "Cannot serialize opaque handle value to Lite3"));
    }
}

Result<void> encode_value_into_arr(Buffer& out,
                                   size_t arr_ofs,
                                   const Value& val,
                                   uint32_t depth) {
    switch (val.type_id()) {
        case kTypeVoid:
            out.arr_append_null(arr_ofs);
            return Result<void>::success();
        case kTypeBool:
            out.arr_append_bool(arr_ofs, val.as_bool());
            return Result<void>::success();
        case kTypeInt64:
            out.arr_append_i64(arr_ofs, val.as_i64());
            return Result<void>::success();
        case kTypeFloat64:
            out.arr_append_f64(arr_ofs, val.as_f64());
            return Result<void>::success();
        case kTypeString:
            out.arr_append_str(arr_ofs, val.as_string_view());
            return Result<void>::success();
        case kTypeBytes: {
            const BytesView bv = val.as_bytes_view();
            out.arr_append_bytes(
                arr_ofs,
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(bv.data), bv.size));
            return Result<void>::success();
        }
        case kTypeList: {
            const size_t sub_ofs = out.arr_append_arr(arr_ofs);
            return encode_list_entries(out, sub_ofs, val.as_list(), depth);
        }
        case kTypeMap: {
            const size_t sub_ofs = out.arr_append_obj(arr_ofs);
            return encode_map_entries(out, sub_ofs, val.as_map(), depth);
        }
        default:
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError, "Cannot serialize opaque handle value to Lite3"));
    }
}

Result<void> encode_node_recursive(const AstModule& mod,
                                   const Schema& schema,
                                   NodeId node_id,
                                   Buffer& out,
                                   size_t node_ofs,
                                   std::vector<uint8_t>& visiting,
                                   uint32_t& encoded_nodes,
                                   uint32_t depth) {
    if (encoded_nodes >= kMaxEncodeNodes) {
        return Result<void>::failure(make_error(
            ErrorCode::NodeLimitExceeded,
            "Encode AST node count exceeds limit " + std::to_string(kMaxEncodeNodes)));
    }
    ++encoded_nodes;

    if (node_id >= mod.nodes.size()) {
        return Result<void>::failure(make_error(
            ErrorCode::InvalidNodeId, "NodeId " + std::to_string(node_id) + " is out of bounds"));
    }
    if (depth > kMaxEncodeDepth) {
        return Result<void>::failure(
            make_error(ErrorCode::DepthLimitExceeded, "Encode AST depth exceeded"));
    }
    if (visiting[node_id] != 0) {
        return Result<void>::failure(make_error(
            ErrorCode::CycleDetected,
            "Cycle detected during encode at NodeId " + std::to_string(node_id)));
    }

    const Node& node = mod.nodes[node_id];
    if (node.op >= schema.op_count()) {
        return Result<void>::failure(make_error(
            ErrorCode::UnknownOp, "OpId " + std::to_string(node.op) + " not in schema"));
    }
    if (static_cast<uint64_t>(node.attr_offset) + node.attr_count > mod.attrs.size()) {
        return Result<void>::failure(
            make_error(ErrorCode::InvalidNodeId, "Node attrs slice out of bounds"));
    }
    if (static_cast<uint64_t>(node.child_offset) + node.child_count > mod.children.size()) {
        return Result<void>::failure(
            make_error(ErrorCode::InvalidNodeId, "Node children slice out of bounds"));
    }

    visiting[node_id] = 1;

    const OpDef& op_def = schema.op_def(node.op);
    out.set_str(node_ofs, kKeyOp, op_def.name);

    const NodeView view(&mod, node_id);
    const AttrEntry* ui_attr = nullptr;
    bool has_regular_attrs = false;
    for (const AttrEntry& entry : view.attrs()) {
        if (entry.key == "ui") {
            ui_attr = &entry;
        } else {
            has_regular_attrs = true;
        }
    }

    if (has_regular_attrs) {
        const size_t attrs_ofs = out.set_obj(node_ofs, kKeyAttrs);
        for (const AttrEntry& entry : view.attrs()) {
            if (entry.key == "ui") {
                continue;
            }
            auto r = encode_value_into_obj(out, attrs_ofs, HashedKey(entry.key), entry.value, 1);
            if (!r.ok()) {
                visiting[node_id] = 0;
                return r;
            }
        }
    }

    if (ui_attr != nullptr) {
        if (ui_attr->value.type_id() != kTypeMap) {
            visiting[node_id] = 0;
            return Result<void>::failure(make_error(
                ErrorCode::AttrTypeMismatch, "Reserved attribute 'ui' must have Map type"));
        }
        const size_t ui_ofs = out.set_obj(node_ofs, kKeyUi);
        auto r = encode_map_entries(out, ui_ofs, ui_attr->value.as_map(), 1);
        if (!r.ok()) {
            visiting[node_id] = 0;
            return r;
        }
    }

    const auto node_children = view.children();
    if (!node_children.empty()) {
        if (op_def.children.mode == ChildSpec::Mode::Fixed) {
            if (node_children.size() > op_def.children.slots.size()) {
                visiting[node_id] = 0;
                return Result<void>::failure(make_error(
                    ErrorCode::ArityMismatch,
                    "Node on fixed op '" + op_def.name + "' has more children than schema slots"));
            }
            const size_t children_ofs = out.set_obj(node_ofs, kKeyChildren);
            for (size_t i = 0; i < node_children.size(); ++i) {
                const size_t child_ofs =
                    out.set_obj(children_ofs, HashedKey(op_def.children.slots[i].name));
                auto r = encode_node_recursive(
                    mod, schema, node_children[i], out, child_ofs, visiting, encoded_nodes, depth + 1);
                if (!r.ok()) {
                    visiting[node_id] = 0;
                    return r;
                }
            }
        } else {
            const size_t children_ofs = out.set_arr(node_ofs, kKeyChildren);
            for (NodeId child_id : node_children) {
                const size_t child_ofs = out.arr_append_obj(children_ofs);
                auto r = encode_node_recursive(
                    mod, schema, child_id, out, child_ofs, visiting, encoded_nodes, depth + 1);
                if (!r.ok()) {
                    visiting[node_id] = 0;
                    return r;
                }
            }
        }
    }

    visiting[node_id] = 0;
    return Result<void>::success();
}

}  // namespace

Result<AstModule> decode_lite3(const lite3cpp::Buffer& buf,
                               const Schema& schema,
                               DecodeOptions opts) {
    try {
        Lite3Decoder decoder(buf, schema, opts);
        return decoder.decode();
    } catch (const lite3cpp::exception& e) {
        return Result<AstModule>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("Lite3 decode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<AstModule>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("Decode error: ") + e.what()));
    } catch (...) {
        return Result<AstModule>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during Lite3 decode"));
    }
}

Result<void> encode_lite3(const AstModule& mod, const Schema& schema, lite3cpp::Buffer& out) {
    try {
        out.clear();
        out.init_object();

        out.set_i64(0, kKeyVersion, kWireVersion);
        const uint64_t fp = mod.schema_fingerprint != 0 ? mod.schema_fingerprint : schema.fingerprint();
        out.set_str(0, kKeySchemaFingerprint, format_fingerprint(fp));

        const size_t dialects_arr = out.set_arr(0, kKeyDialects);
        for (const DialectInfo& d : schema.dialects()) {
            out.arr_append_str(dialects_arr, d.name + "@" + std::to_string(d.version));
        }

        const size_t roots_arr = out.set_arr(0, kKeyRoots);
        std::vector<uint8_t> visiting(mod.nodes.size(), 0);
        uint32_t encoded_nodes = 0;
        for (NodeId root_id : mod.roots) {
            const size_t root_ofs = out.arr_append_obj(roots_arr);
            auto r = encode_node_recursive(
                mod, schema, root_id, out, root_ofs, visiting, encoded_nodes, 1);
            if (!r.ok()) {
                out.clear();
                return r;
            }
        }

        return Result<void>::success();
    } catch (const lite3cpp::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("Lite3 encode error: ") + e.what()));
    } catch (const std::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("Encode error: ") + e.what()));
    } catch (...) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during Lite3 encode"));
    }
}

Result<AstModule> decode_json(std::string_view json, const Schema& schema, DecodeOptions opts) {
    try {
        lite3cpp::Buffer buf;
        lite3cpp::lite3_json::from_json_into(json, buf);
        return decode_lite3(buf, schema, opts);
    } catch (const lite3cpp::exception& e) {
        return Result<AstModule>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON decode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<AstModule>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON decode error: ") + e.what()));
    } catch (...) {
        return Result<AstModule>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during JSON decode"));
    }
}

Result<std::string> encode_json(const AstModule& mod, const Schema& schema) {
    try {
        lite3cpp::Buffer buf;
        auto enc = encode_lite3(mod, schema, buf);
        if (!enc.ok()) {
            return Result<std::string>::failure(enc.diagnostics());
        }
        return Result<std::string>::success(lite3cpp::lite3_json::to_json_string(buf, 0));
    } catch (const lite3cpp::exception& e) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON encode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON encode error: ") + e.what()));
    } catch (...) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during JSON encode"));
    }
}

Result<void> export_schema_lite3(const Schema& schema, lite3cpp::Buffer& out) {
    try {
        out.clear();
        out.init_object();

        out.set_i64(0, kKeyVersion, kWireVersion);
        out.set_str(0, kKeySchemaFingerprint, format_fingerprint(schema.fingerprint()));

        const size_t dialects_arr = out.set_arr(0, kKeyDialects);
        for (const DialectInfo& d : schema.dialects()) {
            const size_t d_ofs = out.arr_append_obj(dialects_arr);
            out.set_str(d_ofs, kKeyName, d.name);
            out.set_i64(d_ofs, kKeyVersion, static_cast<int64_t>(d.version));
        }

        const size_t types_arr = out.set_arr(0, kKeyCustomTypes);
        for (const TypeInfo& t : schema.custom_types()) {
            const size_t t_ofs = out.arr_append_obj(types_arr);
            out.set_i64(t_ofs, kKeyId, static_cast<int64_t>(t.id));
            out.set_str(t_ofs, kKeyName, t.name);
            out.set_str(t_ofs, kKeyDialect, t.dialect_name);
        }

        const size_t ops_arr = out.set_arr(0, kKeyOps);
        for (const OpDef& op : schema.ops()) {
            const size_t op_ofs = out.arr_append_obj(ops_arr);
            out.set_i64(op_ofs, kKeyId, static_cast<int64_t>(op.id));
            out.set_str(op_ofs, kKeyName, op.name);
            out.set_str(op_ofs, kKeyDialect, op.dialect_name);
            out.set_str(op_ofs, kKeyCategory, category_to_string(op.category));
            out.set_str(op_ofs, kKeyReturnType, schema.type_name(op.return_type));

            const size_t children_ofs = out.set_obj(op_ofs, kKeyChildren);
            if (op.children.mode == ChildSpec::Mode::Fixed) {
                out.set_str(children_ofs, kKeyMode, "fixed");
                const size_t slots_arr = out.set_arr(children_ofs, kKeySlots);
                for (const ChildSlot& slot : op.children.slots) {
                    const size_t s_ofs = out.arr_append_obj(slots_arr);
                    out.set_str(s_ofs, kKeyName, slot.name);
                    out.set_str(s_ofs, kKeyCategory, category_to_string(slot.category));
                    out.set_str(s_ofs, kKeyExpectedType, schema.type_name(slot.expected_type));
                    out.set_bool(s_ofs, kKeyOptional, slot.optional);
                }
            } else {
                out.set_str(children_ofs, kKeyMode, "variadic");
                out.set_i64(children_ofs, kKeyMinCount, static_cast<int64_t>(op.children.min_count));
                out.set_i64(children_ofs, kKeyMaxCount, static_cast<int64_t>(op.children.max_count));
                out.set_str(children_ofs, kKeyCategory, category_to_string(op.children.variadic_category));
                out.set_str(children_ofs, kKeyExpectedType, schema.type_name(op.children.variadic_type));
            }

            const size_t attrs_arr = out.set_arr(op_ofs, kKeyAttrs);
            for (const AttrSpec& attr : op.attrs) {
                const size_t a_ofs = out.arr_append_obj(attrs_arr);
                out.set_str(a_ofs, kKeyName, attr.name);
                out.set_str(a_ofs, kKeyExpectedType, schema.type_name(attr.expected_type));
                out.set_bool(a_ofs, kKeyRequired, attr.required);
                if (attr.default_value.has_value()) {
                    auto r = encode_value_into_obj(out, a_ofs, kKeyDefaultValue, *attr.default_value, 1);
                    if (!r.ok()) {
                        out.clear();
                        return r;
                    }
                }
                if (!attr.allowed_values.empty()) {
                    const size_t allowed_arr = out.set_arr(a_ofs, kKeyAllowedValues);
                    for (const Value& av : attr.allowed_values) {
                        auto r = encode_value_into_arr(out, allowed_arr, av, 1);
                        if (!r.ok()) {
                            out.clear();
                            return r;
                        }
                    }
                }
            }

            out.set_str(op_ofs, kKeyDescription, op.description);

            const size_t tags_arr = out.set_arr(op_ofs, kKeyTags);
            for (const std::string& tag : op.tags) {
                out.arr_append_str(tags_arr, tag);
            }
        }

        return Result<void>::success();
    } catch (const lite3cpp::exception& e) {
        out.clear();
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Schema export error: ") + e.what()));
    } catch (const std::exception& e) {
        out.clear();
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Schema export error: ") + e.what()));
    } catch (...) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during schema export"));
    }
}

Result<std::string> export_schema_json(const Schema& schema) {
    try {
        lite3cpp::Buffer buf;
        auto res = export_schema_lite3(schema, buf);
        if (!res.ok()) {
            return Result<std::string>::failure(res.diagnostics());
        }
        return Result<std::string>::success(lite3cpp::lite3_json::to_json_string(buf, 0));
    } catch (const lite3cpp::exception& e) {
        return Result<std::string>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Schema JSON export error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<std::string>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Schema JSON export error: ") + e.what()));
    } catch (...) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during schema JSON export"));
    }
}

}  // namespace dendron
