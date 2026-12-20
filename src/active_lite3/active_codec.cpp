#include "dendron/active_lite3.hpp"

#include "dendron/codec_lite3.hpp"

#include "exception.hpp"
#include "json.hpp"
#include "node.hpp"

#include <algorithm>
#include <charconv>
#include <cinttypes>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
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

inline constexpr int64_t kActiveEnvelopeVersion = 1;
inline constexpr uint32_t kMaxActiveElements = 65536;
inline constexpr uint32_t kInitialReserveCap = 256;

// Pre-computed hashed keys for ActiveTypeDef JSON/Lite3 codec.
inline constexpr HashedKey kKeyName("name");
inline constexpr HashedKey kKeyVersion("version");
inline constexpr HashedKey kKeyDescription("description");
inline constexpr HashedKey kKeyMixins("mixins");
inline constexpr HashedKey kKeyFields("fields");
inline constexpr HashedKey kKeyType("type");
inline constexpr HashedKey kKeyRequired("required");
inline constexpr HashedKey kKeyEnum("enum");
inline constexpr HashedKey kKeyMinI64("min_i64");
inline constexpr HashedKey kKeyMaxI64("max_i64");
inline constexpr HashedKey kKeyMinF64("min_f64");
inline constexpr HashedKey kKeyMaxF64("max_f64");
inline constexpr HashedKey kKeyInvariants("invariants");
inline constexpr HashedKey kKeyProperties("properties");
inline constexpr HashedKey kKeyTransitionGuards("transition_guards");
inline constexpr HashedKey kKeyConstructor("constructor");
inline constexpr HashedKey kKeyMethods("methods");
inline constexpr HashedKey kKeyPrecondition("precondition");
inline constexpr HashedKey kKeyBody("body");
inline constexpr HashedKey kKeyMigrations("migrations");

// Pre-computed hashed keys for ActiveEnvelope binary wire format.
inline constexpr HashedKey kKeyEnvelope("__envelope");
inline constexpr HashedKey kKeyTypeName("type_name");
inline constexpr HashedKey kKeyTypeVersion("type_version");
inline constexpr HashedKey kKeyTypeFp("type_fp");
inline constexpr HashedKey kKeyTypeDef("type_def");
inline constexpr HashedKey kKeyData("data");
inline constexpr HashedKey kKeyBatch("batch");

Diagnostic make_error(ErrorCode code, std::string message) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(message);
    d.node_id = kInvalidNode;
    return d;
}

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
    const std::uintptr_t b_lo = reinterpret_cast<std::uintptr_t>(bptr);
    if (v_lo < b_lo) {
        return (b_lo - v_lo) < view.size();
    }
    return (v_lo - b_lo) < blen;
}

inline std::span<const std::byte> as_byte_span(BufferView view) noexcept {
    return std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(view.data()), view.size());
}

std::string format_fingerprint_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

std::string_view field_type_to_wire(TypeId t) noexcept {
    switch (t) {
        case kTypeAny: return "any";
        case kTypeBool: return "bool";
        case kTypeInt64: return "i64";
        case kTypeFloat64: return "f64";
        case kTypeString: return "str";
        case kTypeBytes: return "bytes";
        case kTypeList: return "list";
        case kTypeMap: return "map";
        default: return {};
    }
}

std::optional<TypeId> wire_to_field_type(std::string_view s) noexcept {
    if (s == "any") return kTypeAny;
    if (s == "bool") return kTypeBool;
    if (s == "i64") return kTypeInt64;
    if (s == "f64") return kTypeFloat64;
    if (s == "str") return kTypeString;
    if (s == "bytes") return kTypeBytes;
    if (s == "list") return kTypeList;
    if (s == "map") return kTypeMap;
    return std::nullopt;
}

// ============================================================================
// Minimal Deterministic JSON Writer with Proper Escaping
// ============================================================================

class JsonWriter {
public:
    explicit JsonWriter(size_t reserve_bytes = 512) { out_.reserve(reserve_bytes); }

    void raw(std::string_view s) { out_.append(s); }
    void ch(char c) { out_.push_back(c); }

    void str(std::string_view sv) {
        out_.push_back('"');
        for (unsigned char c : sv) {
            switch (c) {
                case '"': out_.append("\\\""); break;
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

    bool f64(double v) {
        if (!std::isfinite(v)) {
            return false;
        }
        if (v == 0.0) {
            v = 0.0;  // normalize -0.0
        }
        char buf[64];
        auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec != std::errc{}) {
            return false;
        }
        const std::string_view sv(buf, static_cast<size_t>(ptr - buf));
        out_.append(sv);
        if (sv.find_first_of(".eE") == std::string_view::npos) {
            out_.append(".0");
        }
        return true;
    }

    std::string finish() && { return std::move(out_); }

private:
    std::string out_;
};

// ============================================================================
// Embedded AST Decode / Encode Helpers
// ============================================================================

Result<std::shared_ptr<const AstModule>> decode_ast_from_bytes(
    std::span<const std::byte> bytes,
    const Schema& schema,
    std::string_view context) {
    if (bytes.empty()) {
        return Result<std::shared_ptr<const AstModule>>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Empty AST bytes for '" + std::string(context) + "'"));
    }
    const Buffer ast_buf = Buffer::from_view(bytes);
    auto decoded = decode_lite3(ast_buf, schema);
    if (!decoded.ok()) {
        return Result<std::shared_ptr<const AstModule>>::failure(decoded.diagnostics());
    }
    return Result<std::shared_ptr<const AstModule>>::success(
        std::make_shared<const AstModule>(std::move(decoded.value())));
}

Result<std::shared_ptr<const AstModule>> decode_ast_from_nested_val_ofs(
    const Buffer& buf,
    size_t val_ofs,
    const Schema& schema,
    std::string_view context) {
    if (val_ofs == 0 || val_ofs >= buf.size() || static_cast<Type>(buf.data()[val_ofs]) != Type::Object) {
        return Result<std::shared_ptr<const AstModule>>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Corrupt AST object offset for '" + std::string(context) + "'"));
    }
    const std::string ast_json = lite3cpp::lite3_json::to_json_string(buf, val_ofs);
    auto decoded = decode_json(ast_json, schema);
    if (!decoded.ok()) {
        return Result<std::shared_ptr<const AstModule>>::failure(decoded.diagnostics());
    }
    return Result<std::shared_ptr<const AstModule>>::success(
        std::make_shared<const AstModule>(std::move(decoded.value())));
}

Result<std::shared_ptr<const AstModule>> decode_ast_from_key(
    const Buffer& buf,
    size_t obj_ofs,
    const HashedKey& key,
    const Schema& schema,
    std::string_view context) {
    const Type t = buf.get_type_noexcept(obj_ofs, key);
    if (t == Type::Bytes) {
        const auto bytes_opt = buf.try_get_bytes(obj_ofs, key);
        if (!bytes_opt.has_value()) {
            return Result<std::shared_ptr<const AstModule>>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Failed to read AST bytes for '" + std::string(context) + "'"));
        }
        return decode_ast_from_bytes(*bytes_opt, schema, context);
    }
    if (t == Type::Object) {
        const auto child_ofs = buf.try_get_obj(obj_ofs, key);
        if (!child_ofs.has_value() || *child_ofs == 0) {
            return Result<std::shared_ptr<const AstModule>>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Failed to read AST object for '" + std::string(context) + "'"));
        }
        return decode_ast_from_nested_val_ofs(buf, *child_ofs - 1, schema, context);
    }
    return Result<std::shared_ptr<const AstModule>>::failure(make_error(
        ErrorCode::WireDecodeError,
        "AST for '" + std::string(context) + "' must be an Object or Lite3 Bytes"));
}

Result<void> decode_named_ast_map(
    const Buffer& buf,
    BufferView view,
    size_t root_ofs,
    const HashedKey& key,
    const Schema& schema,
    std::string_view section_name,
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& out) {
    const Type t = buf.get_type_noexcept(root_ofs, key);
    if (t == Type::Invalid) {
        return Result<void>::success();
    }
    if (t != Type::Object) {
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Field '" + std::string(section_name) + "' must be an object"));
    }
    const auto map_ofs = buf.try_get_obj(root_ofs, key);
    if (!map_ofs.has_value()) {
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Failed to access object '" + std::string(section_name) + "'"));
    }

    uint32_t count = 0;
    for (auto it = view.begin(*map_ofs); it != view.end(*map_ofs); ++it) {
        if (++count > kMaxActiveElements) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Section '" + std::string(section_name) + "' exceeds element limit"));
        }
        const std::string_view entry_name = it->key;
        if (entry_name.empty()) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Empty key in '" + std::string(section_name) + "'"));
        }
        const std::string ctx = std::string(section_name) + "." + std::string(entry_name);
        Result<std::shared_ptr<const AstModule>> ast_res =
            Result<std::shared_ptr<const AstModule>>::failure(
                make_error(ErrorCode::WireDecodeError, "Unreachable"));
        if (it->value_type == Type::Bytes) {
            const auto bytes_opt = buf.try_get_bytes(*map_ofs, HashedKey(entry_name));
            if (!bytes_opt.has_value()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Failed to read AST bytes for '" + ctx + "'"));
            }
            ast_res = decode_ast_from_bytes(*bytes_opt, schema, ctx);
        } else if (it->value_type == Type::Object) {
            ast_res = decode_ast_from_nested_val_ofs(buf, it->value_offset, schema, ctx);
        } else {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "AST entry '" + ctx + "' must be an Object or Lite3 Bytes"));
        }
        if (!ast_res.ok()) {
            return Result<void>::failure(ast_res.diagnostics());
        }
        out.emplace_back(std::string(entry_name), std::move(ast_res.value()));
    }

    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a.first < b.first;
    });
    return Result<void>::success();
}

Result<FieldSpec> decode_field_spec(const Buffer& buf, BufferView view, size_t f_ofs, uint32_t idx) {
    FieldSpec fs;
    const std::string prefix = "fields[" + std::to_string(idx) + "]";

    const auto name_opt = buf.try_get_str(f_ofs, kKeyName);
    if (!name_opt.has_value() || name_opt->empty()) {
        return Result<FieldSpec>::failure(make_error(
            ErrorCode::WireDecodeError,
            prefix + " missing required non-empty string 'name'"));
    }
    fs.name = std::string(*name_opt);

    const auto type_opt = buf.try_get_str(f_ofs, kKeyType);
    if (!type_opt.has_value()) {
        return Result<FieldSpec>::failure(make_error(
            ErrorCode::WireDecodeError,
            prefix + " ('" + fs.name + "') missing required string 'type'"));
    }
    const auto parsed_type = wire_to_field_type(*type_opt);
    if (!parsed_type.has_value()) {
        return Result<FieldSpec>::failure(make_error(
            ErrorCode::WireDecodeError,
            prefix + " ('" + fs.name + "') has unknown field type '" + std::string(*type_opt) + "'"));
    }
    fs.type = *parsed_type;

    if (const Type req_t = buf.get_type_noexcept(f_ofs, kKeyRequired); req_t != Type::Invalid) {
        const auto req_opt = buf.try_get_bool(f_ofs, kKeyRequired);
        if (!req_opt.has_value()) {
            return Result<FieldSpec>::failure(make_error(
                ErrorCode::WireDecodeError,
                prefix + " ('" + fs.name + "') 'required' must be a boolean"));
        }
        fs.required = *req_opt;
    }

    if (const Type enum_t = buf.get_type_noexcept(f_ofs, kKeyEnum); enum_t != Type::Invalid) {
        if (enum_t != Type::Array) {
            return Result<FieldSpec>::failure(make_error(
                ErrorCode::WireDecodeError,
                prefix + " ('" + fs.name + "') 'enum' must be an array of strings"));
        }
        const auto enum_ofs = buf.try_get_arr(f_ofs, kKeyEnum);
        if (!enum_ofs.has_value()) {
            return Result<FieldSpec>::failure(make_error(
                ErrorCode::WireDecodeError,
                prefix + " ('" + fs.name + "') failed to read 'enum' array"));
        }
        const uint32_t ecount = view.arr_size(*enum_ofs);
        if (ecount > kMaxActiveElements || ecount > view.size()) {
            return Result<FieldSpec>::failure(make_error(
                ErrorCode::WireDecodeError,
                prefix + " ('" + fs.name + "') 'enum' array exceeds limit"));
        }
        fs.enum_values.reserve(std::min<uint32_t>(ecount, kInitialReserveCap));
        for (uint32_t i = 0; i < ecount; ++i) {
            const auto ev = buf.arr_try_get_str(*enum_ofs, i);
            if (!ev.has_value()) {
                return Result<FieldSpec>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    prefix + " ('" + fs.name + "') 'enum' entries must be strings"));
            }
            fs.enum_values.emplace_back(*ev);
        }
    }

    if (const Type t = buf.get_type_noexcept(f_ofs, kKeyMinI64); t != Type::Invalid) {
        const auto v = buf.try_get_i64(f_ofs, kKeyMinI64);
        if (!v.has_value()) {
            return Result<FieldSpec>::failure(make_error(
                ErrorCode::WireDecodeError,
                prefix + " ('" + fs.name + "') 'min_i64' must be an int64"));
        }
        fs.min_i64 = *v;
    }

    if (const Type t = buf.get_type_noexcept(f_ofs, kKeyMaxI64); t != Type::Invalid) {
        const auto v = buf.try_get_i64(f_ofs, kKeyMaxI64);
        if (!v.has_value()) {
            return Result<FieldSpec>::failure(make_error(
                ErrorCode::WireDecodeError,
                prefix + " ('" + fs.name + "') 'max_i64' must be an int64"));
        }
        fs.max_i64 = *v;
    }

    auto read_optional_f64 = [&](const HashedKey& hk, std::string_view label,
                                 std::optional<double>& dst) -> Result<void> {
        const Type t = buf.get_type_noexcept(f_ofs, hk);
        if (t == Type::Invalid) {
            return Result<void>::success();
        }
        if (t == Type::Float64) {
            const auto v = buf.try_get_f64(f_ofs, hk);
            if (!v.has_value() || !std::isfinite(*v)) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    prefix + " ('" + fs.name + "') non-finite float64 '" + std::string(label) + "'"));
            }
            dst = *v;
            return Result<void>::success();
        }
        if (t == Type::Int64) {
            const auto v = buf.try_get_i64(f_ofs, hk);
            if (!v.has_value()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    prefix + " ('" + fs.name + "') invalid numeric '" + std::string(label) + "'"));
            }
            dst = static_cast<double>(*v);
            return Result<void>::success();
        }
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError,
            prefix + " ('" + fs.name + "') '" + std::string(label) + "' must be numeric"));
    };

    if (auto r = read_optional_f64(kKeyMinF64, "min_f64", fs.min_f64); !r.ok()) {
        return Result<FieldSpec>::failure(r.diagnostics());
    }
    if (auto r = read_optional_f64(kKeyMaxF64, "max_f64", fs.max_f64); !r.ok()) {
        return Result<FieldSpec>::failure(r.diagnostics());
    }

    return Result<FieldSpec>::success(std::move(fs));
}

Result<ActiveMethodDef> decode_method_def(
    const Buffer& buf,
    size_t m_ofs,
    const Schema& schema,
    bool require_name,
    std::string_view context) {
    ActiveMethodDef mdef;

    if (const Type nt = buf.get_type_noexcept(m_ofs, kKeyName); nt != Type::Invalid) {
        const auto name_opt = buf.try_get_str(m_ofs, kKeyName);
        if (!name_opt.has_value()) {
            return Result<ActiveMethodDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                std::string(context) + " 'name' must be a string"));
        }
        mdef.name = std::string(*name_opt);
    }
    if (require_name && mdef.name.empty()) {
        return Result<ActiveMethodDef>::failure(make_error(
            ErrorCode::WireDecodeError,
            std::string(context) + " missing required non-empty string 'name'"));
    }

    if (const Type dt = buf.get_type_noexcept(m_ofs, kKeyDescription); dt != Type::Invalid) {
        const auto desc_opt = buf.try_get_str(m_ofs, kKeyDescription);
        if (!desc_opt.has_value()) {
            return Result<ActiveMethodDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                std::string(context) + " 'description' must be a string"));
        }
        mdef.description = std::string(*desc_opt);
    }

    if (const Type pt = buf.get_type_noexcept(m_ofs, kKeyPrecondition); pt != Type::Invalid) {
        auto pre_res = decode_ast_from_key(
            buf, m_ofs, kKeyPrecondition, schema, std::string(context) + ".precondition");
        if (!pre_res.ok()) {
            return Result<ActiveMethodDef>::failure(pre_res.diagnostics());
        }
        mdef.precondition = std::move(pre_res.value());
    }

    if (buf.get_type_noexcept(m_ofs, kKeyBody) == Type::Invalid) {
        return Result<ActiveMethodDef>::failure(make_error(
            ErrorCode::WireDecodeError,
            std::string(context) + " missing required 'body' AST"));
    }
    auto body_res = decode_ast_from_key(
        buf, m_ofs, kKeyBody, schema, std::string(context) + ".body");
    if (!body_res.ok()) {
        return Result<ActiveMethodDef>::failure(body_res.diagnostics());
    }
    mdef.body = std::move(body_res.value());

    return Result<ActiveMethodDef>::success(std::move(mdef));
}

Result<ActiveTypeDef> decode_active_type_def(const Buffer& buf, const Schema& schema) {
    const BufferView view = buf.view();
    if (!is_valid_object_view(view)) {
        return Result<ActiveTypeDef>::failure(make_error(
            ErrorCode::WireDecodeError,
            "ActiveTypeDef root must be a valid Lite3 Object"));
    }

    ActiveTypeDef def;

    const auto name_opt = buf.try_get_str(0, kKeyName);
    if (!name_opt.has_value() || name_opt->empty()) {
        return Result<ActiveTypeDef>::failure(make_error(
            ErrorCode::WireDecodeError,
            "ActiveTypeDef missing required non-empty string 'name'"));
    }
    def.name = std::string(*name_opt);

    if (const Type vt = buf.get_type_noexcept(0, kKeyVersion); vt != Type::Invalid) {
        const auto ver_opt = buf.try_get_str(0, kKeyVersion);
        if (!ver_opt.has_value() || ver_opt->empty()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'version' must be a non-empty string"));
        }
        def.version = std::string(*ver_opt);
    } else {
        def.version = "1";
    }

    if (const Type dt = buf.get_type_noexcept(0, kKeyDescription); dt != Type::Invalid) {
        const auto desc_opt = buf.try_get_str(0, kKeyDescription);
        if (!desc_opt.has_value()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'description' must be a string"));
        }
        def.description = std::string(*desc_opt);
    }

    if (const Type mt = buf.get_type_noexcept(0, kKeyMixins); mt != Type::Invalid) {
        if (mt != Type::Array) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'mixins' must be an array of strings"));
        }
        const auto mixins_ofs = buf.try_get_arr(0, kKeyMixins);
        if (!mixins_ofs.has_value()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Failed to access 'mixins' array"));
        }
        const uint32_t mcount = view.arr_size(*mixins_ofs);
        if (mcount > kMaxActiveElements || mcount > view.size()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'mixins' array exceeds limit"));
        }
        def.mixins.reserve(std::min<uint32_t>(mcount, kInitialReserveCap));
        for (uint32_t i = 0; i < mcount; ++i) {
            const auto entry = buf.arr_try_get_str(*mixins_ofs, i);
            if (!entry.has_value() || entry->empty()) {
                return Result<ActiveTypeDef>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveTypeDef 'mixins' entries must be non-empty strings"));
            }
            def.mixins.emplace_back(*entry);
        }
    }

    if (const Type ft = buf.get_type_noexcept(0, kKeyFields); ft != Type::Invalid) {
        if (ft != Type::Array) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'fields' must be an array"));
        }
        const auto fields_ofs = buf.try_get_arr(0, kKeyFields);
        if (!fields_ofs.has_value()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Failed to access 'fields' array"));
        }
        const uint32_t fcount = view.arr_size(*fields_ofs);
        if (fcount > kMaxActiveElements || fcount > view.size()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'fields' array exceeds limit"));
        }
        def.fields.reserve(std::min<uint32_t>(fcount, kInitialReserveCap));
        for (uint32_t i = 0; i < fcount; ++i) {
            const auto f_obj = buf.arr_try_get_obj(*fields_ofs, i);
            if (!f_obj.has_value()) {
                return Result<ActiveTypeDef>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveTypeDef 'fields[" + std::to_string(i) + "]' must be an object"));
            }
            auto fs_res = decode_field_spec(buf, view, *f_obj, i);
            if (!fs_res.ok()) {
                return Result<ActiveTypeDef>::failure(fs_res.diagnostics());
            }
            def.fields.push_back(std::move(fs_res.value()));
        }
    }

    if (auto r = decode_named_ast_map(buf, view, 0, kKeyInvariants, schema, "invariants", def.invariants);
        !r.ok()) {
        return Result<ActiveTypeDef>::failure(r.diagnostics());
    }
    if (auto r = decode_named_ast_map(buf, view, 0, kKeyProperties, schema, "properties", def.properties);
        !r.ok()) {
        return Result<ActiveTypeDef>::failure(r.diagnostics());
    }
    if (auto r = decode_named_ast_map(
            buf, view, 0, kKeyTransitionGuards, schema, "transition_guards", def.transition_guards);
        !r.ok()) {
        return Result<ActiveTypeDef>::failure(r.diagnostics());
    }
    if (auto r = decode_named_ast_map(buf, view, 0, kKeyMigrations, schema, "migrations", def.migrations);
        !r.ok()) {
        return Result<ActiveTypeDef>::failure(r.diagnostics());
    }

    if (const Type ct = buf.get_type_noexcept(0, kKeyConstructor); ct != Type::Invalid) {
        if (ct != Type::Object) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'constructor' must be an object"));
        }
        const auto ctor_ofs = buf.try_get_obj(0, kKeyConstructor);
        if (!ctor_ofs.has_value()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Failed to access 'constructor' object"));
        }
        auto ctor_res = decode_method_def(buf, *ctor_ofs, schema, false, "constructor");
        if (!ctor_res.ok()) {
            return Result<ActiveTypeDef>::failure(ctor_res.diagnostics());
        }
        def.constructor.emplace(std::move(ctor_res.value()));
    }

    if (const Type mt = buf.get_type_noexcept(0, kKeyMethods); mt != Type::Invalid) {
        if (mt != Type::Array) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'methods' must be an array"));
        }
        const auto methods_ofs = buf.try_get_arr(0, kKeyMethods);
        if (!methods_ofs.has_value()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Failed to access 'methods' array"));
        }
        const uint32_t mcount = view.arr_size(*methods_ofs);
        if (mcount > kMaxActiveElements || mcount > view.size()) {
            return Result<ActiveTypeDef>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveTypeDef 'methods' array exceeds limit"));
        }
        def.methods.reserve(std::min<uint32_t>(mcount, kInitialReserveCap));
        for (uint32_t i = 0; i < mcount; ++i) {
            const auto m_obj = buf.arr_try_get_obj(*methods_ofs, i);
            if (!m_obj.has_value()) {
                return Result<ActiveTypeDef>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveTypeDef 'methods[" + std::to_string(i) + "]' must be an object"));
            }
            auto m_res = decode_method_def(
                buf, *m_obj, schema, true, "methods[" + std::to_string(i) + "]");
            if (!m_res.ok()) {
                return Result<ActiveTypeDef>::failure(m_res.diagnostics());
            }
            def.methods.push_back(std::move(m_res.value()));
        }
    }

    return Result<ActiveTypeDef>::success(std::move(def));
}

Result<void> encode_ast_bytes(Buffer& out,
                              size_t parent_ofs,
                              const HashedKey& key,
                              const AstModule& ast,
                              const Schema& schema,
                              Buffer& scratch) {
    auto r = encode_lite3(ast, schema, scratch);
    if (!r.ok()) {
        return r;
    }
    out.set_bytes(parent_ofs, key, as_byte_span(scratch.view()));
    return Result<void>::success();
}

Result<void> encode_named_ast_map_lite3(
    Buffer& out,
    size_t root_ofs,
    const HashedKey& key,
    const std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& entries,
    const Schema& schema,
    Buffer& scratch) {
    if (entries.empty()) {
        return Result<void>::success();
    }
    const size_t map_ofs = out.set_obj(root_ofs, key);
    for (const auto& [name, ast] : entries) {
        if (!ast) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Null AST module for '" + name + "'"));
        }
        auto r = encode_ast_bytes(out, map_ofs, HashedKey(name), *ast, schema, scratch);
        if (!r.ok()) {
            return r;
        }
    }
    return Result<void>::success();
}

Result<void> encode_method_lite3(Buffer& out,
                                 size_t m_ofs,
                                 const ActiveMethodDef& mdef,
                                 const Schema& schema,
                                 Buffer& scratch) {
    if (!mdef.name.empty()) {
        out.set_str(m_ofs, kKeyName, mdef.name);
    }
    if (!mdef.description.empty()) {
        out.set_str(m_ofs, kKeyDescription, mdef.description);
    }
    if (mdef.precondition) {
        auto r = encode_ast_bytes(out, m_ofs, kKeyPrecondition, *mdef.precondition, schema, scratch);
        if (!r.ok()) {
            return r;
        }
    }
    if (!mdef.body) {
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Null body AST for method '" + mdef.name + "'"));
    }
    return encode_ast_bytes(out, m_ofs, kKeyBody, *mdef.body, schema, scratch);
}

Result<void> write_field_spec_json(JsonWriter& w, const FieldSpec& f, bool strict_finite) {
    const std::string_view type_name = field_type_to_wire(f.type);
    if (type_name.empty()) {
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Unsupported field type for field '" + f.name + "'"));
    }
    w.ch('{');
    w.key("name");
    w.str(f.name);
    w.ch(',');
    w.key("type");
    w.str(type_name);
    w.ch(',');
    w.key("required");
    w.boolean(f.required);

    if (!f.enum_values.empty()) {
        w.ch(',');
        w.key("enum");
        w.ch('[');
        for (size_t i = 0; i < f.enum_values.size(); ++i) {
            if (i > 0) w.ch(',');
            w.str(f.enum_values[i]);
        }
        w.ch(']');
    }
    if (f.min_i64.has_value()) {
        w.ch(',');
        w.key("min_i64");
        w.i64(*f.min_i64);
    }
    if (f.max_i64.has_value()) {
        w.ch(',');
        w.key("max_i64");
        w.i64(*f.max_i64);
    }
    if (f.min_f64.has_value()) {
        if (std::isfinite(*f.min_f64)) {
            w.ch(',');
            w.key("min_f64");
            if (!w.f64(*f.min_f64)) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Failed to format min_f64 for field '" + f.name + "'"));
            }
        } else if (strict_finite) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "JSON cannot represent non-finite min_f64 for field '" + f.name + "'"));
        }
    }
    if (f.max_f64.has_value()) {
        if (std::isfinite(*f.max_f64)) {
            w.ch(',');
            w.key("max_f64");
            if (!w.f64(*f.max_f64)) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "Failed to format max_f64 for field '" + f.name + "'"));
            }
        } else if (strict_finite) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "JSON cannot represent non-finite max_f64 for field '" + f.name + "'"));
        }
    }
    w.ch('}');
    return Result<void>::success();
}

Result<void> write_named_ast_map_json(
    JsonWriter& w,
    std::string_view key_name,
    const std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& entries,
    const Schema& schema) {
    if (entries.empty()) {
        return Result<void>::success();
    }
    w.ch(',');
    w.key(key_name);
    w.ch('{');
    for (size_t i = 0; i < entries.size(); ++i) {
        if (i > 0) w.ch(',');
        const auto& [name, ast] = entries[i];
        if (!ast) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Null AST module for '" + name + "'"));
        }
        auto jres = encode_json(*ast, schema);
        if (!jres.ok()) {
            return Result<void>::failure(jres.diagnostics());
        }
        w.key(name);
        w.raw(jres.value());
    }
    w.ch('}');
    return Result<void>::success();
}

Result<void> write_method_json(JsonWriter& w, const ActiveMethodDef& mdef, const Schema& schema) {
    if (!mdef.body) {
        return Result<void>::failure(make_error(
            ErrorCode::WireDecodeError,
            "Null body AST for method '" + mdef.name + "'"));
    }
    w.ch('{');
    bool need_comma = false;
    if (!mdef.name.empty()) {
        w.key("name");
        w.str(mdef.name);
        need_comma = true;
    }
    if (!mdef.description.empty()) {
        if (need_comma) w.ch(',');
        w.key("description");
        w.str(mdef.description);
        need_comma = true;
    }
    if (mdef.precondition) {
        auto pres = encode_json(*mdef.precondition, schema);
        if (!pres.ok()) {
            return Result<void>::failure(pres.diagnostics());
        }
        if (need_comma) w.ch(',');
        w.key("precondition");
        w.raw(pres.value());
        need_comma = true;
    }
    auto bres = encode_json(*mdef.body, schema);
    if (!bres.ok()) {
        return Result<void>::failure(bres.diagnostics());
    }
    if (need_comma) w.ch(',');
    w.key("body");
    w.raw(bres.value());
    w.ch('}');
    return Result<void>::success();
}

}  // namespace

// ============================================================================
// ActiveType JSON & Lite3 Serialization / Deserialization
// ============================================================================

Result<std::shared_ptr<const ActiveType>> ActiveType::compile_lite3(
    const lite3cpp::Buffer& buf,
    const ActiveTypeRegistry* mixin_registry,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits) {
    try {
        if (!schema) {
            schema = default_active_schema();
        }
        auto def_res = decode_active_type_def(buf, *schema);
        if (!def_res.ok()) {
            return Result<std::shared_ptr<const ActiveType>>::failure(def_res.diagnostics());
        }
        return ActiveType::compile(def_res.value(), mixin_registry, std::move(schema), limits);
    } catch (const lite3cpp::exception& e) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("Lite3 ActiveType decode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveType decode error: ") + e.what()));
    } catch (...) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during Lite3 ActiveType decode"));
    }
}

Result<std::shared_ptr<const ActiveType>> ActiveType::compile_json(
    std::string_view json,
    const ActiveTypeRegistry* mixin_registry,
    std::shared_ptr<const Schema> schema,
    ExecLimits limits) {
    try {
        if (json.empty()) {
            return Result<std::shared_ptr<const ActiveType>>::failure(
                make_error(ErrorCode::WireDecodeError, "Empty JSON string for ActiveType"));
        }
        Buffer buf;
        lite3cpp::lite3_json::from_json_into(json, buf);
        return ActiveType::compile_lite3(buf, mixin_registry, std::move(schema), limits);
    } catch (const lite3cpp::exception& e) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON ActiveType decode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON ActiveType decode error: ") + e.what()));
    } catch (...) {
        return Result<std::shared_ptr<const ActiveType>>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during JSON ActiveType decode"));
    }
}

Result<void> ActiveType::encode_lite3(lite3cpp::Buffer& out) const {
    try {
        const std::shared_ptr<const Schema> schema_ref =
            schema_ ? schema_ : default_active_schema();
        const Schema& schema = *schema_ref;
        const ActiveTypeDef& src = flattened_def_;

        out.clear();
        out.init_object();
        out.set_str(0, kKeyName, src.name);
        out.set_str(0, kKeyVersion, src.version);
        if (!src.description.empty()) {
            out.set_str(0, kKeyDescription, src.description);
        }

        if (!src.fields.empty()) {
            const size_t fields_arr = out.set_arr(0, kKeyFields);
            for (const FieldSpec& f : src.fields) {
                const std::string_view type_name = field_type_to_wire(f.type);
                if (type_name.empty()) {
                    out.clear();
                    return Result<void>::failure(make_error(
                        ErrorCode::WireDecodeError,
                        "Unsupported field type for field '" + f.name + "'"));
                }
                const size_t f_ofs = out.arr_append_obj(fields_arr);
                out.set_str(f_ofs, kKeyName, f.name);
                out.set_str(f_ofs, kKeyType, type_name);
                if (f.required) {
                    out.set_bool(f_ofs, kKeyRequired, true);
                }
                if (!f.enum_values.empty()) {
                    const size_t enum_arr = out.set_arr(f_ofs, kKeyEnum);
                    for (const std::string& ev : f.enum_values) {
                        out.arr_append_str(enum_arr, ev);
                    }
                }
                if (f.min_i64.has_value()) {
                    out.set_i64(f_ofs, kKeyMinI64, *f.min_i64);
                }
                if (f.max_i64.has_value()) {
                    out.set_i64(f_ofs, kKeyMaxI64, *f.max_i64);
                }
                if (f.min_f64.has_value()) {
                    if (!std::isfinite(*f.min_f64)) {
                        out.clear();
                        return Result<void>::failure(make_error(
                            ErrorCode::WireDecodeError,
                            "Non-finite min_f64 for field '" + f.name + "'"));
                    }
                    out.set_f64(f_ofs, kKeyMinF64, *f.min_f64);
                }
                if (f.max_f64.has_value()) {
                    if (!std::isfinite(*f.max_f64)) {
                        out.clear();
                        return Result<void>::failure(make_error(
                            ErrorCode::WireDecodeError,
                            "Non-finite max_f64 for field '" + f.name + "'"));
                    }
                    out.set_f64(f_ofs, kKeyMaxF64, *f.max_f64);
                }
            }
        }

        Buffer ast_scratch(512);
        if (auto r = encode_named_ast_map_lite3(out, 0, kKeyInvariants, src.invariants, schema, ast_scratch);
            !r.ok()) {
            out.clear();
            return r;
        }
        if (auto r = encode_named_ast_map_lite3(out, 0, kKeyProperties, src.properties, schema, ast_scratch);
            !r.ok()) {
            out.clear();
            return r;
        }
        if (auto r = encode_named_ast_map_lite3(
                out, 0, kKeyTransitionGuards, src.transition_guards, schema, ast_scratch);
            !r.ok()) {
            out.clear();
            return r;
        }
        if (src.constructor.has_value()) {
            const size_t ctor_ofs = out.set_obj(0, kKeyConstructor);
            if (auto r = encode_method_lite3(out, ctor_ofs, *src.constructor, schema, ast_scratch); !r.ok()) {
                out.clear();
                return r;
            }
        }
        if (!src.methods.empty()) {
            const size_t methods_arr = out.set_arr(0, kKeyMethods);
            for (const ActiveMethodDef& m : src.methods) {
                const size_t m_ofs = out.arr_append_obj(methods_arr);
                if (auto r = encode_method_lite3(out, m_ofs, m, schema, ast_scratch); !r.ok()) {
                    out.clear();
                    return r;
                }
            }
        }
        if (auto r = encode_named_ast_map_lite3(out, 0, kKeyMigrations, src.migrations, schema, ast_scratch);
            !r.ok()) {
            out.clear();
            return r;
        }

        return Result<void>::success();
    } catch (const lite3cpp::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("Lite3 ActiveType encode error: ") + e.what()));
    } catch (const std::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveType encode error: ") + e.what()));
    } catch (...) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during Lite3 ActiveType encode"));
    }
}

Result<std::string> ActiveType::encode_json() const {
    try {
        const std::shared_ptr<const Schema> schema_ref =
            schema_ ? schema_ : default_active_schema();
        const Schema& schema = *schema_ref;
        const ActiveTypeDef& src = flattened_def_;

        JsonWriter w(1024);
        w.ch('{');
        w.key("name");
        w.str(src.name);
        w.ch(',');
        w.key("version");
        w.str(src.version);
        if (!src.description.empty()) {
            w.ch(',');
            w.key("description");
            w.str(src.description);
        }

        if (!src.fields.empty()) {
            w.ch(',');
            w.key("fields");
            w.ch('[');
            for (size_t i = 0; i < src.fields.size(); ++i) {
                if (i > 0) w.ch(',');
                auto fr = write_field_spec_json(w, src.fields[i], true);
                if (!fr.ok()) {
                    return Result<std::string>::failure(fr.diagnostics());
                }
            }
            w.ch(']');
        }

        if (auto r = write_named_ast_map_json(w, "invariants", src.invariants, schema); !r.ok()) {
            return Result<std::string>::failure(r.diagnostics());
        }
        if (auto r = write_named_ast_map_json(w, "properties", src.properties, schema); !r.ok()) {
            return Result<std::string>::failure(r.diagnostics());
        }
        if (auto r = write_named_ast_map_json(w, "transition_guards", src.transition_guards, schema);
            !r.ok()) {
            return Result<std::string>::failure(r.diagnostics());
        }
        if (src.constructor.has_value()) {
            w.ch(',');
            w.key("constructor");
            auto cr = write_method_json(w, *src.constructor, schema);
            if (!cr.ok()) {
                return Result<std::string>::failure(cr.diagnostics());
            }
        }
        if (!src.methods.empty()) {
            w.ch(',');
            w.key("methods");
            w.ch('[');
            for (size_t i = 0; i < src.methods.size(); ++i) {
                if (i > 0) w.ch(',');
                auto mr = write_method_json(w, src.methods[i], schema);
                if (!mr.ok()) {
                    return Result<std::string>::failure(mr.diagnostics());
                }
            }
            w.ch(']');
        }
        if (auto r = write_named_ast_map_json(w, "migrations", src.migrations, schema); !r.ok()) {
            return Result<std::string>::failure(r.diagnostics());
        }

        w.ch('}');
        return Result<std::string>::success(std::move(w).finish());
    } catch (const lite3cpp::exception& e) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON ActiveType encode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("JSON ActiveType encode error: ") + e.what()));
    } catch (...) {
        return Result<std::string>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during JSON ActiveType encode"));
    }
}

std::string ActiveType::export_schema_json() const {
    const ActiveTypeDef& src = flattened_def_;
    JsonWriter w(1024);

    w.ch('{');
    w.key("name");
    w.str(src.name);
    w.ch(',');
    w.key("version");
    w.str(src.version);
    w.ch(',');
    w.key("qualified_name");
    w.str(qualified_name_);
    w.ch(',');
    w.key("type_fingerprint");
    w.str(format_fingerprint_hex(type_fingerprint_));
    w.ch(',');
    w.key("description");
    w.str(src.description);

    w.ch(',');
    w.key("fields");
    w.ch('[');
    for (size_t i = 0; i < src.fields.size(); ++i) {
        if (i > 0) w.ch(',');
        (void)write_field_spec_json(w, src.fields[i], false);
    }
    w.ch(']');

    auto write_name_list = [&](std::string_view key_name,
                               const std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>>& list) {
        w.ch(',');
        w.key(key_name);
        w.ch('[');
        for (size_t i = 0; i < list.size(); ++i) {
            if (i > 0) w.ch(',');
            w.str(list[i].first);
        }
        w.ch(']');
    };

    write_name_list("invariants", src.invariants);
    write_name_list("properties", src.properties);
    write_name_list("transition_guards", src.transition_guards);

    w.ch(',');
    w.key("has_constructor");
    w.boolean(src.constructor.has_value());

    w.ch(',');
    w.key("methods");
    w.ch('[');
    for (size_t i = 0; i < src.methods.size(); ++i) {
        if (i > 0) w.ch(',');
        const ActiveMethodDef& m = src.methods[i];
        w.ch('{');
        w.key("name");
        w.str(m.name);
        w.ch(',');
        w.key("description");
        w.str(m.description);
        w.ch(',');
        w.key("has_precondition");
        w.boolean(m.precondition != nullptr);
        w.ch('}');
    }
    w.ch(']');

    write_name_list("migrations", src.migrations);

    w.ch('}');
    return std::move(w).finish();
}

// ============================================================================
// ActiveEnvelope (Content-Addressed Hybrid Wire Format)
// ============================================================================

Result<void> ActiveEnvelope::pack_single(const ActiveType& type,
                                         lite3cpp::BufferView data,
                                         lite3cpp::Buffer& out) {
    try {
        if (view_overlaps_buffer(data, out)) {
            return Result<void>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ActiveEnvelope::pack_single input data aliases output buffer"));
        }
        if (!is_valid_object_view(data)) {
            out.clear();
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveEnvelope::pack_single data is not a valid Lite3 Object"));
        }

        Buffer type_def_buf(512);
        auto td_res = type.encode_lite3(type_def_buf);
        if (!td_res.ok()) {
            out.clear();
            return td_res;
        }

        out.clear();
        out.init_object();
        out.set_i64(0, kKeyEnvelope, kActiveEnvelopeVersion);
        out.set_str(0, kKeyTypeName, type.name());
        out.set_str(0, kKeyTypeVersion, type.version());
        out.set_i64(0, kKeyTypeFp, static_cast<int64_t>(type.type_fingerprint()));
        out.set_bytes(0, kKeyTypeDef, as_byte_span(type_def_buf.view()));
        out.set_bytes(0, kKeyData, as_byte_span(data));
        return Result<void>::success();
    } catch (const lite3cpp::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveEnvelope pack_single error: ") + e.what()));
    } catch (const std::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveEnvelope pack_single error: ") + e.what()));
    } catch (...) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during ActiveEnvelope::pack_single"));
    }
}

Result<void> ActiveEnvelope::pack_batch(const ActiveType& type,
                                        std::span<const lite3cpp::BufferView> items,
                                        lite3cpp::Buffer& out) {
    try {
        for (const BufferView& item : items) {
            if (view_overlaps_buffer(item, out)) {
                return Result<void>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "ActiveEnvelope::pack_batch input item aliases output buffer"));
            }
        }
        if (items.size() > kMaxActiveElements) {
            out.clear();
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveEnvelope::pack_batch item count exceeds limit"));
        }
        for (size_t i = 0; i < items.size(); ++i) {
            if (!is_valid_object_view(items[i])) {
                out.clear();
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope::pack_batch item[" + std::to_string(i) + "] is not a valid Lite3 Object"));
            }
        }

        Buffer type_def_buf(512);
        auto td_res = type.encode_lite3(type_def_buf);
        if (!td_res.ok()) {
            out.clear();
            return td_res;
        }

        out.clear();
        out.init_object();
        out.set_i64(0, kKeyEnvelope, kActiveEnvelopeVersion);
        out.set_str(0, kKeyTypeName, type.name());
        out.set_str(0, kKeyTypeVersion, type.version());
        out.set_i64(0, kKeyTypeFp, static_cast<int64_t>(type.type_fingerprint()));
        out.set_bytes(0, kKeyTypeDef, as_byte_span(type_def_buf.view()));

        const size_t batch_arr = out.set_arr(0, kKeyBatch);
        for (const BufferView& item : items) {
            out.arr_append_bytes(batch_arr, as_byte_span(item));
        }

        return Result<void>::success();
    } catch (const lite3cpp::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveEnvelope pack_batch error: ") + e.what()));
    } catch (const std::exception& e) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveEnvelope pack_batch error: ") + e.what()));
    } catch (...) {
        out.clear();
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during ActiveEnvelope::pack_batch"));
    }
}

Result<void> ActiveEnvelope::unpack(lite3cpp::BufferView env,
                                    ActiveTypeRegistry& registry,
                                    UnpackedEnvelope& out) {
    out = UnpackedEnvelope{};
    try {
        if (!is_valid_object_view(env)) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveEnvelope buffer is not a valid Lite3 Object"));
        }

        const auto env_ver = env.try_get_i64(0, kKeyEnvelope);
        if (!env_ver.has_value() || *env_ver != kActiveEnvelopeVersion) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveEnvelope missing or unsupported '__envelope' version"));
        }

        const auto fp_opt = env.try_get_i64(0, kKeyTypeFp);
        if (!fp_opt.has_value()) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveEnvelope missing or non-int64 'type_fp'"));
        }
        const uint64_t type_fp = static_cast<uint64_t>(*fp_opt);

        std::optional<std::string_view> expected_name;
        if (const Type nt = env.get_type_noexcept(0, kKeyTypeName); nt != Type::Invalid) {
            expected_name = env.try_get_str(0, kKeyTypeName);
            if (!expected_name.has_value()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope 'type_name' must be a string"));
            }
        }

        std::optional<std::string_view> expected_version;
        if (const Type vt = env.get_type_noexcept(0, kKeyTypeVersion); vt != Type::Invalid) {
            expected_version = env.try_get_str(0, kKeyTypeVersion);
            if (!expected_version.has_value()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope 'type_version' must be a string"));
            }
        }

        // Extract payload: strictly one of 'data' (Bytes) or 'batch' (Array of Bytes)
        const Type data_type = env.get_type_noexcept(0, kKeyData);
        const Type batch_type = env.get_type_noexcept(0, kKeyBatch);
        const bool has_data = (data_type != Type::Invalid);
        const bool has_batch = (batch_type != Type::Invalid);
        if (has_data == has_batch) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                has_data ? "ActiveEnvelope cannot contain both 'data' and 'batch'"
                         : "ActiveEnvelope missing required 'data' or 'batch' payload"));
        }

        std::vector<BufferView> items;
        if (has_data) {
            const auto bytes_opt = env.try_get_bytes(0, kKeyData);
            if (!bytes_opt.has_value()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope 'data' must be Bytes"));
            }
            const BufferView item_view(*bytes_opt);
            if (!is_valid_object_view(item_view)) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope 'data' payload is not a valid Lite3 Object"));
            }
            items.push_back(item_view);
        } else {
            const auto batch_ofs = env.try_get_arr(0, kKeyBatch);
            if (!batch_ofs.has_value()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope 'batch' must be an Array"));
            }
            const uint32_t count = env.arr_size(*batch_ofs);
            if (count > kMaxActiveElements || count > env.size()) {
                return Result<void>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ActiveEnvelope 'batch' length exceeds bounds"));
            }
            items.reserve(std::min<uint32_t>(count, kInitialReserveCap));
            for (uint32_t i = 0; i < count; ++i) {
                const auto item_bytes = env.arr_try_get_bytes(*batch_ofs, i);
                if (!item_bytes.has_value()) {
                    return Result<void>::failure(make_error(
                        ErrorCode::WireDecodeError,
                        "ActiveEnvelope 'batch[" + std::to_string(i) + "]' must be Bytes"));
                }
                const BufferView item_view(*item_bytes);
                if (!is_valid_object_view(item_view)) {
                    return Result<void>::failure(make_error(
                        ErrorCode::WireDecodeError,
                        "ActiveEnvelope 'batch[" + std::to_string(i) + "]' is not a valid Lite3 Object"));
                }
                items.push_back(item_view);
            }
        }

        auto verify_metadata = [&](const ActiveType& ty) -> Result<void> {
            if (expected_name.has_value() && ty.name() != *expected_name) {
                return Result<void>::failure(make_error(
                    ErrorCode::SchemaFingerprintMismatch,
                    "ActiveEnvelope 'type_name' does not match resolved ActiveType"));
            }
            if (expected_version.has_value() && ty.version() != *expected_version) {
                return Result<void>::failure(make_error(
                    ErrorCode::SchemaFingerprintMismatch,
                    "ActiveEnvelope 'type_version' does not match resolved ActiveType"));
            }
            return Result<void>::success();
        };

        // Fast path: fingerprint cache hit skips decoding & compiling 'type_def' entirely.
        if (auto cached = registry.find_by_fingerprint(type_fp)) {
            if (auto mr = verify_metadata(*cached); !mr.ok()) {
                out = UnpackedEnvelope{};
                return mr;
            }
            out.type = std::move(cached);
            out.items = std::move(items);
            return Result<void>::success();
        }

        // Cold path: decode & compile embedded 'type_def', verify fingerprint, register.
        const auto td_bytes = env.try_get_bytes(0, kKeyTypeDef);
        if (!td_bytes.has_value() || td_bytes->empty()) {
            return Result<void>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ActiveEnvelope cache miss and missing or non-bytes 'type_def'"));
        }
        const Buffer td_buf = Buffer::from_view(*td_bytes);
        auto compiled = ActiveType::compile_lite3(td_buf, &registry);
        if (!compiled.ok()) {
            out = UnpackedEnvelope{};
            return Result<void>::failure(compiled.diagnostics());
        }

        const std::shared_ptr<const ActiveType>& ty = compiled.value();
        if (ty->type_fingerprint() != type_fp) {
            out = UnpackedEnvelope{};
            return Result<void>::failure(make_error(
                ErrorCode::SchemaFingerprintMismatch,
                "ActiveEnvelope 'type_fp' does not match compiled 'type_def' fingerprint"));
        }
        if (auto mr = verify_metadata(*ty); !mr.ok()) {
            out = UnpackedEnvelope{};
            return mr;
        }

        registry.register_type(ty);
        out.type = ty;
        out.items = std::move(items);
        return Result<void>::success();
    } catch (const lite3cpp::exception& e) {
        out = UnpackedEnvelope{};
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveEnvelope unpack error: ") + e.what()));
    } catch (const std::exception& e) {
        out = UnpackedEnvelope{};
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, std::string("ActiveEnvelope unpack error: ") + e.what()));
    } catch (...) {
        out = UnpackedEnvelope{};
        return Result<void>::failure(
            make_error(ErrorCode::WireDecodeError, "Unknown error during ActiveEnvelope::unpack"));
    }
}

}  // namespace dendron
