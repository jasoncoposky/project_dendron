#include "dendron/synth.hpp"
#include "json_writer.hpp"

#ifdef DENDRON_SYNTH_HAS_Z3
#include "dendron/synth_z3.hpp"
#endif

#include "buffer.hpp"
#include "exception.hpp"
#include "json.hpp"
#include "node.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace dendron;
using namespace dendron::synth;
using dendron::synth::detail::JsonWriter;
using lite3cpp::Buffer;
using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

#ifdef DENDRON_SYNTH_HAS_Z3
inline constexpr bool kZ3Enabled = true;
#else
inline constexpr bool kZ3Enabled = false;
#endif

inline constexpr size_t kMaxStdioLineBytes = 1048576;       // 1 MiB
inline constexpr size_t kMaxCliFileBytes = 16 * 1024 * 1024;  // 16 MiB
inline constexpr uint32_t kMaxJsonDepth = 256;
inline constexpr uint32_t kMaxVectorItems = 4096;
inline constexpr uint32_t kMaxInvariantItems = 1024;

inline constexpr std::string_view kMissingSealerMessage =
    "Sealing key not configured (fail-closed). Provide --key-file <path>, set "
    "DENDRON_SYNTH_HMAC_KEY, or explicitly pass --allow-unkeyed for local unkeyed mode.";

// Pre-computed Lite3 keys for JSON parsing
inline constexpr HashedKey kKeyJsonRpc("jsonrpc");
inline constexpr HashedKey kKeyId("id");
inline constexpr HashedKey kKeyMethod("method");
inline constexpr HashedKey kKeyParams("params");
inline constexpr HashedKey kKeyUri("uri");
inline constexpr HashedKey kKeyName("name");
inline constexpr HashedKey kKeyArguments("arguments");
inline constexpr HashedKey kKeyProfile("profile");
inline constexpr HashedKey kKeyFormat("format");
inline constexpr HashedKey kKeyStrict("strict");
inline constexpr HashedKey kKeyMaxDepth("max_depth");
inline constexpr HashedKey kKeyAuthorId("author_id");
inline constexpr HashedKey kKeyAuthor("author");
inline constexpr HashedKey kKeyPayload("payload");
inline constexpr HashedKey kKeyPayloadJson("payload_json");
inline constexpr HashedKey kKeyParentBundleId("parent_bundle_id");
inline constexpr HashedKey kKeyTests("tests");
inline constexpr HashedKey kKeyTestVectors("test_vectors");
inline constexpr HashedKey kKeyInvariants("invariants");
inline constexpr HashedKey kKeySafetyInvariants("safety_invariants");
inline constexpr HashedKey kKeyZ3TimeoutMs("z3_timeout_ms");
inline constexpr HashedKey kKeyBundleBase64("bundle_base64");
inline constexpr HashedKey kKeyBundleId("bundle_id");
inline constexpr HashedKey kKeyInput("input");
inline constexpr HashedKey kKeyInputJson("input_json");
inline constexpr HashedKey kKeyNewState("new_state");
inline constexpr HashedKey kKeyNewStateJson("new_state_json");
inline constexpr HashedKey kKeyCtx("ctx");
inline constexpr HashedKey kKeyCtxJson("ctx_json");
inline constexpr HashedKey kKeyOp("op");
inline constexpr HashedKey kKeyTargetName("target_name");
inline constexpr HashedKey kKeyTarget("target");
inline constexpr HashedKey kKeyExpected("expected");
inline constexpr HashedKey kKeyExpectedJson("expected_json");
inline constexpr HashedKey kKeyExpectedOk("expected_ok");
inline constexpr HashedKey kKeyPrecondition("precondition");
inline constexpr HashedKey kKeyPreconditionAstJson("precondition_ast_json");
inline constexpr HashedKey kKeyProperty("property");
inline constexpr HashedKey kKeyPropertyAstJson("property_ast_json");
inline constexpr HashedKey kKeyApproverId("approver_id");
inline constexpr HashedKey kKeyApprover("approver");
inline constexpr HashedKey kKeyRevokerId("revoker_id");
inline constexpr HashedKey kKeyRevoker("revoker");
inline constexpr HashedKey kKeyReason("reason");

// ============================================================================
// 1. Time, Formatting, File I/O, and Sealer Helpers
// ============================================================================

int64_t now_epoch_ms() noexcept {
    const auto now = std::chrono::system_clock::now();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
}

std::string format_fingerprint_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

std::string join_diagnostics(const std::vector<Diagnostic>& diags) {
    if (diags.empty()) {
        return "Unknown error";
    }
    std::string out;
    for (size_t i = 0; i < diags.size(); ++i) {
        if (i > 0) out.append("; ");
        out.append(diags[i].message);
    }
    return out;
}

bool parse_u32(std::string_view sv, uint32_t& out) noexcept {
    if (sv.empty()) {
        return false;
    }
    uint32_t val = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
        return false;
    }
    out = val;
    return true;
}

bool read_stream_bounded(FILE* fp, std::string& out, size_t max_bytes, std::string& err) {
    out.clear();
    char chunk[8192];
    while (true) {
        const size_t n = std::fread(chunk, 1, sizeof(chunk), fp);
        if (n > 0) {
            if (out.size() + n > max_bytes) {
                err = "Input exceeds maximum allowed size (" + std::to_string(max_bytes) +
                      " bytes)";
                return false;
            }
            out.append(chunk, n);
        }
        if (n < sizeof(chunk)) {
            if (std::ferror(fp)) {
                err = "I/O error while reading input stream";
                return false;
            }
            break;
        }
    }
    return true;
}

bool read_file_bytes(std::string_view path,
                     std::vector<uint8_t>& out,
                     size_t max_bytes,
                     std::string& err) {
    out.clear();
    std::ifstream ifs(std::string(path), std::ios::binary);
    if (!ifs.is_open()) {
        err = "Failed to open file for reading: " + std::string(path);
        return false;
    }
    char chunk[8192];
    while (ifs) {
        ifs.read(chunk, static_cast<std::streamsize>(sizeof(chunk)));
        const std::streamsize got = ifs.gcount();
        if (got > 0) {
            const size_t n = static_cast<size_t>(got);
            if (out.size() + n > max_bytes) {
                err = "File exceeds maximum allowed size: " + std::string(path);
                return false;
            }
            out.insert(out.end(),
                       reinterpret_cast<const uint8_t*>(chunk),
                       reinterpret_cast<const uint8_t*>(chunk) + n);
        }
    }
    if (ifs.bad()) {
        err = "I/O error reading file: " + std::string(path);
        return false;
    }
    return true;
}

bool read_text_file_or_stdin(std::string_view path, std::string& out, std::string& err) {
    if (path.empty() || path == "-") {
        return read_stream_bounded(stdin, out, kMaxCliFileBytes, err);
    }
    std::vector<uint8_t> bytes;
    if (!read_file_bytes(path, bytes, kMaxCliFileBytes, err)) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return true;
}

bool write_file_bytes(std::string_view path,
                      std::span<const uint8_t> data,
                      std::string& err) {
    std::ofstream ofs(std::string(path), std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        err = "Failed to open file for writing: " + std::string(path);
        return false;
    }
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    }
    ofs.flush();
    if (!ofs.good()) {
        err = "I/O error writing file: " + std::string(path);
        return false;
    }
    return true;
}

struct SealerConfig {
    std::string key_file;
    std::string key_id = "local-hmac";
    bool allow_unkeyed = false;
};

bool init_sealer(const SealerConfig& cfg,
                 std::unique_ptr<IBundleSealer>& out_sealer,
                 std::string& err) {
    out_sealer.reset();
    if (cfg.key_id.empty()) {
        err = "--key-id must not be empty";
        return false;
    }

    if (!cfg.key_file.empty()) {
        std::vector<uint8_t> raw;
        if (!read_file_bytes(cfg.key_file, raw, 65536, err)) {
            return false;
        }
        std::string secret(reinterpret_cast<const char*>(raw.data()), raw.size());
        for (uint8_t& b : raw) {
            volatile uint8_t* p = &b;
            *p = 0;
        }
        raw.clear();
        while (!secret.empty() && (secret.back() == '\n' || secret.back() == '\r')) {
            secret.pop_back();
        }
        if (secret.empty()) {
            err = "Key file '" + cfg.key_file + "' is empty after stripping trailing newlines";
            return false;
        }
        auto hmac = std::make_unique<HmacSha256Sealer>(cfg.key_id, std::move(secret));
        if (!hmac->valid()) {
            err = "Failed to initialize HMAC-SHA256 sealer from --key-file";
            return false;
        }
        out_sealer = std::move(hmac);
        return true;
    }

    if (const char* env_key = std::getenv("DENDRON_SYNTH_HMAC_KEY");
        env_key != nullptr && env_key[0] != '\0') {
        auto hmac = std::make_unique<HmacSha256Sealer>(cfg.key_id, std::string(env_key));
        if (!hmac->valid()) {
            err = "Failed to initialize HMAC-SHA256 sealer from DENDRON_SYNTH_HMAC_KEY";
            return false;
        }
        out_sealer = std::move(hmac);
        return true;
    }

    if (cfg.allow_unkeyed) {
        out_sealer = std::make_unique<Sha256IntegritySealer>();
        return true;
    }

    // No sealer configured: allowed for profiles/schema and read-only MCP calls.
    return true;
}

// ============================================================================
// 2. Lite3 JSON Parsing & Field Serialization Helpers
// ============================================================================

Type root_type_of(BufferView view) noexcept {
    if (view.size() < lite3cpp::config::node_size) {
        return Type::Invalid;
    }
    const auto* packed = reinterpret_cast<const lite3cpp::PackedNodeLayout*>(view.data());
    return lite3cpp::NodeView(packed).type();
}

bool parse_json_buffer(std::string_view json,
                       Type expected_root,
                       Buffer& out,
                       std::string& err) {
    try {
        out = lite3cpp::lite3_json::from_json_string(json);
        if (root_type_of(out.view()) != expected_root) {
            err = (expected_root == Type::Object) ? "Expected a JSON object"
                                                  : "Expected a JSON array";
            return false;
        }
        return true;
    } catch (const lite3cpp::exception& e) {
        err = std::string("JSON parse error: ") + e.what();
        return false;
    } catch (const std::exception& e) {
        err = std::string("JSON parse error: ") + e.what();
        return false;
    } catch (...) {
        err = "Unknown JSON parse error";
        return false;
    }
}

bool write_lite3_object(BufferView v, size_t obj_ofs, JsonWriter& w, uint32_t depth);
bool write_lite3_array(BufferView v, size_t arr_ofs, JsonWriter& w, uint32_t depth);

bool write_lite3_field_value(BufferView v,
                             size_t obj_ofs,
                             const HashedKey& hk,
                             Type t,
                             JsonWriter& w,
                             uint32_t depth) {
    if (depth > kMaxJsonDepth) {
        return false;
    }
    switch (t) {
        case Type::Null:
            w.raw("null");
            return true;
        case Type::Bool: {
            const auto b = v.try_get_bool(obj_ofs, hk);
            if (!b.has_value()) return false;
            w.boolean(*b);
            return true;
        }
        case Type::Int64: {
            const auto i = v.try_get_i64(obj_ofs, hk);
            if (!i.has_value()) return false;
            w.i64(*i);
            return true;
        }
        case Type::Float64: {
            const auto f = v.try_get_f64(obj_ofs, hk);
            if (!f.has_value()) return false;
            w.f64(*f);
            return true;
        }
        case Type::String: {
            const auto s = v.try_get_str(obj_ofs, hk);
            if (!s.has_value()) return false;
            w.str(*s);
            return true;
        }
        case Type::Bytes: {
            const auto b = v.try_get_bytes(obj_ofs, hk);
            if (!b.has_value()) return false;
            w.str(base64_encode(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(b->data()), b->size())));
            return true;
        }
        case Type::Object: {
            const auto sub = v.try_get_obj(obj_ofs, hk);
            if (!sub.has_value()) return false;
            return write_lite3_object(v, *sub, w, depth + 1);
        }
        case Type::Array: {
            const auto sub = v.try_get_arr(obj_ofs, hk);
            if (!sub.has_value()) return false;
            return write_lite3_array(v, *sub, w, depth + 1);
        }
        default:
            return false;
    }
}

bool write_lite3_object(BufferView v, size_t obj_ofs, JsonWriter& w, uint32_t depth) {
    if (depth > kMaxJsonDepth) {
        return false;
    }
    w.ch('{');
    bool first = true;
    for (auto it = v.begin(obj_ofs); it != v.end(obj_ofs); ++it) {
        if (!first) w.ch(',');
        first = false;
        w.key(it->key);
        const HashedKey hk(it->key);
        if (!write_lite3_field_value(v, obj_ofs, hk, it->value_type, w, depth)) {
            return false;
        }
    }
    w.ch('}');
    return true;
}

bool write_lite3_array(BufferView v, size_t arr_ofs, JsonWriter& w, uint32_t depth) {
    if (depth > kMaxJsonDepth) {
        return false;
    }
    w.ch('[');
    const uint32_t n = v.arr_size(arr_ofs);
    for (uint32_t i = 0; i < n; ++i) {
        if (i > 0) w.ch(',');
        const Type t = v.arr_get_type(arr_ofs, i);
        switch (t) {
            case Type::Null:
                w.raw("null");
                break;
            case Type::Bool: {
                const auto b = v.arr_try_get_bool(arr_ofs, i);
                if (!b.has_value()) return false;
                w.boolean(*b);
                break;
            }
            case Type::Int64: {
                const auto iv = v.arr_try_get_i64(arr_ofs, i);
                if (!iv.has_value()) return false;
                w.i64(*iv);
                break;
            }
            case Type::Float64: {
                const auto fv = v.arr_try_get_f64(arr_ofs, i);
                if (!fv.has_value()) return false;
                w.f64(*fv);
                break;
            }
            case Type::String: {
                const auto sv = v.arr_try_get_str(arr_ofs, i);
                if (!sv.has_value()) return false;
                w.str(*sv);
                break;
            }
            case Type::Bytes: {
                const auto bv = v.arr_try_get_bytes(arr_ofs, i);
                if (!bv.has_value()) return false;
                w.str(base64_encode(std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(bv->data()), bv->size())));
                break;
            }
            case Type::Object: {
                const auto sub = v.arr_try_get_obj(arr_ofs, i);
                if (!sub.has_value()) return false;
                if (!write_lite3_object(v, *sub, w, depth + 1)) return false;
                break;
            }
            case Type::Array: {
                const auto sub = v.arr_try_get_arr(arr_ofs, i);
                if (!sub.has_value()) return false;
                if (!write_lite3_array(v, *sub, w, depth + 1)) return false;
                break;
            }
            default:
                return false;
        }
    }
    w.ch(']');
    return true;
}

std::optional<std::string> serialize_field_json(BufferView v, size_t obj_ofs, const HashedKey& hk) {
    const Type t = v.get_type_noexcept(obj_ofs, hk);
    if (t == Type::Invalid) {
        return std::nullopt;
    }
    JsonWriter w(256);
    if (!write_lite3_field_value(v, obj_ofs, hk, t, w, 0)) {
        return std::nullopt;
    }
    return std::move(w).finish();
}

// Accepts either a JSON string (returned raw) OR an inline JSON object/array (serialized to JSON).
bool extract_json_object_or_string(BufferView v,
                                   size_t obj_ofs,
                                   const HashedKey& primary,
                                   const HashedKey* alias,
                                   std::optional<std::string>& out,
                                   std::string& err,
                                   std::string_view field_label) {
    out.reset();
    const HashedKey* key_used = &primary;
    Type t = v.get_type_noexcept(obj_ofs, primary);
    if (t == Type::Invalid && alias != nullptr) {
        t = v.get_type_noexcept(obj_ofs, *alias);
        key_used = alias;
    }
    if (t == Type::Invalid || t == Type::Null) {
        return true;
    }
    if (t == Type::String) {
        const auto s = v.try_get_str(obj_ofs, *key_used);
        if (!s.has_value()) {
            err = "Failed to read string field '" + std::string(field_label) + "'";
            return false;
        }
        out = std::string(*s);
        return true;
    }
    if (t == Type::Object || t == Type::Array) {
        auto serialized = serialize_field_json(v, obj_ofs, *key_used);
        if (!serialized.has_value()) {
            err = "Failed to serialize JSON field '" + std::string(field_label) + "'";
            return false;
        }
        out = std::move(*serialized);
        return true;
    }
    err = "Field '" + std::string(field_label) + "' must be a JSON object or JSON string";
    return false;
}

bool parse_test_vectors_from_array(BufferView v,
                                   size_t arr_ofs,
                                   std::vector<TestVector>& out,
                                   std::string& err) {
    out.clear();
    const uint32_t count = v.arr_size(arr_ofs);
    if (count > kMaxVectorItems) {
        err = "Too many test vectors (max " + std::to_string(kMaxVectorItems) + ")";
        return false;
    }
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (v.arr_get_type(arr_ofs, i) != Type::Object) {
            err = "Test vector at index " + std::to_string(i) + " must be a JSON object";
            return false;
        }
        const auto obj_opt = v.arr_try_get_obj(arr_ofs, i);
        if (!obj_opt.has_value()) {
            err = "Corrupt test vector object at index " + std::to_string(i);
            return false;
        }
        const size_t o = *obj_opt;
        TestVector vec;

        if (const auto n = v.try_get_str(o, kKeyName); n.has_value()) {
            vec.name = std::string(*n);
        } else {
            vec.name = "test_" + std::to_string(i);
        }

        std::optional<std::string> tmp;
        if (!extract_json_object_or_string(v, o, kKeyInput, &kKeyInputJson, tmp, err, "input")) {
            return false;
        }
        if (tmp.has_value()) vec.input_json = std::move(*tmp);

        if (!extract_json_object_or_string(
                v, o, kKeyNewState, &kKeyNewStateJson, tmp, err, "new_state")) {
            return false;
        }
        if (tmp.has_value()) vec.new_state_json = std::move(*tmp);

        if (!extract_json_object_or_string(v, o, kKeyCtx, &kKeyCtxJson, tmp, err, "ctx")) {
            return false;
        }
        if (tmp.has_value()) vec.ctx_json = std::move(*tmp);

        if (const auto op = v.try_get_str(o, kKeyOp); op.has_value()) {
            vec.op = std::string(*op);
        }
        if (const auto tn = v.try_get_str(o, kKeyTargetName); tn.has_value()) {
            vec.target_name = std::string(*tn);
        } else if (const auto t2 = v.try_get_str(o, kKeyTarget); t2.has_value()) {
            vec.target_name = std::string(*t2);
        }

        if (v.get_type_noexcept(o, kKeyExpectedJson) == Type::String) {
            if (const auto ej = v.try_get_str(o, kKeyExpectedJson); ej.has_value()) {
                vec.expected_json = std::string(*ej);
            }
        } else if (v.get_type_noexcept(o, kKeyExpected) != Type::Invalid) {
            auto ej = serialize_field_json(v, o, kKeyExpected);
            if (!ej.has_value()) {
                err = "Failed to serialize 'expected' in test vector " + std::to_string(i);
                return false;
            }
            vec.expected_json = std::move(*ej);
        }

        if (v.get_type_noexcept(o, kKeyExpectedOk) == Type::Bool) {
            vec.expected_ok = v.try_get_bool(o, kKeyExpectedOk);
        } else if (v.get_type_noexcept(o, kKeyExpectedOk) != Type::Invalid &&
                   v.get_type_noexcept(o, kKeyExpectedOk) != Type::Null) {
            err = "'expected_ok' must be a boolean in test vector " + std::to_string(i);
            return false;
        }

        out.push_back(std::move(vec));
    }
    return true;
}

bool parse_invariants_from_array(BufferView v,
                                 size_t arr_ofs,
                                 std::vector<SafetyInvariantSpec>& out,
                                 std::string& err) {
    out.clear();
    const uint32_t count = v.arr_size(arr_ofs);
    if (count > kMaxInvariantItems) {
        err = "Too many safety invariants (max " + std::to_string(kMaxInvariantItems) + ")";
        return false;
    }
    out.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        if (v.arr_get_type(arr_ofs, i) != Type::Object) {
            err = "Safety invariant at index " + std::to_string(i) + " must be a JSON object";
            return false;
        }
        const auto obj_opt = v.arr_try_get_obj(arr_ofs, i);
        if (!obj_opt.has_value()) {
            err = "Corrupt safety invariant object at index " + std::to_string(i);
            return false;
        }
        const size_t o = *obj_opt;
        SafetyInvariantSpec inv;
        if (const auto n = v.try_get_str(o, kKeyName); n.has_value() && !n->empty()) {
            inv.name = std::string(*n);
        } else {
            inv.name = "invariant_" + std::to_string(i);
        }

        std::optional<std::string> pre;
        if (!extract_json_object_or_string(
                v, o, kKeyPrecondition, &kKeyPreconditionAstJson, pre, err, "precondition")) {
            return false;
        }
        if (pre.has_value()) {
            inv.precondition_ast_json = std::move(*pre);
        }

        std::optional<std::string> prop;
        if (!extract_json_object_or_string(
                v, o, kKeyProperty, &kKeyPropertyAstJson, prop, err, "property")) {
            return false;
        }
        if (!prop.has_value() || prop->empty()) {
            err = "Safety invariant '" + inv.name + "' requires a non-empty 'property' AST";
            return false;
        }
        inv.property_ast_json = std::move(*prop);
        out.push_back(std::move(inv));
    }
    return true;
}

// ============================================================================
// 3. Shared JSON Response Serializers
// ============================================================================

std::string format_profiles_json(const SynthesisRegistry& reg) {
    auto list = reg.list();
    std::sort(list.begin(),
              list.end(),
              [](const std::shared_ptr<const SynthesisProfile>& a,
                 const std::shared_ptr<const SynthesisProfile>& b) {
                  return a->name < b->name;
              });

    JsonWriter w(1024);
    w.ch('{');
    w.key("z3_enabled");
    w.boolean(kZ3Enabled);
    w.ch(',');
    w.key("profiles");
    w.ch('[');
    for (size_t i = 0; i < list.size(); ++i) {
        if (i > 0) w.ch(',');
        const SynthesisProfile& p = *list[i];
        w.ch('{');
        w.key("name");
        w.str(p.name);
        w.ch(',');
        w.key("description");
        w.str(p.description);
        w.ch(',');
        w.key("artifact_kind");
        w.str(artifact_kind_name(p.artifact_kind));
        w.ch(',');
        w.key("trust_tier");
        w.str(trust_tier_name(p.trust_tier));
        w.ch(',');
        w.key("auto_approve_verified");
        w.boolean(p.auto_approve_verified);
        w.ch(',');
        w.key("require_exact_proof");
        w.boolean(p.require_exact_proof);
        w.ch(',');
        w.key("schema_fingerprint");
        w.str(p.schema ? format_fingerprint_hex(p.schema->fingerprint()) : "");
        w.ch('}');
    }
    w.ch(']');
    w.ch('}');
    return std::move(w).finish();
}

void write_certificate_json(const VerificationCertificate& cert, JsonWriter& w) {
    w.ch('{');
    w.key("validated");
    w.boolean(cert.validated);
    w.ch(',');
    w.key("dry_run_passed");
    w.boolean(cert.dry_run_passed);
    w.ch(',');
    w.key("dry_run_count");
    w.u64(cert.dry_run_count);
    w.ch(',');
    w.key("z3_status");
    w.str(proof_check_status_name(cert.z3_status));
    w.ch(',');
    w.key("checks");
    w.ch('[');
    for (size_t i = 0; i < cert.checks.size(); ++i) {
        if (i > 0) w.ch(',');
        const ProofCheckResult& c = cert.checks[i];
        w.ch('{');
        w.key("name");
        w.str(c.name);
        w.ch(',');
        w.key("status");
        w.str(proof_check_status_name(c.status));
        w.ch(',');
        w.key("elapsed_ms");
        w.u64(c.elapsed_ms);
        w.ch(',');
        w.key("detail");
        w.str(c.detail);
        w.ch(',');
        w.key("witness_json");
        w.str(c.witness_json);
        w.ch('}');
    }
    w.ch(']');
    w.ch('}');
}

std::string format_verify_result_json(const SynthesisResult& res, bool keyed) {
    JsonWriter w(2048);
    w.ch('{');
    w.key("ok");
    w.boolean(res.ok);
    w.ch(',');
    w.key("status");
    w.str(bundle_status_name(res.status));
    w.ch(',');
    w.key("bundle_id");
    w.str(res.bundle_id);
    w.ch(',');
    w.key("candidate_sha256");
    w.str(res.candidate_sha256);
    w.ch(',');
    w.key("keyed");
    w.boolean(keyed);
    w.ch(',');
    w.key("diagnostics");
    w.raw(repair_diagnostics_to_json(res.diagnostics));
    w.ch(',');
    w.key("dry_run");
    w.ch('[');
    for (size_t i = 0; i < res.dry_run_results.size(); ++i) {
        if (i > 0) w.ch(',');
        const DryRunResult& dr = res.dry_run_results[i];
        w.ch('{');
        w.key("name");
        w.str(dr.name);
        w.ch(',');
        w.key("ok");
        w.boolean(dr.ok);
        w.ch(',');
        w.key("steps_used");
        w.u64(dr.steps_used);
        w.ch(',');
        w.key("elapsed_ns");
        w.u64(dr.elapsed_ns);
        w.ch(',');
        w.key("actual_json");
        w.str(dr.actual_json);
        w.ch(',');
        w.key("error");
        w.str(dr.error);
        w.ch('}');
    }
    w.ch(']');
    w.ch(',');
    w.key("certificate");
    write_certificate_json(res.certificate, w);
    w.ch(',');
    w.key("bundle_base64");
    w.str(res.ok ? base64_encode(res.bundle_lite3) : std::string{});
    w.ch('}');
    return std::move(w).finish();
}

std::string format_approve_result_json(bool ok,
                                       std::string_view status,
                                       std::string_view bundle_id,
                                       std::string_view approver_id,
                                       bool keyed,
                                       std::string_view bundle_b64,
                                       std::string_view error) {
    JsonWriter w(512);
    w.ch('{');
    w.key("ok");
    w.boolean(ok);
    w.ch(',');
    w.key("status");
    w.str(status);
    w.ch(',');
    w.key("bundle_id");
    w.str(bundle_id);
    w.ch(',');
    w.key("approver_id");
    w.str(approver_id);
    w.ch(',');
    w.key("keyed");
    w.boolean(keyed);
    w.ch(',');
    w.key("bundle_base64");
    w.str(bundle_b64);
    if (!error.empty()) {
        w.ch(',');
        w.key("error");
        w.str(error);
    }
    w.ch('}');
    return std::move(w).finish();
}

std::string format_revoke_result_json(bool ok,
                                      std::string_view status,
                                      std::string_view bundle_id,
                                      std::string_view revoked_by,
                                      std::string_view revoke_reason,
                                      bool keyed,
                                      std::string_view bundle_b64,
                                      std::string_view error) {
    JsonWriter w(512);
    w.ch('{');
    w.key("ok");
    w.boolean(ok);
    w.ch(',');
    w.key("status");
    w.str(status);
    w.ch(',');
    w.key("bundle_id");
    w.str(bundle_id);
    w.ch(',');
    w.key("revoked_by");
    w.str(revoked_by);
    w.ch(',');
    w.key("revoke_reason");
    w.str(revoke_reason);
    w.ch(',');
    w.key("keyed");
    w.boolean(keyed);
    w.ch(',');
    w.key("bundle_base64");
    w.str(bundle_b64);
    if (!error.empty()) {
        w.ch(',');
        w.key("error");
        w.str(error);
    }
    w.ch('}');
    return std::move(w).finish();
}

std::optional<std::string> try_decode_payload_json(std::span<const uint8_t> payload_bytes) {
    if (payload_bytes.size() < lite3cpp::config::node_size) {
        return std::nullopt;
    }
    try {
        const Buffer buf = Buffer::from_view(payload_bytes.data(), payload_bytes.size());
        const Type rt = root_type_of(buf.view());
        if (rt != Type::Object && rt != Type::Array) {
            return std::nullopt;
        }
        return lite3cpp::lite3_json::to_json_string(buf);
    } catch (...) {
        return std::nullopt;
    }
}

std::string format_inspect_ok_json(const VerifiedBundleView& view, bool keyed) {
    JsonWriter w(2048);
    w.ch('{');
    w.key("ok");
    w.boolean(true);
    w.ch(',');
    w.key("version");
    w.i64(view.version);
    w.ch(',');
    w.key("bundle_id");
    w.str(view.bundle_id);
    w.ch(',');
    w.key("profile");
    w.str(view.profile);
    w.ch(',');
    w.key("artifact_kind");
    w.str(artifact_kind_name(view.artifact_kind));
    w.ch(',');
    w.key("schema_fingerprint");
    w.str(view.schema_fingerprint_hex);
    w.ch(',');
    w.key("payload_sha256");
    w.str(view.payload_sha256);
    w.ch(',');
    w.key("exec_limits");
    w.ch('{');
    w.key("max_steps");
    w.u64(view.exec_limits.vm_limits.max_steps);
    w.ch(',');
    w.key("max_depth");
    w.u64(view.exec_limits.vm_limits.max_depth);
    w.ch(',');
    w.key("max_loop_iterations");
    w.u64(view.exec_limits.vm_limits.max_loop_iterations);
    w.ch(',');
    w.key("max_output_bytes");
    w.u64(view.exec_limits.max_output_bytes);
    w.ch(',');
    w.key("max_bytecode_ops");
    w.u64(view.exec_limits.max_bytecode_ops);
    w.ch('}');
    w.ch(',');
    w.key("provenance");
    w.ch('{');
    w.key("author_id");
    w.str(view.provenance.author_id);
    w.ch(',');
    w.key("parent_bundle_id");
    w.str(view.provenance.parent_bundle_id);
    w.ch(',');
    w.key("created_at_ms");
    w.i64(view.provenance.created_at_ms);
    w.ch(',');
    w.key("trust_tier");
    w.str(trust_tier_name(view.provenance.trust_tier));
    w.ch('}');
    w.ch(',');
    w.key("verification");
    write_certificate_json(view.certificate, w);
    w.ch(',');
    w.key("lifecycle");
    w.ch('{');
    w.key("status");
    w.str(bundle_status_name(view.lifecycle.status));
    w.ch(',');
    w.key("approver_id");
    w.str(view.lifecycle.approver_id);
    w.ch(',');
    w.key("approved_at_ms");
    w.i64(view.lifecycle.approved_at_ms);
    w.ch(',');
    w.key("revoked_by");
    w.str(view.lifecycle.revoked_by);
    w.ch(',');
    w.key("revoke_reason");
    w.str(view.lifecycle.revoke_reason);
    w.ch('}');
    w.ch(',');
    w.key("seal");
    w.ch('{');
    w.key("algorithm");
    w.str(view.seal.algorithm);
    w.ch(',');
    w.key("key_id");
    w.str(view.seal.key_id);
    w.ch(',');
    w.key("digest_hex");
    w.str(view.seal.digest_hex);
    w.ch(',');
    w.key("signature_hex");
    w.str(view.seal.signature_hex);
    w.ch('}');
    w.ch(',');
    w.key("keyed");
    w.boolean(keyed);
    if (auto payload_json = try_decode_payload_json(view.payload_bytes); payload_json.has_value()) {
        w.ch(',');
        w.key("payload");
        w.raw(*payload_json);
    }
    w.ch('}');
    return std::move(w).finish();
}

std::string format_inspect_err_json(std::string_view error, bool keyed) {
    JsonWriter w(256);
    w.ch('{');
    w.key("ok");
    w.boolean(false);
    w.ch(',');
    w.key("keyed");
    w.boolean(keyed);
    w.ch(',');
    w.key("error");
    w.str(error);
    w.ch('}');
    return std::move(w).finish();
}

std::string format_dry_run_json(const DryRunResult& dr, bool keyed) {
    JsonWriter w(512);
    w.ch('{');
    w.key("ok");
    w.boolean(dr.ok);
    w.ch(',');
    w.key("steps_used");
    w.u64(dr.steps_used);
    w.ch(',');
    w.key("elapsed_ns");
    w.u64(dr.elapsed_ns);
    w.ch(',');
    w.key("actual_json");
    w.str(dr.actual_json);
    w.ch(',');
    w.key("error");
    w.str(dr.error);
    w.ch(',');
    w.key("keyed");
    w.boolean(keyed);
    w.ch('}');
    return std::move(w).finish();
}

// ============================================================================
// 4. MCP Stdio JSON-RPC 2.0 Server
// ============================================================================

enum class ReadLineStatus {
    Ok,
    Eof,
    TooLong,
};

ReadLineStatus read_bounded_line(FILE* in, std::string& out, size_t max_bytes) {
    out.clear();
    int c = 0;
    while ((c = std::fgetc(in)) != EOF) {
        if (c == '\n') {
            if (!out.empty() && out.back() == '\r') {
                out.pop_back();
            }
            return ReadLineStatus::Ok;
        }
        if (out.size() >= max_bytes) {
            while ((c = std::fgetc(in)) != EOF && c != '\n') {
            }
            out.clear();
            return ReadLineStatus::TooLong;
        }
        out.push_back(static_cast<char>(c));
    }
    if (!out.empty()) {
        if (out.back() == '\r') {
            out.pop_back();
        }
        return ReadLineStatus::Ok;
    }
    return ReadLineStatus::Eof;
}

bool is_all_whitespace(std::string_view sv) noexcept {
    for (char c : sv) {
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            return false;
        }
    }
    return true;
}

void write_stdout_line(std::string_view line) {
    std::fwrite(line.data(), 1, line.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

std::string make_jsonrpc_result(std::string_view id_json, std::string_view result_json) {
    JsonWriter w(result_json.size() + 64);
    w.ch('{');
    w.key("jsonrpc");
    w.str("2.0");
    w.ch(',');
    w.key("id");
    w.raw(id_json);
    w.ch(',');
    w.key("result");
    w.raw(result_json);
    w.ch('}');
    return std::move(w).finish();
}

std::string make_jsonrpc_error(std::string_view id_json, int64_t code, std::string_view message) {
    JsonWriter w(message.size() + 96);
    w.ch('{');
    w.key("jsonrpc");
    w.str("2.0");
    w.ch(',');
    w.key("id");
    w.raw(id_json);
    w.ch(',');
    w.key("error");
    w.ch('{');
    w.key("code");
    w.i64(code);
    w.ch(',');
    w.key("message");
    w.str(message);
    w.ch('}');
    w.ch('}');
    return std::move(w).finish();
}

std::string make_mcp_tool_result(std::string_view text_json, bool is_error) {
    JsonWriter w(text_json.size() + 96);
    w.ch('{');
    w.key("content");
    w.ch('[');
    w.ch('{');
    w.key("type");
    w.str("text");
    w.ch(',');
    w.key("text");
    w.str(text_json);
    w.ch('}');
    w.ch(']');
    w.ch(',');
    w.key("isError");
    w.boolean(is_error);
    w.ch('}');
    return std::move(w).finish();
}

std::string format_mcp_resources_list(const SynthesisRegistry& reg) {
    auto list = reg.list();
    std::sort(list.begin(),
              list.end(),
              [](const std::shared_ptr<const SynthesisProfile>& a,
                 const std::shared_ptr<const SynthesisProfile>& b) {
                  return a->name < b->name;
              });

    JsonWriter w(1024);
    w.ch('{');
    w.key("resources");
    w.ch('[');

    // dendron://profiles
    w.ch('{');
    w.key("uri");
    w.str("dendron://profiles");
    w.ch(',');
    w.key("name");
    w.str("Synthesis Profiles");
    w.ch(',');
    w.key("description");
    w.str("List of registered Dendron synthesis profiles and Z3 capability status");
    w.ch(',');
    w.key("mimeType");
    w.str("application/json");
    w.ch('}');

    for (const auto& p : list) {
        w.ch(',');
        w.ch('{');
        w.key("uri");
        w.str("dendron://schema/" + p->name);
        w.ch(',');
        w.key("name");
        w.str("JSON Schema (" + p->name + ")");
        w.ch(',');
        w.key("description");
        w.str("Type-stratified Draft-2020-12 JSON Schema for " + p->name);
        w.ch(',');
        w.key("mimeType");
        w.str("application/json");
        w.ch('}');

        w.ch(',');
        w.ch('{');
        w.key("uri");
        w.str("dendron://manifest/" + p->name);
        w.ch(',');
        w.key("name");
        w.str("Schema Manifest (" + p->name + ")");
        w.ch(',');
        w.key("description");
        w.str("Compact Dendron schema manifest for " + p->name);
        w.ch(',');
        w.key("mimeType");
        w.str("application/json");
        w.ch('}');
    }

    w.ch(']');
    w.ch('}');
    return std::move(w).finish();
}

std::string format_mcp_resource_templates_list() {
    return R"({"resourceTemplates":[{"uriTemplate":"dendron://schema/{profile}","name":"Profile JSON Schema","description":"Type-stratified Draft-2020-12 JSON Schema for a registered synthesis profile","mimeType":"application/json"},{"uriTemplate":"dendron://manifest/{profile}","name":"Profile Schema Manifest","description":"Compact Dendron schema manifest for a registered synthesis profile","mimeType":"application/json"}]})";
}

std::string format_mcp_tools_list() {
    return R"JSON({"tools":[)JSON"
           R"JSON({"name":"dendron_list_profiles","description":"List registered Dendron synthesis profiles, trust tiers, and Z3 formal verification availability.","inputSchema":{"type":"object","properties":{},"additionalProperties":false}},)JSON"
           R"JSON({"name":"dendron_get_schema","description":"Export the type-stratified Draft-2020-12 JSON Schema or compact manifest for a registered profile.","inputSchema":{"type":"object","properties":{"profile":{"type":"string","description":"Registered profile name (e.g. dendron.predicate.v1)"},"format":{"type":"string","enum":["json-schema","manifest"],"description":"Output format (default: json-schema)"},"strict":{"type":"boolean","description":"Strict JSON Schema mode (default: true)"},"max_depth":{"type":"integer","minimum":0,"description":"Optional acyclic inline unroll depth (0 = recursive $ref)"}},"required":["profile"],"additionalProperties":false}},)JSON"
           R"JSON({"name":"dendron_verify_and_package","description":"Validate, optimize, compile, dry-run, formally verify (when Z3 is enabled), and cryptographically seal a candidate AST or ActiveType into an ExecutableBundle.","inputSchema":{"type":"object","properties":{"profile":{"type":"string"},"author_id":{"type":"string"},"payload":{"description":"Candidate AST or ActiveType JSON object or JSON string"},"parent_bundle_id":{"type":"string"},"tests":{"type":"array","items":{"type":"object"}},"invariants":{"type":"array","items":{"type":"object"}},"z3_timeout_ms":{"type":"integer","minimum":1}},"required":["profile","author_id","payload"],"additionalProperties":false}},)JSON"
           R"JSON({"name":"dendron_dry_run_bundle","description":"Verify a sealed VERIFIED or APPROVED bundle and execute it against a test input under its pinned ExecLimits.","inputSchema":{"type":"object","properties":{"bundle_base64":{"type":"string"},"input":{"description":"Input Lite3 record as JSON object or JSON string"},"new_state":{"description":"Optional new state record for ActiveType transition dry-runs"},"ctx":{"description":"Optional context record as JSON object or JSON string"},"op":{"type":"string","enum":["validate","property","transition","method"]},"target_name":{"type":"string"}},"required":["bundle_base64","input"],"additionalProperties":false}},)JSON"
           R"JSON({"name":"dendron_approve_bundle","description":"Approve a VERIFIED bundle (enforcing approver_id != author_id separation of duties) and return a re-sealed APPROVED bundle.","inputSchema":{"type":"object","properties":{"bundle_base64":{"type":"string"},"approver_id":{"type":"string"}},"required":["bundle_base64","approver_id"],"additionalProperties":false}},)JSON"
           R"JSON({"name":"dendron_revoke_bundle","description":"Revoke a VERIFIED or APPROVED bundle with a recorded revoker and reason, returning a re-sealed REVOKED bundle.","inputSchema":{"type":"object","properties":{"bundle_base64":{"type":"string"},"revoker_id":{"type":"string"},"reason":{"type":"string"}},"required":["bundle_base64","revoker_id","reason"],"additionalProperties":false}},)JSON"
           R"JSON({"name":"dendron_inspect_bundle","description":"Verify the cryptographic seal of a bundle and return its metadata, verification certificate, lifecycle state, and decoded JSON payload.","inputSchema":{"type":"object","properties":{"bundle_base64":{"type":"string"}},"required":["bundle_base64"],"additionalProperties":false}})JSON"
           R"JSON(]})JSON";
}

std::string handle_mcp_resource_read(const SynthesisRegistry& reg,
                                     std::string_view id_json,
                                     BufferView req,
                                     size_t params_ofs) {
    const auto uri_opt = req.try_get_str(params_ofs, kKeyUri);
    if (!uri_opt.has_value() || uri_opt->empty()) {
        return make_jsonrpc_error(id_json, -32602, "resources/read requires string params.uri");
    }
    const std::string_view uri = *uri_opt;
    std::string text;

    constexpr std::string_view kSchemaPrefix = "dendron://schema/";
    constexpr std::string_view kManifestPrefix = "dendron://manifest/";

    if (uri == "dendron://profiles") {
        text = format_profiles_json(reg);
    } else if (uri.size() > kSchemaPrefix.size() &&
               uri.substr(0, kSchemaPrefix.size()) == kSchemaPrefix) {
        const std::string_view prof_name = uri.substr(kSchemaPrefix.size());
        auto res = reg.export_json_schema(prof_name, JsonSchemaOptions{});
        if (!res.ok()) {
            return make_jsonrpc_error(id_json, -32602, join_diagnostics(res.diagnostics()));
        }
        text = std::move(res.value());
    } else if (uri.size() > kManifestPrefix.size() &&
               uri.substr(0, kManifestPrefix.size()) == kManifestPrefix) {
        const std::string_view prof_name = uri.substr(kManifestPrefix.size());
        const auto prof = reg.find(prof_name);
        if (!prof || !prof->schema) {
            return make_jsonrpc_error(
                id_json, -32602, "Unknown synthesis profile: " + std::string(prof_name));
        }
        auto res = export_schema_json(*prof->schema);
        if (!res.ok()) {
            return make_jsonrpc_error(id_json, -32602, join_diagnostics(res.diagnostics()));
        }
        text = std::move(res.value());
    } else {
        return make_jsonrpc_error(
            id_json, -32602, "Unknown resource URI: " + std::string(uri));
    }

    JsonWriter w(text.size() + uri.size() + 96);
    w.ch('{');
    w.key("contents");
    w.ch('[');
    w.ch('{');
    w.key("uri");
    w.str(uri);
    w.ch(',');
    w.key("mimeType");
    w.str("application/json");
    w.ch(',');
    w.key("text");
    w.str(text);
    w.ch('}');
    w.ch(']');
    w.ch('}');
    return make_jsonrpc_result(id_json, std::move(w).finish());
}

std::string handle_mcp_tool_call(const SynthesisRegistry& reg,
                                 const SynthesisPipeline& pipeline,
                                 const IBundleSealer* sealer,
                                 std::string_view id_json,
                                 BufferView req,
                                 size_t params_ofs) {
    const auto tool_name_opt = req.try_get_str(params_ofs, kKeyName);
    if (!tool_name_opt.has_value() || tool_name_opt->empty()) {
        return make_jsonrpc_error(id_json, -32602, "tools/call requires string params.name");
    }
    const std::string_view tool = *tool_name_opt;

    Buffer empty_args_buf;
    BufferView args_view = req;
    size_t args_ofs = 0;
    const Type args_type = req.get_type_noexcept(params_ofs, kKeyArguments);
    if (args_type == Type::Object) {
        args_ofs = *req.try_get_obj(params_ofs, kKeyArguments);
    } else if (args_type == Type::Invalid || args_type == Type::Null) {
        empty_args_buf.init_object();
        args_view = empty_args_buf.view();
        args_ofs = 0;
    } else {
        return make_jsonrpc_error(id_json, -32602, "tools/call params.arguments must be an object");
    }

    if (tool == "dendron_list_profiles") {
        return make_jsonrpc_result(id_json, make_mcp_tool_result(format_profiles_json(reg), false));
    }

    if (tool == "dendron_get_schema") {
        const auto prof_opt = args_view.try_get_str(args_ofs, kKeyProfile);
        if (!prof_opt.has_value() || prof_opt->empty()) {
            return make_jsonrpc_error(id_json, -32602, "dendron_get_schema requires 'profile'");
        }
        std::string_view fmt = "json-schema";
        if (const auto f = args_view.try_get_str(args_ofs, kKeyFormat); f.has_value()) {
            fmt = *f;
        }
        if (fmt == "manifest") {
            const auto prof = reg.find(*prof_opt);
            if (!prof || !prof->schema) {
                JsonWriter ew(128);
                ew.ch('{');
                ew.key("ok");
                ew.boolean(false);
                ew.ch(',');
                ew.key("error");
                ew.str("Unknown profile: " + std::string(*prof_opt));
                ew.ch('}');
                return make_jsonrpc_result(id_json, make_mcp_tool_result(std::move(ew).finish(), true));
            }
            auto res = export_schema_json(*prof->schema);
            if (!res.ok()) {
                JsonWriter ew(128);
                ew.ch('{');
                ew.key("ok");
                ew.boolean(false);
                ew.ch(',');
                ew.key("error");
                ew.str(join_diagnostics(res.diagnostics()));
                ew.ch('}');
                return make_jsonrpc_result(id_json, make_mcp_tool_result(std::move(ew).finish(), true));
            }
            return make_jsonrpc_result(id_json, make_mcp_tool_result(res.value(), false));
        }
        if (fmt != "json-schema") {
            return make_jsonrpc_error(
                id_json, -32602, "Invalid format (expected 'json-schema' or 'manifest')");
        }

        JsonSchemaOptions opts;
        const Type strict_t = args_view.get_type_noexcept(args_ofs, kKeyStrict);
        if (strict_t == Type::Bool) {
            opts.strict_mode = *args_view.try_get_bool(args_ofs, kKeyStrict);
        } else if (strict_t != Type::Invalid && strict_t != Type::Null) {
            return make_jsonrpc_error(id_json, -32602, "'strict' must be a boolean");
        }
        const Type depth_t = args_view.get_type_noexcept(args_ofs, kKeyMaxDepth);
        if (depth_t == Type::Int64) {
            const int64_t d = *args_view.try_get_i64(args_ofs, kKeyMaxDepth);
            if (d < 0 || d > 64) {
                return make_jsonrpc_error(id_json, -32602, "max_depth must be between 0 and 64");
            }
            opts.max_inline_depth = static_cast<uint32_t>(d);
        } else if (depth_t != Type::Invalid && depth_t != Type::Null) {
            return make_jsonrpc_error(id_json, -32602, "'max_depth' must be an integer");
        }

        auto res = reg.export_json_schema(*prof_opt, opts);
        if (!res.ok()) {
            JsonWriter ew(128);
            ew.ch('{');
            ew.key("ok");
            ew.boolean(false);
            ew.ch(',');
            ew.key("error");
            ew.str(join_diagnostics(res.diagnostics()));
            ew.ch('}');
            return make_jsonrpc_result(id_json, make_mcp_tool_result(std::move(ew).finish(), true));
        }
        return make_jsonrpc_result(id_json, make_mcp_tool_result(res.value(), false));
    }

    // All remaining 5 tools require a configured sealer (fail closed!)
    if (tool == "dendron_verify_and_package" || tool == "dendron_dry_run_bundle" ||
        tool == "dendron_approve_bundle" || tool == "dendron_revoke_bundle" ||
        tool == "dendron_inspect_bundle") {
        if (sealer == nullptr) {
            return make_jsonrpc_error(id_json, -32001, kMissingSealerMessage);
        }
    } else {
        return make_jsonrpc_error(id_json, -32602, "Unknown tool: " + std::string(tool));
    }

    const bool keyed = sealer->is_keyed();

    if (tool == "dendron_verify_and_package") {
        const auto prof_opt = args_view.try_get_str(args_ofs, kKeyProfile);
        if (!prof_opt.has_value() || prof_opt->empty()) {
            return make_jsonrpc_error(
                id_json, -32602, "dendron_verify_and_package requires string 'profile'");
        }
        std::string author_id;
        if (const auto a = args_view.try_get_str(args_ofs, kKeyAuthorId); a.has_value()) {
            author_id = std::string(*a);
        } else if (const auto a2 = args_view.try_get_str(args_ofs, kKeyAuthor); a2.has_value()) {
            author_id = std::string(*a2);
        }
        if (author_id.empty()) {
            return make_jsonrpc_error(
                id_json, -32602, "dendron_verify_and_package requires non-empty 'author_id'");
        }

        std::optional<std::string> payload_json;
        std::string err;
        if (!extract_json_object_or_string(
                args_view, args_ofs, kKeyPayload, &kKeyPayloadJson, payload_json, err, "payload") ||
            !payload_json.has_value() || payload_json->empty()) {
            return make_jsonrpc_error(
                id_json, -32602, err.empty() ? "dendron_verify_and_package requires 'payload'" : err);
        }

        SynthesisRequest sreq;
        sreq.profile_name = std::string(*prof_opt);
        sreq.author_id = std::move(author_id);
        sreq.payload_json = std::move(*payload_json);

        if (const auto pb = args_view.try_get_str(args_ofs, kKeyParentBundleId); pb.has_value()) {
            sreq.parent_bundle_id = std::string(*pb);
        }
        const Type zt_t = args_view.get_type_noexcept(args_ofs, kKeyZ3TimeoutMs);
        if (zt_t == Type::Int64) {
            const int64_t zt = *args_view.try_get_i64(args_ofs, kKeyZ3TimeoutMs);
            if (zt <= 0 || zt > 300000) {
                return make_jsonrpc_error(
                    id_json, -32602, "z3_timeout_ms must be between 1 and 300000");
            }
            sreq.z3_timeout_ms = static_cast<uint32_t>(zt);
        } else if (zt_t != Type::Invalid && zt_t != Type::Null) {
            return make_jsonrpc_error(id_json, -32602, "'z3_timeout_ms' must be an integer");
        }

        const Type tests_t1 = args_view.get_type_noexcept(args_ofs, kKeyTests);
        const Type tests_t2 = args_view.get_type_noexcept(args_ofs, kKeyTestVectors);
        if (tests_t1 != Type::Invalid && tests_t1 != Type::Null) {
            if (tests_t1 != Type::Array) {
                return make_jsonrpc_error(id_json, -32602, "'tests' must be an array");
            }
            if (!parse_test_vectors_from_array(
                    args_view, *args_view.try_get_arr(args_ofs, kKeyTests), sreq.test_vectors, err)) {
                return make_jsonrpc_error(id_json, -32602, err);
            }
        } else if (tests_t2 != Type::Invalid && tests_t2 != Type::Null) {
            if (tests_t2 != Type::Array) {
                return make_jsonrpc_error(id_json, -32602, "'test_vectors' must be an array");
            }
            if (!parse_test_vectors_from_array(
                    args_view,
                    *args_view.try_get_arr(args_ofs, kKeyTestVectors),
                    sreq.test_vectors,
                    err)) {
                return make_jsonrpc_error(id_json, -32602, err);
            }
        }

        const Type inv_t1 = args_view.get_type_noexcept(args_ofs, kKeyInvariants);
        const Type inv_t2 = args_view.get_type_noexcept(args_ofs, kKeySafetyInvariants);
        if (inv_t1 != Type::Invalid && inv_t1 != Type::Null) {
            if (inv_t1 != Type::Array) {
                return make_jsonrpc_error(id_json, -32602, "'invariants' must be an array");
            }
            if (!parse_invariants_from_array(
                    args_view,
                    *args_view.try_get_arr(args_ofs, kKeyInvariants),
                    sreq.safety_invariants,
                    err)) {
                return make_jsonrpc_error(id_json, -32602, err);
            }
        } else if (inv_t2 != Type::Invalid && inv_t2 != Type::Null) {
            if (inv_t2 != Type::Array) {
                return make_jsonrpc_error(id_json, -32602, "'safety_invariants' must be an array");
            }
            if (!parse_invariants_from_array(
                    args_view,
                    *args_view.try_get_arr(args_ofs, kKeySafetyInvariants),
                    sreq.safety_invariants,
                    err)) {
                return make_jsonrpc_error(id_json, -32602, err);
            }
        }

        const SynthesisResult sres = pipeline.verify_and_package(sreq, *sealer, now_epoch_ms());
        return make_jsonrpc_result(
            id_json, make_mcp_tool_result(format_verify_result_json(sres, keyed), !sres.ok));
    }

    // Bundle-consuming tools: decode bundle_base64
    const auto b64_opt = args_view.try_get_str(args_ofs, kKeyBundleBase64);
    if (!b64_opt.has_value() || b64_opt->empty()) {
        return make_jsonrpc_error(
            id_json, -32602, std::string(tool) + " requires non-empty string 'bundle_base64'");
    }
    const auto bundle_bytes = base64_decode(*b64_opt);
    if (!bundle_bytes.has_value() || bundle_bytes->empty()) {
        return make_jsonrpc_result(
            id_json,
            make_mcp_tool_result(format_inspect_err_json("Invalid base64 in bundle_base64", keyed),
                                 true));
    }
    const BufferView bview(bundle_bytes->data(), bundle_bytes->size());

    if (tool == "dendron_dry_run_bundle") {
        TestVector vec;
        vec.name = "dry_run";
        std::optional<std::string> tmp;
        std::string err;
        if (!extract_json_object_or_string(
                args_view, args_ofs, kKeyInput, &kKeyInputJson, tmp, err, "input") ||
            !tmp.has_value()) {
            return make_jsonrpc_error(
                id_json, -32602, err.empty() ? "dendron_dry_run_bundle requires 'input'" : err);
        }
        vec.input_json = std::move(*tmp);

        if (!extract_json_object_or_string(
                args_view, args_ofs, kKeyNewState, &kKeyNewStateJson, tmp, err, "new_state")) {
            return make_jsonrpc_error(id_json, -32602, err);
        }
        if (tmp.has_value()) vec.new_state_json = std::move(*tmp);

        if (!extract_json_object_or_string(
                args_view, args_ofs, kKeyCtx, &kKeyCtxJson, tmp, err, "ctx")) {
            return make_jsonrpc_error(id_json, -32602, err);
        }
        if (tmp.has_value()) vec.ctx_json = std::move(*tmp);

        if (const auto op = args_view.try_get_str(args_ofs, kKeyOp); op.has_value()) {
            vec.op = std::string(*op);
        }
        if (const auto tn = args_view.try_get_str(args_ofs, kKeyTargetName); tn.has_value()) {
            vec.target_name = std::string(*tn);
        } else if (const auto t2 = args_view.try_get_str(args_ofs, kKeyTarget); t2.has_value()) {
            vec.target_name = std::string(*t2);
        }

        auto dres = pipeline.dry_run_bundle(
            bview, vec, *sealer, /*require_keyed_seal=*/keyed);
        if (!dres.ok()) {
            DryRunResult fail_dr;
            fail_dr.ok = false;
            fail_dr.error = join_diagnostics(dres.diagnostics());
            return make_jsonrpc_result(
                id_json, make_mcp_tool_result(format_dry_run_json(fail_dr, keyed), true));
        }
        const DryRunResult& dr = dres.value();
        return make_jsonrpc_result(
            id_json, make_mcp_tool_result(format_dry_run_json(dr, keyed), !dr.ok));
    }

    if (tool == "dendron_approve_bundle") {
        std::string approver_id;
        if (const auto a = args_view.try_get_str(args_ofs, kKeyApproverId); a.has_value()) {
            approver_id = std::string(*a);
        } else if (const auto a2 = args_view.try_get_str(args_ofs, kKeyApprover); a2.has_value()) {
            approver_id = std::string(*a2);
        }
        if (approver_id.empty()) {
            return make_jsonrpc_error(
                id_json, -32602, "dendron_approve_bundle requires non-empty 'approver_id'");
        }

        auto ares = approve_bundle(
            bview, approver_id, *sealer, now_epoch_ms(), /*allow_unkeyed=*/!keyed);
        if (!ares.ok()) {
            const std::string err_msg = join_diagnostics(ares.diagnostics());
            return make_jsonrpc_result(
                id_json,
                make_mcp_tool_result(
                    format_approve_result_json(false, "", "", approver_id, keyed, "", err_msg),
                    true));
        }
        const Buffer& out_buf = ares.value();
        const std::string bid(out_buf.try_get_str(0, kKeyBundleId).value_or(""));
        const std::string out_b64 =
            base64_encode(std::span<const uint8_t>(out_buf.data(), out_buf.size()));
        return make_jsonrpc_result(
            id_json,
            make_mcp_tool_result(
                format_approve_result_json(true, "APPROVED", bid, approver_id, keyed, out_b64, ""),
                false));
    }

    if (tool == "dendron_revoke_bundle") {
        std::string revoker_id;
        if (const auto r = args_view.try_get_str(args_ofs, kKeyRevokerId); r.has_value()) {
            revoker_id = std::string(*r);
        } else if (const auto r2 = args_view.try_get_str(args_ofs, kKeyRevoker); r2.has_value()) {
            revoker_id = std::string(*r2);
        }
        if (revoker_id.empty()) {
            return make_jsonrpc_error(
                id_json, -32602, "dendron_revoke_bundle requires non-empty 'revoker_id'");
        }
        const auto reason_opt = args_view.try_get_str(args_ofs, kKeyReason);
        if (!reason_opt.has_value()) {
            return make_jsonrpc_error(
                id_json, -32602, "dendron_revoke_bundle requires string 'reason'");
        }
        const std::string reason(*reason_opt);

        auto rres = revoke_bundle(bview, revoker_id, reason, *sealer, /*allow_unkeyed=*/!keyed);
        if (!rres.ok()) {
            const std::string err_msg = join_diagnostics(rres.diagnostics());
            return make_jsonrpc_result(
                id_json,
                make_mcp_tool_result(
                    format_revoke_result_json(false, "", "", revoker_id, reason, keyed, "", err_msg),
                    true));
        }
        const Buffer& out_buf = rres.value();
        const std::string bid(out_buf.try_get_str(0, kKeyBundleId).value_or(""));
        const std::string out_b64 =
            base64_encode(std::span<const uint8_t>(out_buf.data(), out_buf.size()));
        return make_jsonrpc_result(
            id_json,
            make_mcp_tool_result(
                format_revoke_result_json(
                    true, "REVOKED", bid, revoker_id, reason, keyed, out_b64, ""),
                false));
    }

    // dendron_inspect_bundle
    auto ires = inspect_bundle(bview, *sealer, /*require_keyed_seal=*/keyed);
    if (!ires.ok()) {
        return make_jsonrpc_result(
            id_json,
            make_mcp_tool_result(
                format_inspect_err_json(join_diagnostics(ires.diagnostics()), keyed), true));
    }
    return make_jsonrpc_result(
        id_json, make_mcp_tool_result(format_inspect_ok_json(ires.value(), keyed), false));
}

int run_stdio_server(const SynthesisRegistry& reg,
                     const SynthesisPipeline& pipeline,
                     const IBundleSealer* sealer) {
    std::string line;
    line.reserve(4096);

    while (true) {
        const ReadLineStatus rstat = read_bounded_line(stdin, line, kMaxStdioLineBytes);
        if (rstat == ReadLineStatus::Eof) {
            break;
        }
        if (rstat == ReadLineStatus::TooLong) {
            write_stdout_line(make_jsonrpc_error(
                "null", -32600, "Request line exceeds maximum allowed size (1 MiB)"));
            continue;
        }
        if (is_all_whitespace(line)) {
            continue;
        }

        Buffer req_buf;
        std::string parse_err;
        if (!parse_json_buffer(line, Type::Object, req_buf, parse_err)) {
            write_stdout_line(make_jsonrpc_error("null", -32700, "Parse error: " + parse_err));
            continue;
        }
        const BufferView req = req_buf.view();

        const Type id_type = req.get_type_noexcept(0, kKeyId);
        const bool has_id = (id_type != Type::Invalid);
        std::string id_json = "null";
        if (has_id) {
            if (id_type != Type::String && id_type != Type::Int64 &&
                id_type != Type::Float64 && id_type != Type::Null) {
                write_stdout_line(make_jsonrpc_error(
                    "null", -32600, "Invalid Request: id must be a string, number, or null"));
                continue;
            }
            auto ser_id = serialize_field_json(req, 0, kKeyId);
            if (!ser_id.has_value()) {
                write_stdout_line(make_jsonrpc_error("null", -32600, "Invalid JSON-RPC id"));
                continue;
            }
            id_json = std::move(*ser_id);
        }

        const auto jsonrpc_opt = req.try_get_str(0, kKeyJsonRpc);
        if (!jsonrpc_opt.has_value() || *jsonrpc_opt != "2.0") {
            write_stdout_line(
                make_jsonrpc_error(id_json, -32600, "Invalid Request: expected jsonrpc '2.0'"));
            continue;
        }

        const auto method_opt = req.try_get_str(0, kKeyMethod);
        if (!method_opt.has_value() || method_opt->empty()) {
            write_stdout_line(
                make_jsonrpc_error(id_json, -32600, "Invalid Request: missing string method"));
            continue;
        }
        const std::string_view method = *method_opt;

        // Notifications without an id never emit a response
        if (!has_id) {
            continue;
        }

        if (method == "initialize") {
            write_stdout_line(make_jsonrpc_result(
                id_json,
                R"({"protocolVersion":"2024-11-05","capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"dendron-synth","version":"1.0.0"}})"));
            continue;
        }

        if (method == "notifications/initialized") {
            write_stdout_line(make_jsonrpc_result(id_json, "{}"));
            continue;
        }

        if (method == "ping") {
            write_stdout_line(make_jsonrpc_result(id_json, "{}"));
            continue;
        }

        if (method == "resources/list") {
            write_stdout_line(make_jsonrpc_result(id_json, format_mcp_resources_list(reg)));
            continue;
        }

        if (method == "resources/templates/list") {
            write_stdout_line(
                make_jsonrpc_result(id_json, format_mcp_resource_templates_list()));
            continue;
        }

        if (method == "tools/list") {
            write_stdout_line(make_jsonrpc_result(id_json, format_mcp_tools_list()));
            continue;
        }

        if (method == "resources/read" || method == "tools/call") {
            const auto params_ofs = req.try_get_obj(0, kKeyParams);
            if (!params_ofs.has_value()) {
                write_stdout_line(make_jsonrpc_error(
                    id_json, -32602, std::string(method) + " requires object params"));
                continue;
            }
            if (method == "resources/read") {
                write_stdout_line(handle_mcp_resource_read(reg, id_json, req, *params_ofs));
            } else {
                write_stdout_line(
                    handle_mcp_tool_call(reg, pipeline, sealer, id_json, req, *params_ofs));
            }
            continue;
        }

        write_stdout_line(
            make_jsonrpc_error(id_json, -32601, "Method not found: " + std::string(method)));
    }

    return 0;
}

// ============================================================================
// 5. CLI Subcommand Implementations
// ============================================================================

void print_usage(FILE* out) {
    std::fprintf(
        out,
        "Usage: dendron-synth [global options] <command> [command options]\n"
        "       dendron-synth --stdio [--allow-unkeyed | --key-file <path>] [--key-id <id>]\n\n"
        "Global sealing options:\n"
        "  --key-file <path>   Read HMAC-SHA256 secret from file (or set DENDRON_SYNTH_HMAC_KEY)\n"
        "  --key-id <id>       Key identifier for HMAC-SHA256 seal (default: local-hmac)\n"
        "  --allow-unkeyed     Explicitly allow unkeyed SHA-256 integrity seals (keyed=false)\n\n"
        "Commands:\n"
        "  profiles\n"
        "  schema   --profile <name> [--format json-schema|manifest] [--strict|--no-strict] [--max-depth N]\n"
        "  verify   --profile <name> --author <id> [--input file.json|-] [--tests vectors.json]\n"
        "           [--invariants inv.json] [--parent <id>] [--z3-timeout-ms N] [--out bundle.l3b]\n"
        "  approve  --bundle in.l3b --approver <id> [--out out.l3b]\n"
        "  revoke   --bundle in.l3b --revoker <id> --reason <msg> [--out out.l3b]\n"
        "  inspect  --bundle in.l3b\n"
        "  dry-run  --bundle in.l3b --input record.json [--new-state new.json] [--ctx ctx.json]\n"
        "           [--op validate|property|transition|method] [--target <name>]\n");
}

bool require_value(const std::vector<std::string>& args, size_t& i, std::string_view flag, std::string& out) {
    if (i + 1 >= args.size()) {
        std::fprintf(stderr, "Error: Missing value for %.*s\n",
                     static_cast<int>(flag.size()), flag.data());
        return false;
    }
    out = args[++i];
    return true;
}

int cmd_profiles(const SynthesisRegistry& reg, const std::vector<std::string>& args) {
    if (args.size() > 1) {
        std::fprintf(stderr, "Error: Unexpected argument to 'profiles': %s\n", args[1].c_str());
        return 1;
    }
    write_stdout_line(format_profiles_json(reg));
    return 0;
}

int cmd_schema(const SynthesisRegistry& reg, const std::vector<std::string>& args) {
    std::string profile_name;
    std::string format = "json-schema";
    JsonSchemaOptions opts;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        if (a == "--profile") {
            if (!require_value(args, i, a, profile_name)) return 1;
        } else if (a == "--format") {
            if (!require_value(args, i, a, format)) return 1;
        } else if (a == "--strict") {
            opts.strict_mode = true;
        } else if (a == "--no-strict") {
            opts.strict_mode = false;
        } else if (a == "--max-depth") {
            std::string val;
            if (!require_value(args, i, a, val)) return 1;
            if (!parse_u32(val, opts.max_inline_depth)) {
                std::fprintf(stderr, "Error: Invalid --max-depth value: %s\n", val.c_str());
                return 1;
            }
        } else {
            std::fprintf(stderr, "Error: Unknown option for 'schema': %s\n", args[i].c_str());
            return 1;
        }
    }

    if (profile_name.empty()) {
        std::fprintf(stderr, "Error: 'schema' requires --profile <name>\n");
        return 1;
    }

    if (format == "json-schema") {
        auto res = reg.export_json_schema(profile_name, opts);
        if (!res.ok()) {
            std::fprintf(stderr, "Error: %s\n", join_diagnostics(res.diagnostics()).c_str());
            return 1;
        }
        write_stdout_line(res.value());
        return 0;
    }

    if (format == "manifest") {
        const auto prof = reg.find(profile_name);
        if (!prof || !prof->schema) {
            std::fprintf(stderr, "Error: Unknown synthesis profile '%s'\n", profile_name.c_str());
            return 1;
        }
        auto res = export_schema_json(*prof->schema);
        if (!res.ok()) {
            std::fprintf(stderr, "Error: %s\n", join_diagnostics(res.diagnostics()).c_str());
            return 1;
        }
        write_stdout_line(res.value());
        return 0;
    }

    std::fprintf(stderr, "Error: Invalid --format '%s' (expected json-schema or manifest)\n",
                 format.c_str());
    return 1;
}

int cmd_verify(const SynthesisPipeline& pipeline,
               const IBundleSealer* sealer,
               const std::vector<std::string>& args) {
    if (sealer == nullptr) {
        std::fprintf(stderr, "Error: %.*s\n",
                     static_cast<int>(kMissingSealerMessage.size()),
                     kMissingSealerMessage.data());
        return 1;
    }

    SynthesisRequest req;
    std::string input_path = "-";
    std::string tests_path;
    std::string invariants_path;
    std::string out_path;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        if (a == "--profile") {
            if (!require_value(args, i, a, req.profile_name)) return 1;
        } else if (a == "--author") {
            if (!require_value(args, i, a, req.author_id)) return 1;
        } else if (a == "--input") {
            if (!require_value(args, i, a, input_path)) return 1;
        } else if (a == "--tests") {
            if (!require_value(args, i, a, tests_path)) return 1;
        } else if (a == "--invariants") {
            if (!require_value(args, i, a, invariants_path)) return 1;
        } else if (a == "--parent") {
            if (!require_value(args, i, a, req.parent_bundle_id)) return 1;
        } else if (a == "--z3-timeout-ms") {
            std::string val;
            if (!require_value(args, i, a, val)) return 1;
            if (!parse_u32(val, req.z3_timeout_ms) || req.z3_timeout_ms == 0) {
                std::fprintf(stderr, "Error: Invalid --z3-timeout-ms value: %s\n", val.c_str());
                return 1;
            }
        } else if (a == "--out") {
            if (!require_value(args, i, a, out_path)) return 1;
        } else {
            std::fprintf(stderr, "Error: Unknown option for 'verify': %s\n", args[i].c_str());
            return 1;
        }
    }

    if (req.profile_name.empty()) {
        std::fprintf(stderr, "Error: 'verify' requires --profile <name>\n");
        return 1;
    }
    if (req.author_id.empty()) {
        std::fprintf(stderr, "Error: 'verify' requires --author <id>\n");
        return 1;
    }

    std::string err;
    if (!read_text_file_or_stdin(input_path, req.payload_json, err)) {
        std::fprintf(stderr, "Error: %s\n", err.c_str());
        return 1;
    }

    if (!tests_path.empty()) {
        std::string tests_text;
        if (!read_text_file_or_stdin(tests_path, tests_text, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
        Buffer tests_buf;
        if (!parse_json_buffer(tests_text, Type::Array, tests_buf, err) ||
            !parse_test_vectors_from_array(tests_buf.view(), 0, req.test_vectors, err)) {
            std::fprintf(stderr, "Error parsing --tests: %s\n", err.c_str());
            return 1;
        }
    }

    if (!invariants_path.empty()) {
        std::string inv_text;
        if (!read_text_file_or_stdin(invariants_path, inv_text, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
        Buffer inv_buf;
        if (!parse_json_buffer(inv_text, Type::Array, inv_buf, err) ||
            !parse_invariants_from_array(inv_buf.view(), 0, req.safety_invariants, err)) {
            std::fprintf(stderr, "Error parsing --invariants: %s\n", err.c_str());
            return 1;
        }
    }

    const SynthesisResult res = pipeline.verify_and_package(req, *sealer, now_epoch_ms());
    if (res.ok && !out_path.empty()) {
        if (!write_file_bytes(out_path, res.bundle_lite3, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
    }

    write_stdout_line(format_verify_result_json(res, sealer->is_keyed()));
    return res.ok ? 0 : 2;
}

int cmd_approve(const IBundleSealer* sealer, const std::vector<std::string>& args) {
    if (sealer == nullptr) {
        std::fprintf(stderr, "Error: %.*s\n",
                     static_cast<int>(kMissingSealerMessage.size()),
                     kMissingSealerMessage.data());
        return 1;
    }

    std::string bundle_path;
    std::string approver_id;
    std::string out_path;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        if (a == "--bundle") {
            if (!require_value(args, i, a, bundle_path)) return 1;
        } else if (a == "--approver") {
            if (!require_value(args, i, a, approver_id)) return 1;
        } else if (a == "--out") {
            if (!require_value(args, i, a, out_path)) return 1;
        } else {
            std::fprintf(stderr, "Error: Unknown option for 'approve': %s\n", args[i].c_str());
            return 1;
        }
    }

    if (bundle_path.empty() || approver_id.empty()) {
        std::fprintf(stderr, "Error: 'approve' requires --bundle <path> and --approver <id>\n");
        return 1;
    }

    std::vector<uint8_t> raw;
    std::string err;
    if (!read_file_bytes(bundle_path, raw, kMaxCliFileBytes, err)) {
        std::fprintf(stderr, "Error: %s\n", err.c_str());
        return 1;
    }

    const bool keyed = sealer->is_keyed();
    auto res = approve_bundle(
        BufferView(raw.data(), raw.size()),
        approver_id,
        *sealer,
        now_epoch_ms(),
        /*allow_unkeyed=*/!keyed);

    if (!res.ok()) {
        write_stdout_line(format_approve_result_json(
            false, "", "", approver_id, keyed, "", join_diagnostics(res.diagnostics())));
        return 2;
    }

    const Buffer& out_buf = res.value();
    const std::span<const uint8_t> out_span(out_buf.data(), out_buf.size());
    if (!out_path.empty()) {
        if (!write_file_bytes(out_path, out_span, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
    }

    const std::string bid(out_buf.try_get_str(0, kKeyBundleId).value_or(""));
    write_stdout_line(format_approve_result_json(
        true, "APPROVED", bid, approver_id, keyed, base64_encode(out_span), ""));
    return 0;
}

int cmd_revoke(const IBundleSealer* sealer, const std::vector<std::string>& args) {
    if (sealer == nullptr) {
        std::fprintf(stderr, "Error: %.*s\n",
                     static_cast<int>(kMissingSealerMessage.size()),
                     kMissingSealerMessage.data());
        return 1;
    }

    std::string bundle_path;
    std::string revoker_id;
    std::string reason;
    bool has_reason = false;
    std::string out_path;

    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        if (a == "--bundle") {
            if (!require_value(args, i, a, bundle_path)) return 1;
        } else if (a == "--revoker") {
            if (!require_value(args, i, a, revoker_id)) return 1;
        } else if (a == "--reason") {
            if (!require_value(args, i, a, reason)) return 1;
            has_reason = true;
        } else if (a == "--out") {
            if (!require_value(args, i, a, out_path)) return 1;
        } else {
            std::fprintf(stderr, "Error: Unknown option for 'revoke': %s\n", args[i].c_str());
            return 1;
        }
    }

    if (bundle_path.empty() || revoker_id.empty() || !has_reason) {
        std::fprintf(
            stderr,
            "Error: 'revoke' requires --bundle <path>, --revoker <id>, and --reason <msg>\n");
        return 1;
    }

    std::vector<uint8_t> raw;
    std::string err;
    if (!read_file_bytes(bundle_path, raw, kMaxCliFileBytes, err)) {
        std::fprintf(stderr, "Error: %s\n", err.c_str());
        return 1;
    }

    const bool keyed = sealer->is_keyed();
    auto res = revoke_bundle(
        BufferView(raw.data(), raw.size()),
        revoker_id,
        reason,
        *sealer,
        /*allow_unkeyed=*/!keyed);

    if (!res.ok()) {
        write_stdout_line(format_revoke_result_json(
            false, "", "", revoker_id, reason, keyed, "", join_diagnostics(res.diagnostics())));
        return 2;
    }

    const Buffer& out_buf = res.value();
    const std::span<const uint8_t> out_span(out_buf.data(), out_buf.size());
    if (!out_path.empty()) {
        if (!write_file_bytes(out_path, out_span, err)) {
            std::fprintf(stderr, "Error: %s\n", err.c_str());
            return 1;
        }
    }

    const std::string bid(out_buf.try_get_str(0, kKeyBundleId).value_or(""));
    write_stdout_line(format_revoke_result_json(
        true, "REVOKED", bid, revoker_id, reason, keyed, base64_encode(out_span), ""));
    return 0;
}

int cmd_inspect(const IBundleSealer* sealer, const std::vector<std::string>& args) {
    if (sealer == nullptr) {
        std::fprintf(stderr, "Error: %.*s\n",
                     static_cast<int>(kMissingSealerMessage.size()),
                     kMissingSealerMessage.data());
        return 1;
    }

    std::string bundle_path;
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        if (a == "--bundle") {
            if (!require_value(args, i, a, bundle_path)) return 1;
        } else {
            std::fprintf(stderr, "Error: Unknown option for 'inspect': %s\n", args[i].c_str());
            return 1;
        }
    }

    if (bundle_path.empty()) {
        std::fprintf(stderr, "Error: 'inspect' requires --bundle <path>\n");
        return 1;
    }

    std::vector<uint8_t> raw;
    std::string err;
    if (!read_file_bytes(bundle_path, raw, kMaxCliFileBytes, err)) {
        std::fprintf(stderr, "Error: %s\n", err.c_str());
        return 1;
    }

    const bool keyed = sealer->is_keyed();
    auto res = inspect_bundle(
        BufferView(raw.data(), raw.size()), *sealer, /*require_keyed_seal=*/keyed);
    if (!res.ok()) {
        write_stdout_line(format_inspect_err_json(join_diagnostics(res.diagnostics()), keyed));
        return 2;
    }

    write_stdout_line(format_inspect_ok_json(res.value(), keyed));
    return 0;
}

int cmd_dry_run(const SynthesisPipeline& pipeline,
                const IBundleSealer* sealer,
                const std::vector<std::string>& args) {
    if (sealer == nullptr) {
        std::fprintf(stderr, "Error: %.*s\n",
                     static_cast<int>(kMissingSealerMessage.size()),
                     kMissingSealerMessage.data());
        return 1;
    }

    std::string bundle_path;
    std::string input_path;
    std::string new_state_path;
    std::string ctx_path;
    TestVector vec;
    vec.name = "dry_run";

    for (size_t i = 1; i < args.size(); ++i) {
        const std::string_view a = args[i];
        if (a == "--bundle") {
            if (!require_value(args, i, a, bundle_path)) return 1;
        } else if (a == "--input") {
            if (!require_value(args, i, a, input_path)) return 1;
        } else if (a == "--new-state") {
            if (!require_value(args, i, a, new_state_path)) return 1;
        } else if (a == "--ctx") {
            if (!require_value(args, i, a, ctx_path)) return 1;
        } else if (a == "--op") {
            if (!require_value(args, i, a, vec.op)) return 1;
        } else if (a == "--target") {
            if (!require_value(args, i, a, vec.target_name)) return 1;
        } else {
            std::fprintf(stderr, "Error: Unknown option for 'dry-run': %s\n", args[i].c_str());
            return 1;
        }
    }

    if (bundle_path.empty() || input_path.empty()) {
        std::fprintf(stderr, "Error: 'dry-run' requires --bundle <path> and --input <path|->\n");
        return 1;
    }

    std::vector<uint8_t> raw;
    std::string err;
    if (!read_file_bytes(bundle_path, raw, kMaxCliFileBytes, err)) {
        std::fprintf(stderr, "Error: %s\n", err.c_str());
        return 1;
    }
    if (!read_text_file_or_stdin(input_path, vec.input_json, err)) {
        std::fprintf(stderr, "Error reading --input: %s\n", err.c_str());
        return 1;
    }
    if (!new_state_path.empty() &&
        !read_text_file_or_stdin(new_state_path, vec.new_state_json, err)) {
        std::fprintf(stderr, "Error reading --new-state: %s\n", err.c_str());
        return 1;
    }
    if (!ctx_path.empty() && !read_text_file_or_stdin(ctx_path, vec.ctx_json, err)) {
        std::fprintf(stderr, "Error reading --ctx: %s\n", err.c_str());
        return 1;
    }

    const bool keyed = sealer->is_keyed();
    auto res = pipeline.dry_run_bundle(
        BufferView(raw.data(), raw.size()), vec, *sealer, /*require_keyed_seal=*/keyed);
    if (!res.ok()) {
        DryRunResult fail_dr;
        fail_dr.ok = false;
        fail_dr.error = join_diagnostics(res.diagnostics());
        write_stdout_line(format_dry_run_json(fail_dr, keyed));
        return 2;
    }

    const DryRunResult& dr = res.value();
    write_stdout_line(format_dry_run_json(dr, keyed));
    return dr.ok ? 0 : 2;
}

}  // namespace

int main(int argc, char** argv) {
    SealerConfig sealer_cfg;
    bool stdio_mode = false;
    bool show_help = false;
    std::vector<std::string> cmd_args;
    cmd_args.reserve(static_cast<size_t>(argc));

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--stdio") {
            stdio_mode = true;
        } else if (arg == "--allow-unkeyed") {
            sealer_cfg.allow_unkeyed = true;
        } else if (arg == "--key-file") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Error: Missing value for --key-file\n");
                return 1;
            }
            sealer_cfg.key_file = argv[++i];
        } else if (arg == "--key-id") {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "Error: Missing value for --key-id\n");
                return 1;
            }
            sealer_cfg.key_id = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            show_help = true;
        } else {
            cmd_args.emplace_back(arg);
        }
    }

    if (show_help) {
        print_usage(stdout);
        return 0;
    }

    std::unique_ptr<IBundleSealer> sealer;
    std::string sealer_err;
    if (!init_sealer(sealer_cfg, sealer, sealer_err)) {
        std::fprintf(stderr, "Error: %s\n", sealer_err.c_str());
        return 1;
    }

    SynthesisRegistry registry;
    register_builtin_profiles(registry);
#ifdef DENDRON_SYNTH_HAS_Z3
    attach_builtin_z3_verifiers(registry);
#endif
    SynthesisPipeline pipeline(registry);

    if (stdio_mode) {
        if (!cmd_args.empty()) {
            std::fprintf(stderr, "Error: Unexpected argument in --stdio mode: %s\n",
                         cmd_args[0].c_str());
            return 1;
        }
        return run_stdio_server(registry, pipeline, sealer.get());
    }

    if (cmd_args.empty()) {
        print_usage(stderr);
        return 1;
    }

    const std::string_view sub = cmd_args[0];
    if (sub == "profiles") {
        return cmd_profiles(registry, cmd_args);
    }
    if (sub == "schema") {
        return cmd_schema(registry, cmd_args);
    }
    if (sub == "verify") {
        return cmd_verify(pipeline, sealer.get(), cmd_args);
    }
    if (sub == "approve") {
        return cmd_approve(sealer.get(), cmd_args);
    }
    if (sub == "revoke") {
        return cmd_revoke(sealer.get(), cmd_args);
    }
    if (sub == "inspect") {
        return cmd_inspect(sealer.get(), cmd_args);
    }
    if (sub == "dry-run") {
        return cmd_dry_run(pipeline, sealer.get(), cmd_args);
    }

    std::fprintf(stderr, "Error: Unknown subcommand '%s'\n", cmd_args[0].c_str());
    print_usage(stderr);
    return 1;
}
