#include "dendron/capability.hpp"
#include "proofcert_internal.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace dendron::cap {

namespace {

using dendron::proofcert::detail::append_i64_le;
using dendron::proofcert::detail::append_json_escaped;
using dendron::proofcert::detail::append_len_prefixed;
using dendron::proofcert::detail::append_u64_le;
using dendron::proofcert::detail::append_u8;
using dendron::proofcert::detail::decode_lower_hex;
using dendron::proofcert::detail::has_nul;
using dendron::proofcert::detail::kMaxCodecBytes;
using dendron::proofcert::detail::set_err;
using dendron::proofcert::detail::StrictJsonReader;
using dendron::proofcert::detail::to_lower_hex;

inline constexpr char kCapDomain[] = "dendron.cap@1";  // 14 bytes incl. NUL

inline constexpr morphe::HashedKey kKeySchema("schema");
inline constexpr morphe::HashedKey kKeyCapKind("cap_kind");
inline constexpr morphe::HashedKey kKeyZone("zone");
inline constexpr morphe::HashedKey kKeyRepo("repo");
inline constexpr morphe::HashedKey kKeyBranch("branch");
inline constexpr morphe::HashedKey kKeyTarget("target");
inline constexpr morphe::HashedKey kKeyAllowedOpMask("allowed_op_mask");
inline constexpr morphe::HashedKey kKeyWriterEpoch("writer_epoch");
inline constexpr morphe::HashedKey kKeyPolicyDigest("policy_digest");
inline constexpr morphe::HashedKey kKeyObligationsMask("obligations_mask");
inline constexpr morphe::HashedKey kKeyIssuedAtUs("issued_at_us");
inline constexpr morphe::HashedKey kKeyExpiresAtUs("expires_at_us");
inline constexpr morphe::HashedKey kKeyJti("jti");
inline constexpr morphe::HashedKey kKeyMacHex("mac_hex");

bool is_valid_object_view(morphe::BufferView view) noexcept {
    if (view.data() == nullptr || view.size() < morphe::config::node_size ||
        view.size() > kMaxCodecBytes) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const morphe::PackedNodeLayout*>(view.data());
    return morphe::NodeView(root_packed).type() == morphe::Type::Object;
}

bool cap_strings_free_of_nul(const Capability& cap) noexcept {
    return !has_nul(cap.schema) &&
           !has_nul(cap.zone) &&
           !has_nul(cap.repo) &&
           !has_nul(cap.branch) &&
           !has_nul(cap.target) &&
           !has_nul(cap.policy_digest) &&
           !has_nul(cap.jti) &&
           !has_nul(cap.mac_hex);
}

int32_t cap_kind_to_i32(CapKind kind) noexcept {
    switch (kind) {
        case CapKind::UserOp: return 0;
        case CapKind::SystemOp: return 1;
    }
    return -1;
}

bool compute_cap_hmac(
    const Capability& cap,
    std::span<const uint8_t> hmac_key,
    std::array<uint8_t, 32>& out_mac,
    std::string* err) {
    if (hmac_key.empty() ||
        hmac_key.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        set_err(err, "cap: invalid HMAC key length");
        return false;
    }
    const int32_t kind_i32 = cap_kind_to_i32(cap.cap_kind);
    if (kind_i32 != 0 && kind_i32 != 1) {
        set_err(err, "cap: invalid cap_kind");
        return false;
    }
    if (!cap_strings_free_of_nul(cap)) {
        set_err(err, "cap: NUL byte in capability field rejected");
        return false;
    }

    std::vector<uint8_t> payload;
    payload.reserve(256);
    payload.insert(payload.end(),
                   reinterpret_cast<const uint8_t*>(kCapDomain),
                   reinterpret_cast<const uint8_t*>(kCapDomain) + sizeof(kCapDomain));
    append_len_prefixed(payload, cap.schema);
    append_u8(payload, static_cast<uint8_t>(kind_i32));
    append_len_prefixed(payload, cap.zone);
    append_len_prefixed(payload, cap.repo);
    append_len_prefixed(payload, cap.branch);
    append_len_prefixed(payload, cap.target);
    append_u64_le(payload, cap.allowed_op_mask);
    append_i64_le(payload, cap.writer_epoch);
    append_len_prefixed(payload, cap.policy_digest);
    append_u64_le(payload, cap.obligations_mask);
    append_i64_le(payload, cap.issued_at_us);
    append_i64_le(payload, cap.expires_at_us);
    append_len_prefixed(payload, cap.jti);

    unsigned int mac_len = 0;
    unsigned char* res = ::HMAC(
        EVP_sha256(),
        hmac_key.data(),
        static_cast<int>(hmac_key.size()),
        payload.data(),
        payload.size(),
        out_mac.data(),
        &mac_len);
    if (res == nullptr || mac_len != 32u) {
        ERR_clear_error();
        set_err(err, "cap: OpenSSL HMAC-SHA256 failed");
        return false;
    }
    return true;
}

int32_t call_cap_admit(
    int32_t cap_kind,
    uint64_t allowed_op_mask,
    uint64_t requested_op_bit,
    int64_t now_us,
    int64_t expires_at_us,
    int64_t cap_epoch,
    int64_t min_epoch,
    int32_t mac_ok,
    int32_t scope_ok,
    int32_t is_user_response) noexcept {
#ifdef DENDRON_USE_TELOS
    return ::dendron_cap_admit(
        cap_kind, allowed_op_mask, requested_op_bit,
        now_us, expires_at_us, cap_epoch, min_epoch,
        mac_ok, scope_ok, is_user_response);
#else
    if (mac_ok != 1 || scope_ok != 1) return 0;
    if (cap_kind != 0 && cap_kind != 1) return 0;
    if (is_user_response != 0 && is_user_response != 1) return 0;
    if (cap_kind == 1 && is_user_response != 0) return 0;
    if (requested_op_bit == 0) return 0;
    if ((requested_op_bit & (requested_op_bit - 1u)) != 0) return 0;
    if ((allowed_op_mask & requested_op_bit) != requested_op_bit) return 0;
    if (now_us < 0 || expires_at_us <= now_us) return 0;
    if (cap_epoch < 0 || min_epoch < 0 || cap_epoch < min_epoch) return 0;
    return 1;
#endif
}

}  // namespace

std::string_view cap_kind_to_string(CapKind kind) noexcept {
    switch (kind) {
        case CapKind::UserOp: return "UserOp";
        case CapKind::SystemOp: return "SystemOp";
    }
    return "";
}

std::optional<CapKind> cap_kind_from_string(std::string_view s) noexcept {
    if (s == "UserOp") return CapKind::UserOp;
    if (s == "SystemOp") return CapKind::SystemOp;
    return std::nullopt;
}

morphe::Buffer encode_morphe(const Capability& cap) {
    morphe::Buffer buf(512);
    buf.init_object();
    buf.set_str(0, kKeySchema, cap.schema);
    buf.set_str(0, kKeyCapKind, cap_kind_to_string(cap.cap_kind));
    buf.set_str(0, kKeyZone, cap.zone);
    buf.set_str(0, kKeyRepo, cap.repo);
    buf.set_str(0, kKeyBranch, cap.branch);
    buf.set_str(0, kKeyTarget, cap.target);
    buf.set_i64(0, kKeyAllowedOpMask, std::bit_cast<int64_t>(cap.allowed_op_mask));
    buf.set_i64(0, kKeyWriterEpoch, cap.writer_epoch);
    buf.set_str(0, kKeyPolicyDigest, cap.policy_digest);
    buf.set_i64(0, kKeyObligationsMask, std::bit_cast<int64_t>(cap.obligations_mask));
    buf.set_i64(0, kKeyIssuedAtUs, cap.issued_at_us);
    buf.set_i64(0, kKeyExpiresAtUs, cap.expires_at_us);
    buf.set_str(0, kKeyJti, cap.jti);
    buf.set_str(0, kKeyMacHex, cap.mac_hex);
    return buf;
}

std::optional<Capability> decode_morphe(morphe::BufferView view, std::string* err) {
    if (!is_valid_object_view(view)) {
        set_err(err, "morphe: invalid Capability root object");
        return std::nullopt;
    }

    Capability cap;
    uint32_t seen = 0;

    for (auto it = view.begin(0); it != view.end(0); ++it) {
        const std::string_view key = it->key;
        if (key == "schema") {
            if ((seen & (1u << 0)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid schema"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeySchema);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid schema string"); return std::nullopt; }
            cap.schema = std::string(*v);
            seen |= 1u << 0;
        } else if (key == "cap_kind") {
            if ((seen & (1u << 1)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid cap_kind"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyCapKind);
            if (!v) { set_err(err, "morphe: invalid cap_kind string"); return std::nullopt; }
            auto k = cap_kind_from_string(*v);
            if (!k) {
                set_err(err, "morphe: unknown cap_kind value");
                return std::nullopt;
            }
            cap.cap_kind = *k;
            seen |= 1u << 1;
        } else if (key == "zone") {
            if ((seen & (1u << 2)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid zone"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyZone);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid zone string"); return std::nullopt; }
            cap.zone = std::string(*v);
            seen |= 1u << 2;
        } else if (key == "repo") {
            if ((seen & (1u << 3)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid repo"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyRepo);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid repo string"); return std::nullopt; }
            cap.repo = std::string(*v);
            seen |= 1u << 3;
        } else if (key == "branch") {
            if ((seen & (1u << 4)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid branch"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyBranch);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid branch string"); return std::nullopt; }
            cap.branch = std::string(*v);
            seen |= 1u << 4;
        } else if (key == "target") {
            if ((seen & (1u << 5)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid target"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyTarget);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid target string"); return std::nullopt; }
            cap.target = std::string(*v);
            seen |= 1u << 5;
        } else if (key == "allowed_op_mask") {
            if ((seen & (1u << 6)) != 0u || it->value_type != morphe::Type::Int64) { set_err(err, "morphe: invalid allowed_op_mask"); return std::nullopt; }
            auto v = view.try_get_i64(0, kKeyAllowedOpMask);
            if (!v) { set_err(err, "morphe: invalid allowed_op_mask i64"); return std::nullopt; }
            cap.allowed_op_mask = std::bit_cast<uint64_t>(*v);
            seen |= 1u << 6;
        } else if (key == "writer_epoch") {
            if ((seen & (1u << 7)) != 0u || it->value_type != morphe::Type::Int64) { set_err(err, "morphe: invalid writer_epoch"); return std::nullopt; }
            auto v = view.try_get_i64(0, kKeyWriterEpoch);
            if (!v) { set_err(err, "morphe: invalid writer_epoch i64"); return std::nullopt; }
            cap.writer_epoch = *v;
            seen |= 1u << 7;
        } else if (key == "policy_digest") {
            if ((seen & (1u << 8)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid policy_digest"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyPolicyDigest);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid policy_digest string"); return std::nullopt; }
            cap.policy_digest = std::string(*v);
            seen |= 1u << 8;
        } else if (key == "obligations_mask") {
            if ((seen & (1u << 9)) != 0u || it->value_type != morphe::Type::Int64) { set_err(err, "morphe: invalid obligations_mask"); return std::nullopt; }
            auto v = view.try_get_i64(0, kKeyObligationsMask);
            if (!v) { set_err(err, "morphe: invalid obligations_mask i64"); return std::nullopt; }
            cap.obligations_mask = std::bit_cast<uint64_t>(*v);
            seen |= 1u << 9;
        } else if (key == "issued_at_us") {
            if ((seen & (1u << 10)) != 0u || it->value_type != morphe::Type::Int64) { set_err(err, "morphe: invalid issued_at_us"); return std::nullopt; }
            auto v = view.try_get_i64(0, kKeyIssuedAtUs);
            if (!v) { set_err(err, "morphe: invalid issued_at_us i64"); return std::nullopt; }
            cap.issued_at_us = *v;
            seen |= 1u << 10;
        } else if (key == "expires_at_us") {
            if ((seen & (1u << 11)) != 0u || it->value_type != morphe::Type::Int64) { set_err(err, "morphe: invalid expires_at_us"); return std::nullopt; }
            auto v = view.try_get_i64(0, kKeyExpiresAtUs);
            if (!v) { set_err(err, "morphe: invalid expires_at_us i64"); return std::nullopt; }
            cap.expires_at_us = *v;
            seen |= 1u << 11;
        } else if (key == "jti") {
            if ((seen & (1u << 12)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid jti"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyJti);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid jti string"); return std::nullopt; }
            cap.jti = std::string(*v);
            seen |= 1u << 12;
        } else if (key == "mac_hex") {
            if ((seen & (1u << 13)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid mac_hex"); return std::nullopt; }
            auto v = view.try_get_str(0, kKeyMacHex);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid mac_hex string"); return std::nullopt; }
            cap.mac_hex = std::string(*v);
            seen |= 1u << 13;
        } else {
            set_err(err, "morphe: unknown field in Capability");
            return std::nullopt;
        }
    }

    if (seen != ((1u << 14) - 1u)) {
        set_err(err, "morphe: missing required field in Capability");
        return std::nullopt;
    }
    return cap;
}

std::string to_json(const Capability& cap) {
    std::string out;
    out.reserve(512);
    out.append("{\"schema\":");
    append_json_escaped(out, cap.schema);
    out.append(",\"cap_kind\":");
    append_json_escaped(out, cap_kind_to_string(cap.cap_kind));
    out.append(",\"zone\":");
    append_json_escaped(out, cap.zone);
    out.append(",\"repo\":");
    append_json_escaped(out, cap.repo);
    out.append(",\"branch\":");
    append_json_escaped(out, cap.branch);
    out.append(",\"target\":");
    append_json_escaped(out, cap.target);
    out.append(",\"allowed_op_mask\":");
    out.append(std::to_string(cap.allowed_op_mask));
    out.append(",\"writer_epoch\":");
    out.append(std::to_string(cap.writer_epoch));
    out.append(",\"policy_digest\":");
    append_json_escaped(out, cap.policy_digest);
    out.append(",\"obligations_mask\":");
    out.append(std::to_string(cap.obligations_mask));
    out.append(",\"issued_at_us\":");
    out.append(std::to_string(cap.issued_at_us));
    out.append(",\"expires_at_us\":");
    out.append(std::to_string(cap.expires_at_us));
    out.append(",\"jti\":");
    append_json_escaped(out, cap.jti);
    out.append(",\"mac_hex\":");
    append_json_escaped(out, cap.mac_hex);
    out.push_back('}');
    return out;
}

std::optional<Capability> from_json(std::string_view json_text, std::string* err) {
    StrictJsonReader r(json_text);
    if (!r.validate_input(err)) {
        return std::nullopt;
    }
    if (!r.consume('{')) {
        set_err(err, "json: expected '{' at root of Capability");
        return std::nullopt;
    }

    Capability cap;
    uint32_t seen = 0;
    bool first = true;

    while (true) {
        r.skip_ws();
        if (r.peek() == '}') {
            r.consume('}');
            break;
        }
        if (!first && !r.consume(',')) {
            set_err(err, "json: expected ',' in Capability object");
            return std::nullopt;
        }
        first = false;
        std::string key;
        if (!r.parse_string(key, err) || !r.consume(':')) {
            set_err(err, "json: invalid key in Capability object");
            return std::nullopt;
        }

        if (key == "schema") {
            if ((seen & (1u << 0)) != 0u) { set_err(err, "json: duplicate schema"); return std::nullopt; }
            if (!r.parse_string(cap.schema, err)) return std::nullopt;
            seen |= 1u << 0;
        } else if (key == "cap_kind") {
            if ((seen & (1u << 1)) != 0u) { set_err(err, "json: duplicate cap_kind"); return std::nullopt; }
            std::string ks;
            if (!r.parse_string(ks, err)) return std::nullopt;
            auto k = cap_kind_from_string(ks);
            if (!k) {
                set_err(err, "json: unknown cap_kind");
                return std::nullopt;
            }
            cap.cap_kind = *k;
            seen |= 1u << 1;
        } else if (key == "zone") {
            if ((seen & (1u << 2)) != 0u) { set_err(err, "json: duplicate zone"); return std::nullopt; }
            if (!r.parse_string(cap.zone, err)) return std::nullopt;
            seen |= 1u << 2;
        } else if (key == "repo") {
            if ((seen & (1u << 3)) != 0u) { set_err(err, "json: duplicate repo"); return std::nullopt; }
            if (!r.parse_string(cap.repo, err)) return std::nullopt;
            seen |= 1u << 3;
        } else if (key == "branch") {
            if ((seen & (1u << 4)) != 0u) { set_err(err, "json: duplicate branch"); return std::nullopt; }
            if (!r.parse_string(cap.branch, err)) return std::nullopt;
            seen |= 1u << 4;
        } else if (key == "target") {
            if ((seen & (1u << 5)) != 0u) { set_err(err, "json: duplicate target"); return std::nullopt; }
            if (!r.parse_string(cap.target, err)) return std::nullopt;
            seen |= 1u << 5;
        } else if (key == "allowed_op_mask") {
            if ((seen & (1u << 6)) != 0u) { set_err(err, "json: duplicate allowed_op_mask"); return std::nullopt; }
            if (!r.parse_u64(cap.allowed_op_mask, err)) return std::nullopt;
            seen |= 1u << 6;
        } else if (key == "writer_epoch") {
            if ((seen & (1u << 7)) != 0u) { set_err(err, "json: duplicate writer_epoch"); return std::nullopt; }
            if (!r.parse_i64(cap.writer_epoch, err)) return std::nullopt;
            seen |= 1u << 7;
        } else if (key == "policy_digest") {
            if ((seen & (1u << 8)) != 0u) { set_err(err, "json: duplicate policy_digest"); return std::nullopt; }
            if (!r.parse_string(cap.policy_digest, err)) return std::nullopt;
            seen |= 1u << 8;
        } else if (key == "obligations_mask") {
            if ((seen & (1u << 9)) != 0u) { set_err(err, "json: duplicate obligations_mask"); return std::nullopt; }
            if (!r.parse_u64(cap.obligations_mask, err)) return std::nullopt;
            seen |= 1u << 9;
        } else if (key == "issued_at_us") {
            if ((seen & (1u << 10)) != 0u) { set_err(err, "json: duplicate issued_at_us"); return std::nullopt; }
            if (!r.parse_i64(cap.issued_at_us, err)) return std::nullopt;
            seen |= 1u << 10;
        } else if (key == "expires_at_us") {
            if ((seen & (1u << 11)) != 0u) { set_err(err, "json: duplicate expires_at_us"); return std::nullopt; }
            if (!r.parse_i64(cap.expires_at_us, err)) return std::nullopt;
            seen |= 1u << 11;
        } else if (key == "jti") {
            if ((seen & (1u << 12)) != 0u) { set_err(err, "json: duplicate jti"); return std::nullopt; }
            if (!r.parse_string(cap.jti, err)) return std::nullopt;
            seen |= 1u << 12;
        } else if (key == "mac_hex") {
            if ((seen & (1u << 13)) != 0u) { set_err(err, "json: duplicate mac_hex"); return std::nullopt; }
            if (!r.parse_string(cap.mac_hex, err)) return std::nullopt;
            seen |= 1u << 13;
        } else {
            set_err(err, "json: unknown field in Capability");
            return std::nullopt;
        }
    }

    if (!r.finish(err)) {
        return std::nullopt;
    }
    if (seen != ((1u << 14) - 1u)) {
        set_err(err, "json: missing required field in Capability");
        return std::nullopt;
    }
    return cap;
}

bool mint_capability(
    Capability& cap,
    std::span<const uint8_t> hmac_key,
    std::string* err) {
    if (cap.schema.empty()) {
        cap.schema = std::string(kCapSchema);
    }
    if (cap.schema != kCapSchema) {
        set_err(err, "cap: unsupported capability schema");
        return false;
    }
    if (cap.issued_at_us < 0 || cap.issued_at_us >= cap.expires_at_us) {
        set_err(err, "cap: invalid capability timestamp window (issued_at_us must be >= 0 and < expires_at_us)");
        return false;
    }
    std::array<uint8_t, 32> mac{};
    if (!compute_cap_hmac(cap, hmac_key, mac, err)) {
        return false;
    }
    cap.mac_hex = to_lower_hex(mac);
    return true;
}

bool verify_capability(
    const Capability& cap,
    std::span<const uint8_t> hmac_key,
    const VerifyRequest& req,
    std::string* err) {
    int32_t mac_ok = 0;
    if (cap.schema == kCapSchema && !hmac_key.empty()) {
        std::array<uint8_t, 32> expected_mac{};
        std::array<uint8_t, 32> computed_mac{};
        std::string mac_err;
        if (decode_lower_hex(cap.mac_hex, expected_mac.data(), expected_mac.size()) &&
            compute_cap_hmac(cap, hmac_key, computed_mac, &mac_err) &&
            CRYPTO_memcmp(computed_mac.data(), expected_mac.data(), 32u) == 0) {
            mac_ok = 1;
        }
    }

    bool scope_match =
        (cap.schema == kCapSchema) &&
        (cap.issued_at_us >= 0) &&
        (cap.issued_at_us < cap.expires_at_us) &&
        (cap.zone == req.expected_zone) &&
        (cap.repo == req.expected_repo) &&
        (cap.branch == req.expected_branch) &&
        (cap.target == req.expected_target);

    if (scope_match && !req.expected_policy_digest.empty()) {
        if (cap.policy_digest.size() != req.expected_policy_digest.size() ||
            CRYPTO_memcmp(cap.policy_digest.data(),
                          req.expected_policy_digest.data(),
                          cap.policy_digest.size()) != 0) {
            scope_match = false;
        }
    }

    const int32_t scope_ok = scope_match ? 1 : 0;
    const int32_t kind_i32 = cap_kind_to_i32(cap.cap_kind);
    const int32_t is_user_resp = req.is_user_response ? 1 : 0;

    const int32_t admit = call_cap_admit(
        kind_i32,
        cap.allowed_op_mask,
        req.requested_op_bit,
        req.now_us,
        cap.expires_at_us,
        cap.writer_epoch,
        req.min_epoch,
        mac_ok,
        scope_ok,
        is_user_resp);

    if (admit != 1) {
        if (mac_ok != 1) {
            set_err(err, "cap: HMAC-SHA256 verification failed");
        } else if (scope_ok != 1) {
            set_err(err, "cap: capability scope mismatch");
        } else if (kind_i32 == 1 && is_user_resp != 0) {
            set_err(err, "cap: SystemOp capability forbidden for user response");
        } else {
            set_err(err, "cap: rejected by dendron_cap_admit kernel");
        }
        return false;
    }
    return true;
}

}  // namespace dendron::cap
