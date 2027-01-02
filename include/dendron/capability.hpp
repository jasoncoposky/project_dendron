#pragma once

#include <morphe/morphe.hpp>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace dendron::cap {

inline constexpr std::string_view kCapSchema = "dendron.cap@1";

enum class CapKind : int32_t {
    UserOp = 0,
    SystemOp = 1,
};

[[nodiscard]] std::string_view cap_kind_to_string(CapKind kind) noexcept;
[[nodiscard]] std::optional<CapKind> cap_kind_from_string(std::string_view s) noexcept;

// Standard single-bit operation masks for dendron.cap@1.
inline constexpr uint64_t kOpRead         = 1ULL << 0;
inline constexpr uint64_t kOpWrite        = 1ULL << 1;
inline constexpr uint64_t kOpDelete       = 1ULL << 2;
inline constexpr uint64_t kOpReplicate    = 1ULL << 3;
inline constexpr uint64_t kOpVerifyFixity = 1ULL << 4;
inline constexpr uint64_t kOpSweepLease   = 1ULL << 5;

struct Capability {
    std::string schema = std::string(kCapSchema);
    CapKind cap_kind = CapKind::UserOp;
    std::string zone;
    std::string repo;
    std::string branch;
    std::string target;
    uint64_t allowed_op_mask = 0;
    int64_t writer_epoch = 0;
    std::string policy_digest;
    uint64_t obligations_mask = 0;
    int64_t issued_at_us = 0;
    int64_t expires_at_us = 0;
    std::string jti;
    std::string mac_hex;  // 64 lowercase hex (HMAC-SHA256)

    bool operator==(const Capability&) const = default;
};

struct VerifyRequest {
    std::string_view expected_zone;
    std::string_view expected_repo;
    std::string_view expected_branch;
    std::string_view expected_target;
    // Optional; when non-empty, must match cap.policy_digest exactly.
    std::string_view expected_policy_digest{};
    uint64_t requested_op_bit = 0;
    int64_t now_us = 0;
    int64_t min_epoch = 0;
    bool is_user_response = true;
};

// Deterministic Morphe binary and strict lossless JSON codecs.
[[nodiscard]] morphe::Buffer encode_morphe(const Capability& cap);
[[nodiscard]] std::optional<Capability> decode_morphe(
    morphe::BufferView view,
    std::string* err = nullptr);

[[nodiscard]] std::string to_json(const Capability& cap);
[[nodiscard]] std::optional<Capability> from_json(
    std::string_view json_text,
    std::string* err = nullptr);

// Computes HMAC-SHA256 over canonical domain-separated length-prefixed framing
// of all fields except mac_hex, storing 64 lowercase hex into cap.mac_hex.
[[nodiscard]] bool mint_capability(
    Capability& cap,
    std::span<const uint8_t> hmac_key,
    std::string* err = nullptr);

// Verifies schema, constant-time HMAC-SHA256, exact scope match, and delegates
// final admission directly to @proven_kernel dendron_cap_admit.
[[nodiscard]] bool verify_capability(
    const Capability& cap,
    std::span<const uint8_t> hmac_key,
    const VerifyRequest& req,
    std::string* err = nullptr);

}  // namespace dendron::cap
