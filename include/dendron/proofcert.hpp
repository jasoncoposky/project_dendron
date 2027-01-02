#pragma once

#include <morphe/morphe.hpp>

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace dendron::proofcert {

inline constexpr std::string_view kProofCertSchema = "dendron.proofcert@1";

enum class ProofTier : int32_t {
    Invalid = 0,
    VerifiedSafe = 1,
    ProvenPolicy = 2,
    ProvenKernel = 3,
};

[[nodiscard]] std::string_view tier_to_string(ProofTier tier) noexcept;
[[nodiscard]] std::optional<ProofTier> tier_from_string(std::string_view s) noexcept;

struct StrengthSummary {
    int64_t strong = 0;
    int64_t partial = 0;
    int64_t unconstrained = 0;
    int64_t vacuous = 0;

    bool operator==(const StrengthSummary&) const = default;
};

struct TcbExternSummary {
    int64_t contracted = 0;
    int64_t uncontracted = 0;

    bool operator==(const TcbExternSummary&) const = default;
};

struct SpecularVerdict {
    bool present = false;
    std::string protocol;
    bool loop_b_ok = false;
    int64_t distinct_states = 0;
    bool loop_a_ok = false;
    std::string trace_actions;
    bool telos_replay_ok = false;

    bool operator==(const SpecularVerdict&) const = default;
};

struct ProofCert {
    std::string schema = std::string(kProofCertSchema);
    ProofTier tier = ProofTier::Invalid;
    std::string module_or_bundle;
    std::string artifact_sha256;     // 64 lowercase hex
    std::string ast_sha256;          // 64 lowercase hex
    std::string smt2_bundle_sha256;  // 64 lowercase hex
    std::vector<std::string> solvers;
    int64_t vcs_passed = 0;
    int64_t vcs_failed = 0;
    StrengthSummary strength{};
    TcbExternSummary tcb_externs{};
    SpecularVerdict specular{};
    std::string issuer_key_id;
    int64_t issued_at_us = 0;
    std::string signature_ed25519;   // 128 lowercase hex

    bool operator==(const ProofCert&) const = default;
};

struct Ed25519KeyPair {
    std::array<uint8_t, 32> public_key{};
    std::array<uint8_t, 32> private_key{};
    std::string public_key_hex;   // 64 lowercase hex
    std::string private_key_hex;  // 64 lowercase hex
    std::string public_key_pem;
    std::string private_key_pem;

    Ed25519KeyPair() = default;
    Ed25519KeyPair(const Ed25519KeyPair&) = default;
    Ed25519KeyPair& operator=(const Ed25519KeyPair&) = default;
    Ed25519KeyPair(Ed25519KeyPair&&) noexcept = default;
    Ed25519KeyPair& operator=(Ed25519KeyPair&&) noexcept = default;
    ~Ed25519KeyPair();
};

struct TrustedKey {
    std::string key_id;
    std::array<uint8_t, 32> public_key{};
    bool has_public_key = false;

    [[nodiscard]] static std::optional<TrustedKey> from_raw(
        std::string key_id,
        std::span<const uint8_t> pubkey_32);
    [[nodiscard]] static std::optional<TrustedKey> from_hex(
        std::string key_id,
        std::string_view pubkey_hex);
    [[nodiscard]] static std::optional<TrustedKey> from_pem(
        std::string key_id,
        std::string_view pubkey_pem);
};

struct VerifyOptions {
    ProofTier min_tier = ProofTier::VerifiedSafe;
    bool require_specular = false;
    // Optional 64-lowercase-hex digest of the artifact bytes. When non-empty,
    // verify_proofcert enforces constant-time equality with cert.artifact_sha256.
    std::string expected_artifact_sha256;
};

struct ManifestEntry {
    std::string name;
    std::span<const uint8_t> cert_bytes;
    // Optional link-time pinned SHA-256 hex of the artifact.
    std::string expected_artifact_sha256;
    // Optional raw artifact bytes; when non-empty, SHA-256 is recomputed and checked.
    std::span<const uint8_t> artifact_bytes{};
    bool require_specular = false;
};

// Hashing helpers (OpenSSL EVP_sha256).
[[nodiscard]] std::string sha256_hex(std::span<const uint8_t> data);
[[nodiscard]] std::optional<std::string> sha256_file_hex(
    const std::filesystem::path& path,
    std::string* err = nullptr);

// Deterministic Morphe binary and strict lossless JSON codecs.
[[nodiscard]] morphe::Buffer encode_morphe(const ProofCert& cert);
[[nodiscard]] std::optional<ProofCert> decode_morphe(
    morphe::BufferView view,
    std::string* err = nullptr);

[[nodiscard]] std::string to_json(const ProofCert& cert);
[[nodiscard]] std::optional<ProofCert> from_json(
    std::string_view json_text,
    std::string* err = nullptr);

// Auto-detects JSON vs Morphe binary ProofCert encoding.
[[nodiscard]] std::optional<ProofCert> decode_auto(
    std::span<const uint8_t> bytes,
    std::string* err = nullptr);

// Ed25519 key generation, canonical digest, signing, and verification.
[[nodiscard]] std::optional<Ed25519KeyPair> generate_ed25519_keypair(
    std::string* err = nullptr);

[[nodiscard]] std::optional<std::array<uint8_t, 32>> canonical_signing_digest(
    const ProofCert& cert,
    std::string* err = nullptr);

// Accepts PEM PKCS#8 Ed25519 private key, 64-char hex seed, or 32-byte raw seed.
[[nodiscard]] bool sign_proofcert(
    ProofCert& cert,
    std::string_view pem_or_raw_privkey,
    std::string* err = nullptr);

// Delegates final admission decision directly to @proven_kernel dendron_proofcert_admit.
[[nodiscard]] bool verify_proofcert(
    const ProofCert& cert,
    std::span<const TrustedKey> trust_roots,
    ProofTier min_tier,
    std::string* err = nullptr);

[[nodiscard]] bool verify_proofcert(
    const ProofCert& cert,
    std::span<const TrustedKey> trust_roots,
    const VerifyOptions& opts,
    std::string* err = nullptr);

// Zero-solver fail-closed artifact loader & verifier.
class ProofCertLoader {
public:
    // Opens so_path with O_RDONLY|O_CLOEXEC|O_NOFOLLOW, verifies regular file,
    // hashes bytes directly from that fd, verifies ProofCert BEFORE calling dlopen
    // via /proc/self/fd/<fd> (eliminating TOCTOU). Never invokes dlopen on failure.
    [[nodiscard]] static bool verify_and_open_library(
        const std::filesystem::path& so_path,
        const std::filesystem::path& cert_path,
        std::span<const TrustedKey> trust_roots,
        ProofTier min_tier,
        void** out_handle,
        std::string* err = nullptr,
        bool require_specular = false);

    // Verifies a static archive (.a) against its ProofCert.
    [[nodiscard]] static bool verify_static_archive(
        const std::filesystem::path& archive_path,
        const std::filesystem::path& cert_path,
        std::span<const TrustedKey> trust_roots,
        ProofTier min_tier,
        std::string* err = nullptr,
        bool require_specular = false);

    // Verifies an in-memory policy bundle against JSON or Morphe binary ProofCert bytes.
    [[nodiscard]] static bool verify_policy_bundle(
        std::span<const uint8_t> bundle_bytes,
        std::span<const uint8_t> cert_bytes,
        std::span<const TrustedKey> trust_roots,
        ProofTier min_tier,
        std::string* err = nullptr,
        bool require_specular = false);

    // Startup attestation for an embedded manifest of linked libraries/bundles.
    // Fails closed on empty manifest, duplicate module names, or any invalid entry.
    [[nodiscard]] static bool verify_embedded_manifest(
        std::span<const ManifestEntry> manifest_entries,
        std::span<const TrustedKey> trust_roots,
        ProofTier min_tier,
        std::string* err = nullptr);
};

}  // namespace dendron::proofcert
