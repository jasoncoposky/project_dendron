#pragma once

#include "dendron/active_lite3.hpp"
#include "dendron/codec_lite3.hpp"
#include "dendron/engine.hpp"
#include "dendron/lens_lite3.hpp"
#include "dendron/validator.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dendron::synth {

// ============================================================================
// 1. Pure-C++20 Crypto & Encoding Utilities
// ============================================================================

std::array<uint8_t, 32> sha256_bytes(std::span<const uint8_t> data) noexcept;
std::string sha256_hex(std::span<const uint8_t> data);
std::string sha256_hex(std::string_view data);
std::string hmac_sha256_hex(std::span<const uint8_t> key, std::span<const uint8_t> data);

bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;
bool constant_time_hex_equal(std::string_view a, std::string_view b) noexcept;

std::string base64_encode(std::span<const uint8_t> data);
std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded);

// ============================================================================
// 2. Pluggable Cryptographic Sealing
// ============================================================================

class IBundleSealer {
public:
    virtual ~IBundleSealer() = default;
    virtual std::string_view algorithm() const noexcept = 0;
    virtual std::string_view key_id() const noexcept = 0;
    virtual bool is_keyed() const noexcept = 0;
    virtual std::string seal(std::span<const uint8_t> preimage) const = 0;
    virtual bool verify(std::span<const uint8_t> preimage,
                        std::string_view key_id,
                        std::string_view signature_hex) const = 0;
};

class Sha256IntegritySealer final : public IBundleSealer {
public:
    std::string_view algorithm() const noexcept override { return "sha256"; }
    std::string_view key_id() const noexcept override { return {}; }
    bool is_keyed() const noexcept override { return false; }
    std::string seal(std::span<const uint8_t> preimage) const override;
    bool verify(std::span<const uint8_t> preimage,
                std::string_view key_id,
                std::string_view signature_hex) const override;
};

class HmacSha256Sealer final : public IBundleSealer {
public:
    HmacSha256Sealer(std::string key_id, std::string secret_key);
    ~HmacSha256Sealer() override;

    HmacSha256Sealer(const HmacSha256Sealer&) = delete;
    HmacSha256Sealer& operator=(const HmacSha256Sealer&) = delete;
    HmacSha256Sealer(HmacSha256Sealer&& other) noexcept;
    HmacSha256Sealer& operator=(HmacSha256Sealer&& other) noexcept;

    bool valid() const noexcept { return valid_; }

    std::string_view algorithm() const noexcept override { return "hmac-sha256"; }
    std::string_view key_id() const noexcept override { return key_id_; }
    bool is_keyed() const noexcept override { return true; }
    std::string seal(std::span<const uint8_t> preimage) const override;
    bool verify(std::span<const uint8_t> preimage,
                std::string_view key_id,
                std::string_view signature_hex) const override;

private:
    std::string key_id_;
    std::string secret_key_;
    bool valid_ = false;
};

// ============================================================================
// 3. Core Synthesis Enums & Data Structures
// ============================================================================

enum class ArtifactKind : uint8_t {
    AstModule = 0,
    ActiveTypeSpec = 1,
    CustomEnvelope = 2,
};

enum class TrustTier : uint8_t {
    PureReadOnly = 0,
    StateMutating = 1,
    Governance = 2,
};

enum class SynthStage : uint8_t {
    Decode = 0,
    ProfilePolicy = 1,
    Validate = 2,
    Compile = 3,
    DryRun = 4,
    FormalProof = 5,
    Seal = 6,
};

enum class ProofCheckStatus : uint8_t {
    Proven = 0,
    Counterexample = 1,
    Unknown = 2,
    Skipped = 3,
};

enum class BundleStatus : uint8_t {
    Proposed = 0,
    Verified = 1,
    Approved = 2,
    Revoked = 3,
};

inline std::string_view artifact_kind_name(ArtifactKind kind) noexcept {
    switch (kind) {
        case ArtifactKind::AstModule:      return "ast_module";
        case ArtifactKind::ActiveTypeSpec: return "active_type";
        case ArtifactKind::CustomEnvelope: return "custom_envelope";
    }
    return "unknown";
}

inline std::string_view trust_tier_name(TrustTier tier) noexcept {
    switch (tier) {
        case TrustTier::PureReadOnly:  return "pure_read_only";
        case TrustTier::StateMutating: return "state_mutating";
        case TrustTier::Governance:    return "governance";
    }
    return "unknown";
}

inline std::string_view synth_stage_name(SynthStage stage) noexcept {
    switch (stage) {
        case SynthStage::Decode:        return "Decode";
        case SynthStage::ProfilePolicy: return "ProfilePolicy";
        case SynthStage::Validate:      return "Validate";
        case SynthStage::Compile:       return "Compile";
        case SynthStage::DryRun:        return "DryRun";
        case SynthStage::FormalProof:   return "FormalProof";
        case SynthStage::Seal:          return "Seal";
    }
    return "Unknown";
}

inline std::string_view proof_check_status_name(ProofCheckStatus status) noexcept {
    switch (status) {
        case ProofCheckStatus::Proven:         return "Proven";
        case ProofCheckStatus::Counterexample: return "Counterexample";
        case ProofCheckStatus::Unknown:        return "Unknown";
        case ProofCheckStatus::Skipped:        return "Skipped";
    }
    return "Unknown";
}

inline std::string_view bundle_status_name(BundleStatus status) noexcept {
    switch (status) {
        case BundleStatus::Proposed: return "PROPOSED";
        case BundleStatus::Verified: return "VERIFIED";
        case BundleStatus::Approved: return "APPROVED";
        case BundleStatus::Revoked:  return "REVOKED";
    }
    return "UNKNOWN";
}

struct BundleExecLimits {
    ExecLimits vm_limits{};
    uint32_t max_output_bytes = 65536;
    uint32_t max_bytecode_ops = 4096;

    bool operator==(const BundleExecLimits& o) const noexcept {
        return vm_limits.max_steps == o.vm_limits.max_steps &&
               vm_limits.max_depth == o.vm_limits.max_depth &&
               vm_limits.max_loop_iterations == o.vm_limits.max_loop_iterations &&
               max_output_bytes == o.max_output_bytes &&
               max_bytecode_ops == o.max_bytecode_ops;
    }
};

struct JsonSchemaOptions {
    bool strict_mode = true;
    uint32_t max_inline_depth = 0;
    bool allow_omit_fingerprint = true;
    bool include_descriptions = true;
    const ActiveType* target_active_type = nullptr;
};

struct RepairDiagnostic {
    SynthStage stage = SynthStage::Validate;
    ErrorCode error_code = ErrorCode::Ok;
    std::string code;
    std::string json_path;
    std::string message;
    std::string expected;
    std::string actual;
    std::vector<std::string> candidates;
    std::string witness_json;
};

struct DryRunResult {
    std::string name;
    bool ok = false;
    uint32_t steps_used = 0;
    uint64_t elapsed_ns = 0;
    std::string actual_json;
    std::string error;
};

struct ProofCheckResult {
    std::string name;
    ProofCheckStatus status = ProofCheckStatus::Skipped;
    uint64_t elapsed_ms = 0;
    std::string detail;
    std::string witness_json;
};

struct VerificationCertificate {
    bool validated = false;
    bool dry_run_passed = true;
    uint32_t dry_run_count = 0;
    ProofCheckStatus z3_status = ProofCheckStatus::Skipped;
    std::vector<ProofCheckResult> checks;
};

struct TestVector {
    std::string name;
    std::string input_json;
    std::string new_state_json;
    std::string ctx_json;
    std::string op;
    std::string target_name;
    std::optional<std::string> expected_json;
    std::optional<bool> expected_ok;
};

struct SafetyInvariantSpec {
    std::string name;
    std::string precondition_ast_json;
    std::string property_ast_json;
};

struct CompiledArtifact {
    ArtifactKind kind = ArtifactKind::AstModule;
    std::shared_ptr<const AstModule> ast;
    std::shared_ptr<const BytecodeProgram> program;
    std::shared_ptr<const ActiveType> active_type;
    std::vector<uint8_t> canonical_payload_lite3;
    std::shared_ptr<const void> custom_compiled;
};

struct SynthesisProfile;

struct CustomEnvelopeDecodeResult {
    bool ok = false;
    std::vector<uint8_t> canonical_payload_lite3;
    std::shared_ptr<const void> custom_compiled;
    std::vector<RepairDiagnostic> diagnostics;
};

using CustomSchemaBuilder = std::function<Result<std::string>(
    const SynthesisProfile&,
    const JsonSchemaOptions&,
    std::string_view stratified_defs_json)>;

using CustomEnvelopeCodec = std::function<CustomEnvelopeDecodeResult(
    const SynthesisProfile&,
    std::string_view input_json,
    std::span<const uint8_t> input_lite3,
    const ActiveTypeRegistry*)>;

using DomainValidatorHook = std::function<std::vector<Diagnostic>(
    const AstModule&,
    const Schema&)>;

using DryRunEvaluator = std::function<DryRunResult(
    const SynthesisProfile&,
    const CompiledArtifact&,
    const TestVector&,
    const BundleExecLimits&,
    const ActiveType* target_active_type)>;

using FormalVerifierHook = std::function<std::vector<ProofCheckResult>(
    const SynthesisProfile&,
    const CompiledArtifact&,
    const std::vector<SafetyInvariantSpec>&,
    uint32_t timeout_ms,
    const ActiveTypeRegistry*,
    const ActiveType*)>;

struct SynthesisProfile {
    std::string name;
    std::string description;
    ArtifactKind artifact_kind = ArtifactKind::AstModule;
    std::shared_ptr<const Schema> schema;

    // Op & root policy (empty allowed_ops means "all ops in schema minus denied_ops")
    std::vector<std::string> allowed_ops;
    std::vector<std::string> denied_ops;
    std::vector<NodeCategory> allowed_root_categories;
    TypeId expected_root_type = kTypeAny;
    uint32_t min_roots = 1;
    uint32_t max_roots = 1;

    // Resource & governance controls
    uint32_t max_input_bytes = 262144;
    ValidationLimits validation_limits{};
    BundleExecLimits exec_limits{};
    TrustTier trust_tier = TrustTier::PureReadOnly;
    bool auto_approve_verified = false;
    bool require_exact_proof = false;
    bool require_dry_run_vectors = false;

    // Optional host-supplied hooks (custom_schema_builder & custom_envelope_codec required for CustomEnvelope)
    CustomSchemaBuilder custom_schema_builder = nullptr;
    CustomEnvelopeCodec custom_envelope_codec = nullptr;
    DomainValidatorHook domain_validator = nullptr;
    DryRunEvaluator dry_run_evaluator = nullptr;
    FormalVerifierHook formal_verifier = nullptr;
};

struct SynthesisRequest {
    std::string profile_name;
    std::string payload_json;
    std::vector<uint8_t> payload_lite3;
    std::string author_id;
    std::string parent_bundle_id;
    std::vector<TestVector> test_vectors;
    std::vector<SafetyInvariantSpec> safety_invariants;
    uint32_t z3_timeout_ms = 5000;
    const ActiveTypeRegistry* active_type_registry = nullptr;
    const ActiveType* target_active_type = nullptr;
};

struct SynthesisResult {
    bool ok = false;
    BundleStatus status = BundleStatus::Proposed;
    std::string bundle_id;
    std::string candidate_sha256;
    bool keyed_seal = false;
    std::vector<uint8_t> bundle_lite3;
    VerificationCertificate certificate{};
    std::vector<DryRunResult> dry_run_results;
    std::vector<RepairDiagnostic> diagnostics;
};

struct BundleProvenance {
    std::string author_id;
    std::string parent_bundle_id;
    int64_t created_at_ms = 0;
    TrustTier trust_tier = TrustTier::PureReadOnly;
};

struct BundleLifecycle {
    BundleStatus status = BundleStatus::Proposed;
    std::string approver_id;
    int64_t approved_at_ms = 0;
    std::string revoked_by;
    std::string revoke_reason;
};

struct BundleSealInfo {
    std::string algorithm;
    std::string key_id;
    std::string digest_hex;
    std::string signature_hex;
};

struct UnpackOptions {
    bool require_keyed_seal = true;
    bool allow_verified_only = false;
    BundleExecLimits max_allowed_limits{};
};

struct VerifiedBundleView {
    int64_t version = 1;
    std::string bundle_id;
    std::string profile;
    ArtifactKind artifact_kind = ArtifactKind::AstModule;
    uint64_t schema_fingerprint = 0;
    std::string schema_fingerprint_hex;
    std::string payload_sha256;
    std::span<const uint8_t> payload_bytes;
    BundleExecLimits exec_limits{};
    BundleProvenance provenance{};
    VerificationCertificate certificate{};
    BundleLifecycle lifecycle{};
    BundleSealInfo seal{};
};

struct ExecutableBundleBuildSpec {
    std::string profile;
    ArtifactKind artifact_kind = ArtifactKind::AstModule;
    uint64_t schema_fingerprint = 0;
    std::span<const uint8_t> payload_lite3;
    BundleExecLimits exec_limits{};
    BundleProvenance provenance{};
    VerificationCertificate certificate{};
    BundleLifecycle lifecycle{};
};

// ============================================================================
// 4. Thread-Safe SynthesisRegistry
// ============================================================================

class SynthesisRegistry {
public:
    static constexpr size_t kMaxSchemaCacheEntries = 128;

    SynthesisRegistry() = default;
    SynthesisRegistry(const SynthesisRegistry&) = delete;
    SynthesisRegistry& operator=(const SynthesisRegistry&) = delete;

    Result<void> register_profile(SynthesisProfile profile);
    Result<void> replace_profile(SynthesisProfile profile);
    Result<void> set_formal_verifier(std::string_view profile_name, FormalVerifierHook hook);

    std::shared_ptr<const SynthesisProfile> find(std::string_view profile_name) const;
    std::vector<std::shared_ptr<const SynthesisProfile>> list() const;
    size_t size() const;

    Result<std::string> export_json_schema(std::string_view profile_name,
                                           JsonSchemaOptions opts = {}) const;
    void clear_schema_cache() const;
    size_t schema_cache_size() const;

private:
    struct SchemaCacheKey {
        std::string profile_name;
        uint64_t schema_fingerprint = 0;
        uint64_t target_active_type_fp = 0;
        bool strict_mode = true;
        uint32_t max_inline_depth = 0;
        bool allow_omit_fingerprint = true;
        bool include_descriptions = true;

        bool operator==(const SchemaCacheKey&) const = default;
    };

    struct SchemaCacheKeyHash {
        size_t operator()(const SchemaCacheKey& k) const noexcept;
    };

    static Result<void> validate_profile(const SynthesisProfile& profile);
    void invalidate_schema_cache_for_locked(std::string_view profile_name) const;

    mutable std::shared_mutex mu_;
    std::unordered_map<std::string,
                       std::shared_ptr<const SynthesisProfile>,
                       dendron::detail::TransparentStringHash,
                       std::equal_to<>>
        profiles_;
    mutable std::unordered_map<SchemaCacheKey, std::string, SchemaCacheKeyHash> schema_cache_;
};

// ============================================================================
// 5. JSON Schema Export, Repair Diagnostics, Bundle Lifecycle & Pipeline
// ============================================================================

std::vector<const OpDef*> effective_ops(const SynthesisProfile& profile,
                                        const ActiveType* target_active_type = nullptr);

Result<std::string> export_json_schema(const SynthesisProfile& profile,
                                       JsonSchemaOptions opts = {});

std::vector<std::string> rank_candidates(std::string_view query,
                                         std::span<const std::string_view> vocabulary,
                                         size_t max_k = 5);

std::vector<RepairDiagnostic> enrich_diagnostics(SynthStage stage,
                                                 const std::vector<Diagnostic>& diags,
                                                 const SynthesisProfile& profile,
                                                 const ActiveType* target_active_type = nullptr);

std::string repair_diagnostics_to_json(const std::vector<RepairDiagnostic>& diags);

Result<lite3cpp::Buffer> encode_executable_bundle(const ExecutableBundleBuildSpec& spec,
                                                  const IBundleSealer& sealer);

Result<lite3cpp::Buffer> approve_bundle(lite3cpp::BufferView bundle_view,
                                        std::string_view approver_id,
                                        const IBundleSealer& sealer,
                                        int64_t approved_at_ms = 0,
                                        bool allow_unkeyed = false);

Result<lite3cpp::Buffer> revoke_bundle(lite3cpp::BufferView bundle_view,
                                       std::string_view revoker_id,
                                       std::string_view reason,
                                       const IBundleSealer& sealer,
                                       bool allow_unkeyed = false);

Result<VerifiedBundleView> unpack_verified_bundle(lite3cpp::BufferView bundle_view,
                                                  std::string_view expected_profile,
                                                  uint64_t expected_schema_fp,
                                                  const IBundleSealer& sealer,
                                                  UnpackOptions opts = {});

inline Result<VerifiedBundleView> unpack_verified_bundle(lite3cpp::BufferView bundle_view,
                                                         std::string_view expected_profile,
                                                         const Schema& expected_schema,
                                                         const IBundleSealer& sealer,
                                                         UnpackOptions opts = {}) {
    return unpack_verified_bundle(
        bundle_view, expected_profile, expected_schema.fingerprint(), sealer, opts);
}

Result<VerifiedBundleView> inspect_bundle(lite3cpp::BufferView bundle_view,
                                          const IBundleSealer& sealer,
                                          bool require_keyed_seal = true);

class SynthesisPipeline {
public:
    explicit SynthesisPipeline(const SynthesisRegistry& registry) noexcept
        : registry_(registry) {}

    SynthesisResult verify_and_package(const SynthesisRequest& req,
                                       const IBundleSealer& sealer,
                                       int64_t now_ms = 0) const;

    Result<DryRunResult> dry_run_bundle(lite3cpp::BufferView bundle_view,
                                        const TestVector& vec,
                                        const IBundleSealer& sealer,
                                        bool require_keyed_seal = true,
                                        const ActiveTypeRegistry* active_type_registry = nullptr,
                                        const ActiveType* target_active_type = nullptr) const;

private:
    const SynthesisRegistry& registry_;
};

void register_builtin_profiles(SynthesisRegistry& reg);

}  // namespace dendron::synth
