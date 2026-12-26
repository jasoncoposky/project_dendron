#include "dendron/synth.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include "exception.hpp"
#include "node.hpp"

#include <algorithm>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

using lite3cpp::Buffer;
using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

inline constexpr int64_t kBundleVersion = 1;
inline constexpr uint32_t kMaxChecksCount = 1024;
inline constexpr uint32_t kInitialReserveCap = 256;

// Domain separation tags (including trailing NUL byte).
inline constexpr char kBundleIdDomain[] = "dendron.synth.id.v1";
inline constexpr char kBundleSealDomain[] = "dendron.synth.bundle.v1";

// Pre-computed HashedKeys for ExecutableBundle v1 canonical fields.
inline constexpr HashedKey kKeyVersion("version");
inline constexpr HashedKey kKeyBundleId("bundle_id");
inline constexpr HashedKey kKeyProfile("profile");
inline constexpr HashedKey kKeyArtifactKind("artifact_kind");
inline constexpr HashedKey kKeySchemaFingerprint("schema_fingerprint");
inline constexpr HashedKey kKeyPayloadSha256("payload_sha256");
inline constexpr HashedKey kKeyPayloadLite3("payload_lite3");
inline constexpr HashedKey kKeyExecLimits("exec_limits");
inline constexpr HashedKey kKeyProvenance("provenance");
inline constexpr HashedKey kKeyVerification("verification");
inline constexpr HashedKey kKeyLifecycle("lifecycle");
inline constexpr HashedKey kKeySeal("seal");

// exec_limits keys
inline constexpr HashedKey kKeyMaxSteps("max_steps");
inline constexpr HashedKey kKeyMaxDepth("max_depth");
inline constexpr HashedKey kKeyMaxLoopIterations("max_loop_iterations");
inline constexpr HashedKey kKeyMaxOutputBytes("max_output_bytes");
inline constexpr HashedKey kKeyMaxBytecodeOps("max_bytecode_ops");

// provenance keys
inline constexpr HashedKey kKeyAuthorId("author_id");
inline constexpr HashedKey kKeyParentBundleId("parent_bundle_id");
inline constexpr HashedKey kKeyCreatedAtMs("created_at_ms");
inline constexpr HashedKey kKeyTrustTier("trust_tier");

// verification keys
inline constexpr HashedKey kKeyValidated("validated");
inline constexpr HashedKey kKeyDryRunPassed("dry_run_passed");
inline constexpr HashedKey kKeyDryRunCount("dry_run_count");
inline constexpr HashedKey kKeyZ3Status("z3_status");
inline constexpr HashedKey kKeyChecks("checks");
inline constexpr HashedKey kKeyName("name");
inline constexpr HashedKey kKeyStatus("status");
inline constexpr HashedKey kKeyElapsedMs("elapsed_ms");
inline constexpr HashedKey kKeyDetail("detail");
inline constexpr HashedKey kKeyWitnessJson("witness_json");

// lifecycle keys
inline constexpr HashedKey kKeyApproverId("approver_id");
inline constexpr HashedKey kKeyApprovedAtMs("approved_at_ms");
inline constexpr HashedKey kKeyRevokedBy("revoked_by");
inline constexpr HashedKey kKeyRevokeReason("revoke_reason");

// seal keys
inline constexpr HashedKey kKeyAlgorithm("algorithm");
inline constexpr HashedKey kKeyKeyId("key_id");
inline constexpr HashedKey kKeyDigestHex("digest_hex");
inline constexpr HashedKey kKeySignatureHex("signature_hex");

Diagnostic make_error(ErrorCode code, std::string message) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(message);
    d.node_id = kInvalidNode;
    return d;
}

bool is_valid_object_view(BufferView view) noexcept {
    if (view.empty() || view.size() < lite3cpp::config::node_size) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const lite3cpp::PackedNodeLayout*>(view.data());
    return lite3cpp::NodeView(root_packed).type() == Type::Object;
}

std::string format_fingerprint_hex(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

std::optional<uint64_t> parse_canonical_fingerprint_hex(std::string_view sv) noexcept {
#ifdef DENDRON_USE_TELOS
    uint64_t val = 0;
    telos_slice_u8 in_s{reinterpret_cast<const uint8_t*>(sv.data()), static_cast<int64_t>(sv.size())};
    telos_mut_slice_u64 out_s{&val, 1};
    if (dendron_parse_fingerprint_hex(in_s, out_s) != 0) {
        return val;
    }
    return std::nullopt;
#else
    if (sv.size() != 18 || sv[0] != '0' || sv[1] != 'x') {
        return std::nullopt;
    }
    uint64_t val = 0;
    for (size_t i = 2; i < 18; ++i) {
        const char c = sv[i];
        uint64_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint64_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint64_t>(10 + (c - 'a'));
        } else {
            return std::nullopt;
        }
        val = (val << 4u) | digit;
    }
    return val;
#endif
}

std::optional<ArtifactKind> parse_artifact_kind(std::string_view sv) noexcept {
    if (sv == "ast_module") return ArtifactKind::AstModule;
    if (sv == "active_type") return ArtifactKind::ActiveTypeSpec;
    if (sv == "custom_envelope") return ArtifactKind::CustomEnvelope;
    return std::nullopt;
}

std::optional<TrustTier> parse_trust_tier(std::string_view sv) noexcept {
    if (sv == "pure_read_only") return TrustTier::PureReadOnly;
    if (sv == "state_mutating") return TrustTier::StateMutating;
    if (sv == "governance") return TrustTier::Governance;
    return std::nullopt;
}

std::optional<ProofCheckStatus> parse_proof_status(std::string_view sv) noexcept {
    if (sv == "Proven") return ProofCheckStatus::Proven;
    if (sv == "Counterexample") return ProofCheckStatus::Counterexample;
    if (sv == "Unknown") return ProofCheckStatus::Unknown;
    if (sv == "Skipped") return ProofCheckStatus::Skipped;
    return std::nullopt;
}

std::optional<BundleStatus> parse_bundle_status(std::string_view sv) noexcept {
    if (sv == "PROPOSED") return BundleStatus::Proposed;
    if (sv == "VERIFIED") return BundleStatus::Verified;
    if (sv == "APPROVED") return BundleStatus::Approved;
    if (sv == "REVOKED") return BundleStatus::Revoked;
    return std::nullopt;
}

// ============================================================================
// Deterministic Big-Endian Length-Prefixed Canonical Serializer
// ============================================================================

void append_raw(std::vector<uint8_t>& out, const void* data, size_t len) {
    if (len == 0) {
        return;
    }
    const size_t old = out.size();
    out.resize(old + len);
    std::memcpy(out.data() + old, data, len);
}

void append_bool(std::vector<uint8_t>& out, bool v) {
    out.push_back(v ? uint8_t{1} : uint8_t{0});
}

void append_u32_be(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24u) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 16u) & 0xFFu));
    out.push_back(static_cast<uint8_t>((v >> 8u) & 0xFFu));
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
}

void append_u64_be(std::vector<uint8_t>& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>((v >> static_cast<unsigned>(shift)) & 0xFFu));
    }
}

void append_i64_be(std::vector<uint8_t>& out, int64_t v) {
    append_u64_be(out, static_cast<uint64_t>(v));
}

void append_len_str(std::vector<uint8_t>& out, std::string_view sv) {
    append_u32_be(out, static_cast<uint32_t>(sv.size()));
    append_raw(out, sv.data(), sv.size());
}

std::string compute_bundle_id(std::string_view profile,
                              std::string_view schema_fp_hex,
                              std::string_view payload_sha256) {
    // Spec §5.1: SHA-256("dendron.synth.id.v1\0" || profile || "\0" || schema_fp || "\0" || payload_sha256)
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kBundleIdDomain) + profile.size() + 1 + schema_fp_hex.size() + 1 +
                payload_sha256.size());
    append_raw(buf, kBundleIdDomain, sizeof(kBundleIdDomain));  // includes '\0'
    append_raw(buf, profile.data(), profile.size());
    buf.push_back(uint8_t{0});
    append_raw(buf, schema_fp_hex.data(), schema_fp_hex.size());
    buf.push_back(uint8_t{0});
    append_raw(buf, payload_sha256.data(), payload_sha256.size());
    return sha256_hex(std::span<const uint8_t>(buf));
}

std::vector<uint8_t> build_seal_preimage(int64_t version,
                                         std::string_view bundle_id,
                                         std::string_view profile,
                                         ArtifactKind artifact_kind,
                                         std::string_view schema_fp_hex,
                                         std::string_view payload_sha256,
                                         const BundleExecLimits& limits,
                                         const BundleProvenance& prov,
                                         const VerificationCertificate& cert,
                                         const BundleLifecycle& life) {
    std::vector<uint8_t> out;
    out.reserve(512 + cert.checks.size() * 64);

    // Domain tag including trailing '\0'
    append_raw(out, kBundleSealDomain, sizeof(kBundleSealDomain));

    // Top-level identity & payload binding fields
    append_i64_be(out, version);
    append_len_str(out, bundle_id);
    append_len_str(out, profile);
    append_len_str(out, artifact_kind_name(artifact_kind));
    append_len_str(out, schema_fp_hex);
    append_len_str(out, payload_sha256);

    // exec_limits
    append_u32_be(out, limits.vm_limits.max_steps);
    append_u32_be(out, limits.vm_limits.max_depth);
    append_u32_be(out, limits.vm_limits.max_loop_iterations);
    append_u32_be(out, limits.max_output_bytes);
    append_u32_be(out, limits.max_bytecode_ops);

    // provenance
    append_len_str(out, prov.author_id);
    append_len_str(out, prov.parent_bundle_id);
    append_i64_be(out, prov.created_at_ms);
    append_len_str(out, trust_tier_name(prov.trust_tier));

    // verification
    append_bool(out, cert.validated);
    append_bool(out, cert.dry_run_passed);
    append_u32_be(out, cert.dry_run_count);
    append_len_str(out, proof_check_status_name(cert.z3_status));
    append_u32_be(out, static_cast<uint32_t>(cert.checks.size()));
    for (const ProofCheckResult& c : cert.checks) {
        append_len_str(out, c.name);
        append_len_str(out, proof_check_status_name(c.status));
        append_u64_be(out, c.elapsed_ms);
        append_len_str(out, c.detail);
        append_len_str(out, c.witness_json);
    }

    // lifecycle
    append_len_str(out, bundle_status_name(life.status));
    append_len_str(out, life.approver_id);
    append_i64_be(out, life.approved_at_ms);
    append_len_str(out, life.revoked_by);
    append_len_str(out, life.revoke_reason);

    return out;
}

template <typename UInt>
std::optional<UInt> read_bounded_uint(BufferView view,
                                      size_t obj_ofs,
                                      const HashedKey& key) noexcept {
    const auto v = view.try_get_i64(obj_ofs, key);
    if (!v.has_value() || *v < 0) {
        return std::nullopt;
    }
    const uint64_t u = static_cast<uint64_t>(*v);
    if (u > static_cast<uint64_t>(std::numeric_limits<UInt>::max())) {
        return std::nullopt;
    }
    return static_cast<UInt>(u);
}

// ============================================================================
// Core Parsing & Cryptographic Verification (Zero-Copy Payload Span)
// ============================================================================

Result<VerifiedBundleView> parse_and_verify_bundle_core(BufferView bundle_view,
                                                        const IBundleSealer& sealer,
                                                        bool require_keyed_seal) {
    try {
        if (require_keyed_seal && !sealer.is_keyed()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Keyed bundle sealer is required, but unkeyed sealer was provided"));
        }

        if (!is_valid_object_view(bundle_view)) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "Bundle Lite3 buffer is empty, truncated, or not a root Object"));
        }

        VerifiedBundleView out;

        // 1. version
        const auto version_opt = bundle_view.try_get_i64(0, kKeyVersion);
        if (!version_opt.has_value() || *version_opt != kBundleVersion) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle missing or unsupported 'version' (expected 1)"));
        }
        out.version = *version_opt;

        // 2. Top-level string & enum fields
        const auto bid_opt = bundle_view.try_get_str(0, kKeyBundleId);
        const auto prof_opt = bundle_view.try_get_str(0, kKeyProfile);
        const auto kind_opt = bundle_view.try_get_str(0, kKeyArtifactKind);
        const auto fp_opt = bundle_view.try_get_str(0, kKeySchemaFingerprint);
        const auto psha_opt = bundle_view.try_get_str(0, kKeyPayloadSha256);
        if (!bid_opt.has_value() || bid_opt->empty() ||
            !prof_opt.has_value() || prof_opt->empty() ||
            !kind_opt.has_value() ||
            !fp_opt.has_value() ||
            !psha_opt.has_value() || psha_opt->size() != 64u) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle missing or invalid top-level identity fields"));
        }

        const auto parsed_kind = parse_artifact_kind(*kind_opt);
        if (!parsed_kind.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle has unknown artifact_kind '" + std::string(*kind_opt) + "'"));
        }

        const auto parsed_fp = parse_canonical_fingerprint_hex(*fp_opt);
        if (!parsed_fp.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle has invalid canonical schema_fingerprint '" +
                    std::string(*fp_opt) + "'"));
        }

        out.bundle_id = std::string(*bid_opt);
        out.profile = std::string(*prof_opt);
        out.artifact_kind = *parsed_kind;
        out.schema_fingerprint = *parsed_fp;
        out.schema_fingerprint_hex = std::string(*fp_opt);
        out.payload_sha256 = std::string(*psha_opt);

        // 3. payload_lite3 (zero-copy span directly into bundle_view)
        const auto payload_opt = bundle_view.try_get_bytes(0, kKeyPayloadLite3);
        if (!payload_opt.has_value() || payload_opt->empty()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle missing or empty 'payload_lite3' bytes"));
        }
        out.payload_bytes = std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(payload_opt->data()),
            payload_opt->size());

        // 4. exec_limits
        const auto lim_ofs = bundle_view.try_get_obj(0, kKeyExecLimits);
        if (!lim_ofs.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError, "ExecutableBundle missing 'exec_limits' object"));
        }
        const auto max_steps = read_bounded_uint<uint32_t>(bundle_view, *lim_ofs, kKeyMaxSteps);
        const auto max_depth = read_bounded_uint<uint16_t>(bundle_view, *lim_ofs, kKeyMaxDepth);
        const auto max_loops =
            read_bounded_uint<uint32_t>(bundle_view, *lim_ofs, kKeyMaxLoopIterations);
        const auto max_out_bytes =
            read_bounded_uint<uint32_t>(bundle_view, *lim_ofs, kKeyMaxOutputBytes);
        const auto max_bc_ops =
            read_bounded_uint<uint32_t>(bundle_view, *lim_ofs, kKeyMaxBytecodeOps);
        if (!max_steps || !max_depth || !max_loops || !max_out_bytes || !max_bc_ops) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'exec_limits' missing or out-of-range fields"));
        }
        out.exec_limits.vm_limits.max_steps = *max_steps;
        out.exec_limits.vm_limits.max_depth = *max_depth;
        out.exec_limits.vm_limits.max_loop_iterations = *max_loops;
        out.exec_limits.max_output_bytes = *max_out_bytes;
        out.exec_limits.max_bytecode_ops = *max_bc_ops;

        // 5. provenance
        const auto prov_ofs = bundle_view.try_get_obj(0, kKeyProvenance);
        if (!prov_ofs.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError, "ExecutableBundle missing 'provenance' object"));
        }
        const auto author_opt = bundle_view.try_get_str(*prov_ofs, kKeyAuthorId);
        const auto parent_opt = bundle_view.try_get_str(*prov_ofs, kKeyParentBundleId);
        const auto created_opt = bundle_view.try_get_i64(*prov_ofs, kKeyCreatedAtMs);
        const auto tier_opt = bundle_view.try_get_str(*prov_ofs, kKeyTrustTier);
        if (!author_opt || author_opt->empty() || !parent_opt || !created_opt || !tier_opt) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'provenance' missing required fields or empty author_id"));
        }
        const auto parsed_tier = parse_trust_tier(*tier_opt);
        if (!parsed_tier.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'provenance.trust_tier' is invalid"));
        }
        out.provenance.author_id = std::string(*author_opt);
        out.provenance.parent_bundle_id = std::string(*parent_opt);
        out.provenance.created_at_ms = *created_opt;
        out.provenance.trust_tier = *parsed_tier;

        // 6. verification
        const auto ver_ofs = bundle_view.try_get_obj(0, kKeyVerification);
        if (!ver_ofs.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError, "ExecutableBundle missing 'verification' object"));
        }
        const auto validated_opt = bundle_view.try_get_bool(*ver_ofs, kKeyValidated);
        const auto dry_passed_opt = bundle_view.try_get_bool(*ver_ofs, kKeyDryRunPassed);
        const auto dry_count_opt =
            read_bounded_uint<uint32_t>(bundle_view, *ver_ofs, kKeyDryRunCount);
        const auto z3_stat_opt = bundle_view.try_get_str(*ver_ofs, kKeyZ3Status);
        const auto checks_ofs = bundle_view.try_get_arr(*ver_ofs, kKeyChecks);
        if (!validated_opt || !dry_passed_opt || !dry_count_opt || !z3_stat_opt || !checks_ofs) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'verification' missing required fields"));
        }
        const auto parsed_z3 = parse_proof_status(*z3_stat_opt);
        if (!parsed_z3.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'verification.z3_status' is invalid"));
        }
        out.certificate.validated = *validated_opt;
        out.certificate.dry_run_passed = *dry_passed_opt;
        out.certificate.dry_run_count = *dry_count_opt;
        out.certificate.z3_status = *parsed_z3;

        const uint32_t checks_count = bundle_view.arr_size(*checks_ofs);
        if (checks_count > kMaxChecksCount) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'verification.checks' count exceeds limit (1024)"));
        }
        out.certificate.checks.reserve(std::min<uint32_t>(checks_count, kInitialReserveCap));
        for (uint32_t i = 0; i < checks_count; ++i) {
            const auto chk_ofs = bundle_view.arr_try_get_obj(*checks_ofs, i);
            if (!chk_ofs.has_value()) {
                return Result<VerifiedBundleView>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ExecutableBundle 'verification.checks' entry must be an object"));
            }
            const auto cname = bundle_view.try_get_str(*chk_ofs, kKeyName);
            const auto cstat = bundle_view.try_get_str(*chk_ofs, kKeyStatus);
            const auto celapsed =
                read_bounded_uint<uint64_t>(bundle_view, *chk_ofs, kKeyElapsedMs);
            const auto cdetail = bundle_view.try_get_str(*chk_ofs, kKeyDetail);
            const auto cwitness = bundle_view.try_get_str(*chk_ofs, kKeyWitnessJson);
            if (!cname || !cstat || !celapsed || !cdetail || !cwitness) {
                return Result<VerifiedBundleView>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ExecutableBundle 'verification.checks' entry missing required fields"));
            }
            const auto parsed_cstat = parse_proof_status(*cstat);
            if (!parsed_cstat.has_value()) {
                return Result<VerifiedBundleView>::failure(make_error(
                    ErrorCode::WireDecodeError,
                    "ExecutableBundle 'verification.checks' entry has invalid status"));
            }
            ProofCheckResult pcr;
            pcr.name = std::string(*cname);
            pcr.status = *parsed_cstat;
            pcr.elapsed_ms = *celapsed;
            pcr.detail = std::string(*cdetail);
            pcr.witness_json = std::string(*cwitness);
            out.certificate.checks.push_back(std::move(pcr));
        }

        // 7. lifecycle
        const auto life_ofs = bundle_view.try_get_obj(0, kKeyLifecycle);
        if (!life_ofs.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError, "ExecutableBundle missing 'lifecycle' object"));
        }
        const auto lstat_opt = bundle_view.try_get_str(*life_ofs, kKeyStatus);
        const auto lappr_opt = bundle_view.try_get_str(*life_ofs, kKeyApproverId);
        const auto lappr_ms_opt = bundle_view.try_get_i64(*life_ofs, kKeyApprovedAtMs);
        const auto lrev_by_opt = bundle_view.try_get_str(*life_ofs, kKeyRevokedBy);
        const auto lrev_rsn_opt = bundle_view.try_get_str(*life_ofs, kKeyRevokeReason);
        if (!lstat_opt || !lappr_opt || !lappr_ms_opt || !lrev_by_opt || !lrev_rsn_opt) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'lifecycle' missing required fields"));
        }
        const auto parsed_status = parse_bundle_status(*lstat_opt);
        if (!parsed_status.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'lifecycle.status' is invalid"));
        }
        out.lifecycle.status = *parsed_status;
        out.lifecycle.approver_id = std::string(*lappr_opt);
        out.lifecycle.approved_at_ms = *lappr_ms_opt;
        out.lifecycle.revoked_by = std::string(*lrev_by_opt);
        out.lifecycle.revoke_reason = std::string(*lrev_rsn_opt);

        // 8. seal
        const auto seal_ofs = bundle_view.try_get_obj(0, kKeySeal);
        if (!seal_ofs.has_value()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError, "ExecutableBundle missing 'seal' object"));
        }
        const auto salgo_opt = bundle_view.try_get_str(*seal_ofs, kKeyAlgorithm);
        const auto skid_opt = bundle_view.try_get_str(*seal_ofs, kKeyKeyId);
        const auto sdig_opt = bundle_view.try_get_str(*seal_ofs, kKeyDigestHex);
        const auto ssig_opt = bundle_view.try_get_str(*seal_ofs, kKeySignatureHex);
        if (!salgo_opt || !skid_opt || !sdig_opt || !ssig_opt ||
            salgo_opt->empty() || sdig_opt->empty() || ssig_opt->empty()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::WireDecodeError,
                "ExecutableBundle 'seal' missing required fields"));
        }
        out.seal.algorithm = std::string(*salgo_opt);
        out.seal.key_id = std::string(*skid_opt);
        out.seal.digest_hex = std::string(*sdig_opt);
        out.seal.signature_hex = std::string(*ssig_opt);

        // 9. Cryptographic verification (algorithm, digest, signature, payload hash, bundle_id)
        if (out.seal.algorithm != sealer.algorithm()) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle seal algorithm mismatch (bundle='" + out.seal.algorithm +
                    "', sealer='" + std::string(sealer.algorithm()) + "')"));
        }

        const std::vector<uint8_t> preimage = build_seal_preimage(
            out.version,
            out.bundle_id,
            out.profile,
            out.artifact_kind,
            out.schema_fingerprint_hex,
            out.payload_sha256,
            out.exec_limits,
            out.provenance,
            out.certificate,
            out.lifecycle);

        const std::string expected_digest = sha256_hex(std::span<const uint8_t>(preimage));
        if (!constant_time_hex_equal(expected_digest, out.seal.digest_hex)) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle seal digest verification failed (bundle tampered)"));
        }

        if (!sealer.verify(std::span<const uint8_t>(preimage), out.seal.key_id, out.seal.signature_hex)) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle seal signature verification failed"));
        }

        const std::string actual_payload_sha = sha256_hex(out.payload_bytes);
        if (!constant_time_hex_equal(actual_payload_sha, out.payload_sha256)) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle payload SHA-256 mismatch (payload tampered)"));
        }

        const std::string expected_bundle_id =
            compute_bundle_id(out.profile, out.schema_fingerprint_hex, out.payload_sha256);
        if (!constant_time_hex_equal(expected_bundle_id, out.bundle_id)) {
            return Result<VerifiedBundleView>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle bundle_id integrity check failed"));
        }

        return Result<VerifiedBundleView>::success(std::move(out));
    } catch (const lite3cpp::exception& e) {
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Lite3 bundle decode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Bundle decode error: ") + e.what()));
    } catch (...) {
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::WireDecodeError, "Unknown error decoding ExecutableBundle"));
    }
}

ExecutableBundleBuildSpec spec_from_verified_view(const VerifiedBundleView& view) {
    ExecutableBundleBuildSpec spec;
    spec.profile = view.profile;
    spec.artifact_kind = view.artifact_kind;
    spec.schema_fingerprint = view.schema_fingerprint;
    spec.payload_lite3 = view.payload_bytes;
    spec.exec_limits = view.exec_limits;
    spec.provenance = view.provenance;
    spec.certificate = view.certificate;
    spec.lifecycle = view.lifecycle;
    return spec;
}

}  // namespace

// ============================================================================
// Public Bundle Codec & Lifecycle API
// ============================================================================

Result<lite3cpp::Buffer> encode_executable_bundle(const ExecutableBundleBuildSpec& spec,
                                                  const IBundleSealer& sealer) {
    try {
        if (spec.profile.empty()) {
            return Result<Buffer>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle profile name must not be empty"));
        }
        if (spec.provenance.author_id.empty()) {
            return Result<Buffer>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle provenance.author_id must not be empty"));
        }
        if (spec.payload_lite3.empty()) {
            return Result<Buffer>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle payload_lite3 must not be empty"));
        }
        if (spec.certificate.checks.size() > kMaxChecksCount) {
            return Result<Buffer>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "ExecutableBundle verification checks exceed limit (1024)"));
        }
        if (sealer.algorithm().empty()) {
            return Result<Buffer>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Bundle sealer algorithm must not be empty"));
        }

        const std::string schema_fp_hex = format_fingerprint_hex(spec.schema_fingerprint);
        const std::string payload_sha = sha256_hex(spec.payload_lite3);
        const std::string bundle_id = compute_bundle_id(spec.profile, schema_fp_hex, payload_sha);

        const std::vector<uint8_t> preimage = build_seal_preimage(
            kBundleVersion,
            bundle_id,
            spec.profile,
            spec.artifact_kind,
            schema_fp_hex,
            payload_sha,
            spec.exec_limits,
            spec.provenance,
            spec.certificate,
            spec.lifecycle);

        const std::string digest_hex = sha256_hex(std::span<const uint8_t>(preimage));
        const std::string signature_hex = sealer.seal(std::span<const uint8_t>(preimage));
        if (signature_hex.empty()) {
            return Result<Buffer>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Bundle sealer failed to produce a signature (invalid or moved-from sealer)"));
        }

        Buffer out(spec.payload_lite3.size() + 1024);
        out.init_object();

        out.set_i64(0, kKeyVersion, kBundleVersion);
        out.set_str(0, kKeyBundleId, bundle_id);
        out.set_str(0, kKeyProfile, spec.profile);
        out.set_str(0, kKeyArtifactKind, artifact_kind_name(spec.artifact_kind));
        out.set_str(0, kKeySchemaFingerprint, schema_fp_hex);
        out.set_str(0, kKeyPayloadSha256, payload_sha);
        out.set_bytes(
            0,
            kKeyPayloadLite3,
            std::span<const std::byte>(
                reinterpret_cast<const std::byte*>(spec.payload_lite3.data()),
                spec.payload_lite3.size()));

        const size_t lim_ofs = out.set_obj(0, kKeyExecLimits);
        out.set_i64(lim_ofs, kKeyMaxSteps, static_cast<int64_t>(spec.exec_limits.vm_limits.max_steps));
        out.set_i64(lim_ofs, kKeyMaxDepth, static_cast<int64_t>(spec.exec_limits.vm_limits.max_depth));
        out.set_i64(lim_ofs,
                    kKeyMaxLoopIterations,
                    static_cast<int64_t>(spec.exec_limits.vm_limits.max_loop_iterations));
        out.set_i64(lim_ofs, kKeyMaxOutputBytes, static_cast<int64_t>(spec.exec_limits.max_output_bytes));
        out.set_i64(lim_ofs, kKeyMaxBytecodeOps, static_cast<int64_t>(spec.exec_limits.max_bytecode_ops));

        const size_t prov_ofs = out.set_obj(0, kKeyProvenance);
        out.set_str(prov_ofs, kKeyAuthorId, spec.provenance.author_id);
        out.set_str(prov_ofs, kKeyParentBundleId, spec.provenance.parent_bundle_id);
        out.set_i64(prov_ofs, kKeyCreatedAtMs, spec.provenance.created_at_ms);
        out.set_str(prov_ofs, kKeyTrustTier, trust_tier_name(spec.provenance.trust_tier));

        const size_t ver_ofs = out.set_obj(0, kKeyVerification);
        out.set_bool(ver_ofs, kKeyValidated, spec.certificate.validated);
        out.set_bool(ver_ofs, kKeyDryRunPassed, spec.certificate.dry_run_passed);
        out.set_i64(ver_ofs, kKeyDryRunCount, static_cast<int64_t>(spec.certificate.dry_run_count));
        out.set_str(ver_ofs, kKeyZ3Status, proof_check_status_name(spec.certificate.z3_status));
        const size_t checks_arr = out.set_arr(ver_ofs, kKeyChecks);
        for (const ProofCheckResult& c : spec.certificate.checks) {
            const size_t chk_ofs = out.arr_append_obj(checks_arr);
            out.set_str(chk_ofs, kKeyName, c.name);
            out.set_str(chk_ofs, kKeyStatus, proof_check_status_name(c.status));
            out.set_i64(chk_ofs, kKeyElapsedMs, static_cast<int64_t>(c.elapsed_ms));
            out.set_str(chk_ofs, kKeyDetail, c.detail);
            out.set_str(chk_ofs, kKeyWitnessJson, c.witness_json);
        }

        const size_t life_ofs = out.set_obj(0, kKeyLifecycle);
        out.set_str(life_ofs, kKeyStatus, bundle_status_name(spec.lifecycle.status));
        out.set_str(life_ofs, kKeyApproverId, spec.lifecycle.approver_id);
        out.set_i64(life_ofs, kKeyApprovedAtMs, spec.lifecycle.approved_at_ms);
        out.set_str(life_ofs, kKeyRevokedBy, spec.lifecycle.revoked_by);
        out.set_str(life_ofs, kKeyRevokeReason, spec.lifecycle.revoke_reason);

        const size_t seal_ofs = out.set_obj(0, kKeySeal);
        out.set_str(seal_ofs, kKeyAlgorithm, sealer.algorithm());
        out.set_str(seal_ofs, kKeyKeyId, sealer.key_id());
        out.set_str(seal_ofs, kKeyDigestHex, digest_hex);
        out.set_str(seal_ofs, kKeySignatureHex, signature_hex);

        return Result<Buffer>::success(std::move(out));
    } catch (const lite3cpp::exception& e) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Lite3 bundle encode error: ") + e.what()));
    } catch (const std::exception& e) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::WireDecodeError, std::string("Bundle encode error: ") + e.what()));
    } catch (...) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::WireDecodeError, "Unknown error encoding ExecutableBundle"));
    }
}

Result<lite3cpp::Buffer> approve_bundle(lite3cpp::BufferView bundle_view,
                                        std::string_view approver_id,
                                        const IBundleSealer& sealer,
                                        int64_t approved_at_ms,
                                        bool allow_unkeyed) {
    if (approver_id.empty()) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle approval requires a non-empty approver_id"));
    }

    auto verified = parse_and_verify_bundle_core(
        bundle_view, sealer, /*require_keyed_seal=*/!allow_unkeyed);
    if (!verified.ok()) {
        return Result<Buffer>::failure(verified.diagnostics());
    }

    const VerifiedBundleView& view = verified.value();
    if (view.lifecycle.status != BundleStatus::Verified) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Only VERIFIED bundles can be approved (current status: " +
                std::string(bundle_status_name(view.lifecycle.status)) + ")"));
    }
    if (approver_id == view.provenance.author_id) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Separation of duties violation: approver_id '" + std::string(approver_id) +
                "' must differ from provenance.author_id"));
    }

    ExecutableBundleBuildSpec spec = spec_from_verified_view(view);
    spec.lifecycle.status = BundleStatus::Approved;
    spec.lifecycle.approver_id = std::string(approver_id);
    spec.lifecycle.approved_at_ms = approved_at_ms;
    spec.lifecycle.revoked_by.clear();
    spec.lifecycle.revoke_reason.clear();

    return encode_executable_bundle(spec, sealer);
}

Result<lite3cpp::Buffer> revoke_bundle(lite3cpp::BufferView bundle_view,
                                       std::string_view revoker_id,
                                       std::string_view reason,
                                       const IBundleSealer& sealer,
                                       bool allow_unkeyed) {
    if (revoker_id.empty()) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle revocation requires a non-empty revoker_id"));
    }

    auto verified = parse_and_verify_bundle_core(
        bundle_view, sealer, /*require_keyed_seal=*/!allow_unkeyed);
    if (!verified.ok()) {
        return Result<Buffer>::failure(verified.diagnostics());
    }

    const VerifiedBundleView& view = verified.value();
    if (view.lifecycle.status == BundleStatus::Revoked) {
        return Result<Buffer>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle is already REVOKED"));
    }

    ExecutableBundleBuildSpec spec = spec_from_verified_view(view);
    spec.lifecycle.status = BundleStatus::Revoked;
    spec.lifecycle.revoked_by = std::string(revoker_id);
    spec.lifecycle.revoke_reason = std::string(reason);

    return encode_executable_bundle(spec, sealer);
}

Result<VerifiedBundleView> unpack_verified_bundle(lite3cpp::BufferView bundle_view,
                                                  std::string_view expected_profile,
                                                  uint64_t expected_schema_fp,
                                                  const IBundleSealer& sealer,
                                                  UnpackOptions opts) {
    auto verified = parse_and_verify_bundle_core(bundle_view, sealer, opts.require_keyed_seal);
    if (!verified.ok()) {
        return verified;
    }

    const VerifiedBundleView& view = verified.value();

    // Lifecycle check
#ifdef DENDRON_USE_TELOS
    const bool status_ok =
        dendron_bundle_is_executable(static_cast<int32_t>(view.lifecycle.status),
                                     opts.allow_verified_only ? 1 : 0) != 0;
#else
    const bool status_ok =
        (view.lifecycle.status == BundleStatus::Approved) ||
        (opts.allow_verified_only && view.lifecycle.status == BundleStatus::Verified);
#endif
    if (!status_ok) {
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle lifecycle status '" + std::string(bundle_status_name(view.lifecycle.status)) +
                "' is not executable"));
    }

    // Profile binding check
    if (view.profile != expected_profile) {
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle profile mismatch (expected '" + std::string(expected_profile) +
                "', got '" + view.profile + "')"));
    }

    // Schema fingerprint binding check
    if (view.schema_fingerprint != expected_schema_fp) {
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::SchemaFingerprintMismatch,
            "Bundle schema fingerprint mismatch (expected " +
                format_fingerprint_hex(expected_schema_fp) + ", got " +
                view.schema_fingerprint_hex + ")"));
    }

    // Execution resource budget ceiling checks
    const BundleExecLimits& lim = view.exec_limits;
    const BundleExecLimits& cap = opts.max_allowed_limits;
#ifdef DENDRON_USE_TELOS
    if (dendron_bundle_limits_within_cap(lim.vm_limits.max_steps,
                                         static_cast<uint32_t>(lim.vm_limits.max_depth),
                                         lim.vm_limits.max_loop_iterations,
                                         static_cast<uint64_t>(lim.max_output_bytes),
                                         static_cast<uint64_t>(lim.max_bytecode_ops),
                                         cap.vm_limits.max_steps,
                                         static_cast<uint32_t>(cap.vm_limits.max_depth),
                                         cap.vm_limits.max_loop_iterations,
                                         static_cast<uint64_t>(cap.max_output_bytes),
                                         static_cast<uint64_t>(cap.max_bytecode_ops)) == 0) {
#else
    if (lim.vm_limits.max_steps > cap.vm_limits.max_steps ||
        lim.vm_limits.max_depth > cap.vm_limits.max_depth ||
        lim.vm_limits.max_loop_iterations > cap.vm_limits.max_loop_iterations ||
        lim.max_output_bytes > cap.max_output_bytes ||
        lim.max_bytecode_ops > cap.max_bytecode_ops) {
#endif
        return Result<VerifiedBundleView>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Bundle exec_limits exceed host max_allowed_limits"));
    }

    return verified;
}

Result<VerifiedBundleView> inspect_bundle(lite3cpp::BufferView bundle_view,
                                          const IBundleSealer& sealer,
                                          bool require_keyed_seal) {
    return parse_and_verify_bundle_core(bundle_view, sealer, require_keyed_seal);
}

}  // namespace dendron::synth
