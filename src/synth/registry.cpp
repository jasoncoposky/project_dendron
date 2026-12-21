#include "dendron/synth.hpp"

#include <algorithm>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

inline void hash_combine(size_t& seed, size_t val) noexcept {
    seed ^= val + 0x9e3779b97f4a7c15ULL + (seed << 6u) + (seed >> 2u);
}

Diagnostic make_error(ErrorCode code, std::string message) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(message);
    return d;
}

}  // namespace

size_t SynthesisRegistry::SchemaCacheKeyHash::operator()(const SchemaCacheKey& k) const noexcept {
    size_t seed = std::hash<std::string>{}(k.profile_name);
    hash_combine(seed, std::hash<uint64_t>{}(k.schema_fingerprint));
    hash_combine(seed, std::hash<uint64_t>{}(k.target_active_type_fp));
    hash_combine(seed, std::hash<bool>{}(k.strict_mode));
    hash_combine(seed, std::hash<uint32_t>{}(k.max_inline_depth));
    hash_combine(seed, std::hash<bool>{}(k.allow_omit_fingerprint));
    hash_combine(seed, std::hash<bool>{}(k.include_descriptions));
    return seed;
}

Result<void> SynthesisRegistry::validate_profile(const SynthesisProfile& profile) {
    if (profile.name.empty()) {
        return Result<void>::failure(
            make_error(ErrorCode::DomainValidationFailed, "SynthesisProfile name must not be empty"));
    }
    if (!profile.schema) {
        return Result<void>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "SynthesisProfile '" + profile.name + "' schema must not be null"));
    }
    if (profile.min_roots == 0 || profile.min_roots > profile.max_roots) {
        return Result<void>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "SynthesisProfile '" + profile.name +
                           "' requires min_roots >= 1 and min_roots <= max_roots"));
    }
    if (profile.auto_approve_verified && profile.trust_tier != TrustTier::PureReadOnly) {
        return Result<void>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "SynthesisProfile '" + profile.name +
                           "' cannot enable auto_approve_verified unless trust_tier == PureReadOnly"));
    }
    if (profile.artifact_kind == ArtifactKind::CustomEnvelope &&
        (!profile.custom_schema_builder || !profile.custom_envelope_codec)) {
        return Result<void>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "CustomEnvelope profile '" + profile.name +
                           "' requires both custom_schema_builder and custom_envelope_codec"));
    }
    for (const auto& op_name : profile.allowed_ops) {
        if (!profile.schema->find_op(op_name).has_value()) {
            return Result<void>::failure(
                make_error(ErrorCode::UnknownOp,
                           "SynthesisProfile '" + profile.name + "' references unknown allowed op '" +
                               op_name + "'"));
        }
    }
    return Result<void>::success();
}

void SynthesisRegistry::invalidate_schema_cache_for_locked(std::string_view profile_name) const {
    for (auto it = schema_cache_.begin(); it != schema_cache_.end();) {
        if (it->first.profile_name == profile_name) {
            it = schema_cache_.erase(it);
        } else {
            ++it;
        }
    }
}

Result<void> SynthesisRegistry::register_profile(SynthesisProfile profile) {
    if (auto vr = validate_profile(profile); !vr.ok()) {
        return vr;
    }

    std::unique_lock lock(mu_);
    if (profiles_.find(profile.name) != profiles_.end()) {
        return Result<void>::failure(
            make_error(ErrorCode::DuplicateDefinition,
                       "SynthesisProfile already registered: " + profile.name));
    }

    std::string key = profile.name;
    profiles_.emplace(std::move(key), std::make_shared<const SynthesisProfile>(std::move(profile)));
    return Result<void>::success();
}

Result<void> SynthesisRegistry::replace_profile(SynthesisProfile profile) {
    if (auto vr = validate_profile(profile); !vr.ok()) {
        return vr;
    }

    std::unique_lock lock(mu_);
    std::string key = profile.name;
    invalidate_schema_cache_for_locked(key);
    profiles_.insert_or_assign(std::move(key),
                               std::make_shared<const SynthesisProfile>(std::move(profile)));
    return Result<void>::success();
}

Result<void> SynthesisRegistry::set_formal_verifier(std::string_view profile_name,
                                                    FormalVerifierHook hook) {
    std::unique_lock lock(mu_);
    auto it = profiles_.find(profile_name);
    if (it == profiles_.end()) {
        return Result<void>::failure(
            make_error(ErrorCode::DomainValidationFailed,
                       "SynthesisProfile not found: " + std::string(profile_name)));
    }

    auto updated = std::make_shared<SynthesisProfile>(*it->second);
    updated->formal_verifier = std::move(hook);
    it->second = std::move(updated);
    invalidate_schema_cache_for_locked(profile_name);
    return Result<void>::success();
}

std::shared_ptr<const SynthesisProfile> SynthesisRegistry::find(std::string_view profile_name) const {
    std::shared_lock lock(mu_);
    auto it = profiles_.find(profile_name);
    if (it == profiles_.end()) {
        return nullptr;
    }
    return it->second;
}

std::vector<std::shared_ptr<const SynthesisProfile>> SynthesisRegistry::list() const {
    std::shared_lock lock(mu_);
    std::vector<std::shared_ptr<const SynthesisProfile>> out;
    out.reserve(profiles_.size());
    for (const auto& kv : profiles_) {
        out.push_back(kv.second);
    }
    std::sort(out.begin(), out.end(),
              [](const std::shared_ptr<const SynthesisProfile>& a,
                 const std::shared_ptr<const SynthesisProfile>& b) {
                  return a->name < b->name;
              });
    return out;
}

size_t SynthesisRegistry::size() const {
    std::shared_lock lock(mu_);
    return profiles_.size();
}

void SynthesisRegistry::clear_schema_cache() const {
    std::unique_lock lock(mu_);
    schema_cache_.clear();
}

size_t SynthesisRegistry::schema_cache_size() const {
    std::shared_lock lock(mu_);
    return schema_cache_.size();
}

}  // namespace dendron::synth
