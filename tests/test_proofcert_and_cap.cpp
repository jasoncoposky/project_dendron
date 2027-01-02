#include "dendron/capability.hpp"
#include "dendron/proofcert.hpp"
#include "test_main.hpp"

#include <dlfcn.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

namespace pc = dendron::proofcert;
namespace dc = dendron::cap;

using pc::Ed25519KeyPair;
using pc::ManifestEntry;
using pc::ProofCert;
using pc::ProofCertLoader;
using pc::ProofTier;
using pc::SpecularVerdict;
using pc::StrengthSummary;
using pc::TcbExternSummary;
using pc::TrustedKey;
using pc::VerifyOptions;
using pc::generate_ed25519_keypair;
using pc::kProofCertSchema;
using pc::sha256_file_hex;
using pc::sha256_hex;
using pc::sign_proofcert;
using pc::verify_proofcert;

using dc::CapKind;
using dc::Capability;
using dc::VerifyRequest;
using dc::kCapSchema;
using dc::kOpDelete;
using dc::kOpRead;
using dc::kOpReplicate;
using dc::kOpSweepLease;
using dc::kOpVerifyFixity;
using dc::kOpWrite;
using dc::mint_capability;
using dc::verify_capability;

struct TempDir {
    std::filesystem::path path;

    TempDir() {
        std::string tmpl = "/tmp/dendron_pc_test_XXXXXX";
        char* d = ::mkdtemp(tmpl.data());
        if (d != nullptr) {
            path = d;
        }
    }

    ~TempDir() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
};

std::string repeated_hex(char c, size_t n) {
    return std::string(n, c);
}

ProofCert make_valid_kernel_cert(std::string_view key_id,
                                 std::string_view artifact_hash,
                                 bool with_specular = true) {
    ProofCert c;
    c.schema = std::string(kProofCertSchema);
    c.tier = ProofTier::ProvenKernel;
    c.module_or_bundle = "lithos_federation";
    c.artifact_sha256 = std::string(artifact_hash);
    c.ast_sha256 = repeated_hex('a', 64);
    c.smt2_bundle_sha256 = repeated_hex('b', 64);
    c.solvers = {"z3-4.8.12", "cvc5-1.5.0"};
    c.vcs_passed = 168;
    c.vcs_failed = 0;
    c.strength = StrengthSummary{8, 0, 0, 0};
    c.tcb_externs = TcbExternSummary{0, 0};
    if (with_specular) {
        c.specular.present = true;
        c.specular.protocol = "ZoneFederation";
        c.specular.loop_b_ok = true;
        c.specular.distinct_states = 301876;
        c.specular.loop_a_ok = true;
        c.specular.trace_actions = "8/8";
        c.specular.telos_replay_ok = true;
    }
    c.issuer_key_id = std::string(key_id);
    c.issued_at_us = 1798850000000000LL;
    return c;
}

bool write_bytes(const std::filesystem::path& p, std::span<const uint8_t> data) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(ofs);
}

bool write_text(const std::filesystem::path& p, std::string_view text) {
    return write_bytes(
        p, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()),
                                    text.size()));
}

Capability make_valid_cap(CapKind kind, uint64_t allowed_mask) {
    Capability cap;
    cap.schema = std::string(kCapSchema);
    cap.cap_kind = kind;
    cap.zone = "zone-alpha";
    cap.repo = "vault-main";
    cap.branch = "main";
    cap.target = "chunks/deadbeef";
    cap.allowed_op_mask = allowed_mask;
    cap.writer_epoch = 42;
    cap.policy_digest = repeated_hex('c', 64);
    cap.obligations_mask = 0x3ULL;
    cap.issued_at_us = 1700000000000000LL;
    cap.expires_at_us = 1700000060000000LL;
    cap.jti = "jti-01928374";
    return cap;
}

VerifyRequest make_matching_req(uint64_t op_bit, bool is_user_response) {
    VerifyRequest req;
    req.expected_zone = "zone-alpha";
    req.expected_repo = "vault-main";
    req.expected_branch = "main";
    req.expected_target = "chunks/deadbeef";
    req.expected_policy_digest = "";
    req.requested_op_bit = op_bit;
    req.now_us = 1700000030000000LL;
    req.min_epoch = 42;
    req.is_user_response = is_user_response;
    return req;
}

}  // namespace

TEST(proofcert_sign_roundtrip_and_latency) {
#ifndef DENDRON_USE_TELOS
    ASSERT_TRUE(false);  // ProofCert must link proven_kernel Telos modules in test build.
#endif
    std::string err;
    auto kp = generate_ed25519_keypair(&err);
    ASSERT_TRUE(kp.has_value());
    ASSERT_EQ(kp->public_key_hex.size(), 64u);
    ASSERT_EQ(kp->private_key_hex.size(), 64u);
    ASSERT_FALSE(kp->public_key_pem.empty());
    ASSERT_FALSE(kp->private_key_pem.empty());

    const std::string payload_str = "deterministic-policy-bundle-payload";
    const std::string art_hash = sha256_hex(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(payload_str.data()), payload_str.size()));
    ASSERT_EQ(art_hash.size(), 64u);

    ProofCert cert = make_valid_kernel_cert("root-k1", art_hash, true);
    ASSERT_TRUE(sign_proofcert(cert, kp->private_key_pem, &err));
    ASSERT_EQ(cert.signature_ed25519.size(), 128u);

    // Also confirm raw 32-byte key and hex key produce identical Ed25519 signature (RFC 8032 deterministic).
    ProofCert cert_hex = cert;
    cert_hex.signature_ed25519.clear();
    ASSERT_TRUE(sign_proofcert(cert_hex, kp->private_key_hex, &err));
    ASSERT_EQ(cert_hex.signature_ed25519, cert.signature_ed25519);

    ProofCert cert_raw = cert;
    cert_raw.signature_ed25519.clear();
    ASSERT_TRUE(sign_proofcert(
        cert_raw,
        std::string_view(reinterpret_cast<const char*>(kp->private_key.data()),
                         kp->private_key.size()),
        &err));
    ASSERT_EQ(cert_raw.signature_ed25519, cert.signature_ed25519);

    // Morphe binary round-trip
    morphe::Buffer mbuf = pc::encode_morphe(cert);
    ASSERT_GT(mbuf.size(), 0u);
    auto dec_m = pc::decode_morphe(mbuf.view(), &err);
    ASSERT_TRUE(dec_m.has_value());
    ASSERT_TRUE(*dec_m == cert);

    // JSON round-trip
    std::string json = pc::to_json(cert);
    ASSERT_FALSE(json.empty());
    auto dec_j = pc::from_json(json, &err);
    ASSERT_TRUE(dec_j.has_value());
    ASSERT_TRUE(*dec_j == cert);

    // Trust roots from PEM, hex, and raw all verify cleanly
    auto tk_pem = TrustedKey::from_pem("root-k1", kp->public_key_pem);
    auto tk_hex = TrustedKey::from_hex("root-k1", kp->public_key_hex);
    auto tk_raw = TrustedKey::from_raw("root-k1", kp->public_key);
    ASSERT_TRUE(tk_pem.has_value());
    ASSERT_TRUE(tk_hex.has_value());
    ASSERT_TRUE(tk_raw.has_value());

    std::array<TrustedKey, 1> roots = {*tk_pem};
    VerifyOptions opts;
    opts.min_tier = ProofTier::ProvenKernel;
    opts.require_specular = true;
    opts.expected_artifact_sha256 = art_hash;
    ASSERT_TRUE(verify_proofcert(*dec_m, roots, opts, &err));
    ASSERT_TRUE(verify_proofcert(*dec_j, roots, ProofTier::ProvenKernel, &err));

    // Verify < 1ms average verification latency across 100 iterations.
    constexpr int kIters = 100;
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        auto d = pc::decode_morphe(mbuf.view(), &err);
        ASSERT_TRUE(d.has_value());
        ASSERT_TRUE(verify_proofcert(*d, roots, opts, &err));
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double avg_us =
        std::chrono::duration<double, std::micro>(t1 - t0).count() / kIters;
    ASSERT_LT(avg_us, 1000.0);
}

TEST(proofcert_strict_json_and_morphe_rejection) {
    std::string err;
    auto kp = generate_ed25519_keypair(&err);
    ASSERT_TRUE(kp.has_value());
    ProofCert cert = make_valid_kernel_cert("k1", repeated_hex('1', 64), false);
    ASSERT_TRUE(sign_proofcert(cert, kp->private_key_pem, &err));

    const std::string good_json = pc::to_json(cert);
    ASSERT_TRUE(pc::from_json(good_json, &err).has_value());

    // Trailing garbage rejected
    ASSERT_FALSE(pc::from_json(good_json + " trailing", &err).has_value());

    // NUL byte rejected
    std::string nul_json = good_json;
    nul_json.push_back('\0');
    ASSERT_FALSE(pc::from_json(nul_json, &err).has_value());

    // Unknown field rejected
    std::string unk_json = good_json;
    auto pos = unk_json.rfind('}');
    ASSERT_NE(pos, std::string::npos);
    unk_json.insert(pos, ",\"extra_field\":123");
    ASSERT_FALSE(pc::from_json(unk_json, &err).has_value());

    // Duplicate key rejected
    std::string dup_json = good_json;
    pos = dup_json.rfind('}');
    dup_json.insert(pos, ",\"vcs_failed\":0");
    ASSERT_FALSE(pc::from_json(dup_json, &err).has_value());

    // Wrong type rejected (vcs_passed as string)
    std::string bad_type = good_json;
    auto vp = bad_type.find("\"vcs_passed\":168");
    ASSERT_NE(vp, std::string::npos);
    bad_type.replace(vp, 16, "\"vcs_passed\":\"168\"");
    ASSERT_FALSE(pc::from_json(bad_type, &err).has_value());

    // Missing required field rejected
    ASSERT_FALSE(pc::from_json("{\"schema\":\"dendron.proofcert@1\"}", &err).has_value());

    // Morphe binary with unknown extra field rejected
    morphe::Buffer bad_mbuf = pc::encode_morphe(cert);
    bad_mbuf.set_i64(0, morphe::HashedKey("sneaky_extra"), 999);
    ASSERT_FALSE(pc::decode_morphe(bad_mbuf.view(), &err).has_value());
}

TEST(proofcert_fail_closed_rejections) {
    std::string err;
    auto kp1 = generate_ed25519_keypair(&err);
    auto kp2 = generate_ed25519_keypair(&err);
    ASSERT_TRUE(kp1.has_value());
    ASSERT_TRUE(kp2.has_value());

    auto tk1 = TrustedKey::from_raw("root-1", kp1->public_key);
    ASSERT_TRUE(tk1.has_value());
    std::array<TrustedKey, 1> roots = {*tk1};

    const std::string good_hash = repeated_hex('2', 64);
    const std::string bad_hash = repeated_hex('3', 64);

    // Helper: sign cert with kp1 and verify with opts
    auto check_signed = [&](ProofCert c, const VerifyOptions& opts) -> bool {
        if (!sign_proofcert(c, kp1->private_key_pem, &err)) {
            return false;
        }
        return verify_proofcert(c, roots, opts, &err);
    };

    VerifyOptions k_opts;
    k_opts.min_tier = ProofTier::ProvenKernel;
    k_opts.require_specular = true;
    k_opts.expected_artifact_sha256 = good_hash;

    // Baseline valid
    ProofCert base = make_valid_kernel_cert("root-1", good_hash, true);
    ASSERT_TRUE(check_signed(base, k_opts));

    // 1. Tampered artifact hash mismatch
    {
        VerifyOptions o = k_opts;
        o.expected_artifact_sha256 = bad_hash;
        ASSERT_FALSE(check_signed(base, o));
    }

    // 2. Tampered cert field after signing (Ed25519 failure)
    {
        ProofCert c = base;
        ASSERT_TRUE(sign_proofcert(c, kp1->private_key_pem, &err));
        c.vcs_passed += 1;
        ASSERT_FALSE(verify_proofcert(c, roots, k_opts, &err));
    }

    // 3. Untrusted / wrong key
    {
        ProofCert c = base;
        ASSERT_TRUE(sign_proofcert(c, kp2->private_key_pem, &err));
        ASSERT_FALSE(verify_proofcert(c, roots, k_opts, &err));
    }

    // 4. Wrong issuer_key_id
    {
        ProofCert c = base;
        c.issuer_key_id = "other-key";
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 5. Downgraded tier (verified_safe rejected when proven_kernel required)
    {
        ProofCert c = base;
        c.tier = ProofTier::VerifiedSafe;
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 6. Single solver rejected for proven_kernel & proven_policy
    {
        ProofCert c = base;
        c.solvers = {"z3-4.8.12"};
        ASSERT_FALSE(check_signed(c, k_opts));
        VerifyOptions p_opts = k_opts;
        p_opts.min_tier = ProofTier::ProvenPolicy;
        c.tier = ProofTier::ProvenPolicy;
        ASSERT_FALSE(check_signed(c, p_opts));
    }

    // 7. Duplicate solver family ("z3-4.8.12" + "z3-4.12.0") rejected for proven_kernel!
    {
        ProofCert c = base;
        c.solvers = {"z3-4.8.12", "z3-4.12.0"};
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.solvers = {"z3-4.8.12", "Z3-4.8.12"};
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 8. partial > 0, unconstrained > 0, vacuous > 0, strong == 0 rejected
    {
        ProofCert c = base;
        c.strength.partial = 1;
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.strength.unconstrained = 1;
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.strength.vacuous = 1;
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.strength.strong = 0;
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 9. uncontracted_tcb > 0 rejected
    {
        ProofCert c = base;
        c.tcb_externs.uncontracted = 1;
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 10. vcs_failed > 0 and vcs_passed == 0 rejected
    {
        ProofCert c = base;
        c.vcs_failed = 1;
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.vcs_passed = 0;
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 11. Specular failures: missing, loop_b_ok=false, loop_a_ok=false, telos_replay_ok=false
    {
        ProofCert c = make_valid_kernel_cert("root-1", good_hash, false);
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.specular.loop_b_ok = false;
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.specular.loop_a_ok = false;
        ASSERT_FALSE(check_signed(c, k_opts));
    }
    {
        ProofCert c = base;
        c.specular.telos_replay_ok = false;
        ASSERT_FALSE(check_signed(c, k_opts));
    }

    // 12. Even when require_specular == false, a cert with present specular failing loop_b_ok fails closed!
    {
        VerifyOptions no_spec = k_opts;
        no_spec.require_specular = false;
        ProofCert c = base;
        c.specular.loop_b_ok = false;
        ASSERT_FALSE(check_signed(c, no_spec));
    }

    // 13. Uppercase hex in artifact_sha256 or signature_ed25519 rejected
    {
        ProofCert c = base;
        c.artifact_sha256 = repeated_hex('A', 64);
        VerifyOptions o = k_opts;
        o.expected_artifact_sha256 = c.artifact_sha256;
        ASSERT_FALSE(check_signed(c, o));
    }
    {
        ProofCert c = base;
        ASSERT_TRUE(sign_proofcert(c, kp1->private_key_pem, &err));
        for (char& ch : c.signature_ed25519) {
            if (ch >= 'a' && ch <= 'f') ch = static_cast<char>(ch - 'a' + 'A');
        }
        ASSERT_FALSE(verify_proofcert(c, roots, k_opts, &err));
    }

    // 14. Conflicting duplicate key_id in trust_roots fails closed
    {
        auto tk2_dup_id = TrustedKey::from_raw("root-1", kp2->public_key);
        ASSERT_TRUE(tk2_dup_id.has_value());
        std::array<TrustedKey, 2> conflicting_roots = {*tk1, *tk2_dup_id};
        ProofCert c = base;
        ASSERT_TRUE(sign_proofcert(c, kp1->private_key_pem, &err));
        ASSERT_FALSE(verify_proofcert(c, conflicting_roots, k_opts, &err));
    }

    // 15. VerifiedSafe tier passes with 1 solver & partial contracts for VerifiedSafe,
    //     but fails when ProvenPolicy is required.
    {
        ProofCert vs = make_valid_kernel_cert("root-1", good_hash, false);
        vs.tier = ProofTier::VerifiedSafe;
        vs.solvers = {"z3-4.8.12"};
        vs.strength = StrengthSummary{0, 3, 1, 0};
        VerifyOptions o_safe;
        o_safe.min_tier = ProofTier::VerifiedSafe;
        o_safe.expected_artifact_sha256 = good_hash;
        ASSERT_TRUE(check_signed(vs, o_safe));

        VerifyOptions o_pol = o_safe;
        o_pol.min_tier = ProofTier::ProvenPolicy;
        ASSERT_FALSE(check_signed(vs, o_pol));
    }
}

TEST(proofcert_loader_dlopen_archive_bundle_and_manifest) {
    std::string err;
    auto kp = generate_ed25519_keypair(&err);
    ASSERT_TRUE(kp.has_value());
    auto tk = TrustedKey::from_raw("loader-k1", kp->public_key);
    ASSERT_TRUE(tk.has_value());
    std::array<TrustedKey, 1> roots = {*tk};

    TempDir tmp;
    ASSERT_FALSE(tmp.path.empty());

    // 1. Real shared library verification & dlopen via /proc/self/fd/<fd>
    const std::filesystem::path so_src = DENDRON_DUMMY_PLUGIN_SO;
    ASSERT_TRUE(std::filesystem::exists(so_src));

    const std::filesystem::path so_copy = tmp.path / "dummy_plugin.so";
    std::filesystem::copy_file(so_src, so_copy);

    auto so_hash = sha256_file_hex(so_copy, &err);
    ASSERT_TRUE(so_hash.has_value());

    ProofCert so_cert = make_valid_kernel_cert("loader-k1", *so_hash, false);
    so_cert.module_or_bundle = "dendron_test_dummy_plugin";
    ASSERT_TRUE(sign_proofcert(so_cert, kp->private_key_pem, &err));

    const std::filesystem::path cert_bin_path = tmp.path / "dummy_plugin.proofcert";
    morphe::Buffer so_cert_buf = pc::encode_morphe(so_cert);
    ASSERT_TRUE(write_bytes(
        cert_bin_path,
        std::span<const uint8_t>(so_cert_buf.data(), so_cert_buf.size())));

    // Canary proves dlopen is NEVER invoked on failure!
    const std::filesystem::path canary_path = tmp.path / "plugin_loaded.canary";
    ::setenv("DENDRON_DUMMY_PLUGIN_CANARY_PATH", canary_path.c_str(), 1);

    // 1a. Missing cert fails closed without dlopen
    void* handle = reinterpret_cast<void*>(0x1);
    ASSERT_FALSE(ProofCertLoader::verify_and_open_library(
        so_copy, tmp.path / "missing.proofcert", roots, ProofTier::ProvenKernel,
        &handle, &err));
    ASSERT_EQ(handle, nullptr);
    ASSERT_FALSE(std::filesystem::exists(canary_path));

    // 1b. Tampered cert fails closed without dlopen
    const std::filesystem::path bad_cert_path = tmp.path / "tampered.proofcert.json";
    ProofCert tampered_cert = so_cert;
    tampered_cert.vcs_passed = 999;
    ASSERT_TRUE(write_text(bad_cert_path, pc::to_json(tampered_cert)));
    ASSERT_FALSE(ProofCertLoader::verify_and_open_library(
        so_copy, bad_cert_path, roots, ProofTier::ProvenKernel, &handle, &err));
    ASSERT_EQ(handle, nullptr);
    ASSERT_FALSE(std::filesystem::exists(canary_path));

    // 1c. Tampered .so fails closed without dlopen
    const std::filesystem::path tampered_so = tmp.path / "tampered_plugin.so";
    std::filesystem::copy_file(so_copy, tampered_so);
    {
        std::ofstream app(tampered_so, std::ios::binary | std::ios::app);
        app.put('\x00');
    }
    ASSERT_FALSE(ProofCertLoader::verify_and_open_library(
        tampered_so, cert_bin_path, roots, ProofTier::ProvenKernel, &handle, &err));
    ASSERT_EQ(handle, nullptr);
    ASSERT_FALSE(std::filesystem::exists(canary_path));

    // 1c-bis. Symlink .so fails closed (O_NOFOLLOW) without dlopen
    const std::filesystem::path symlink_so = tmp.path / "symlink_plugin.so";
    std::filesystem::create_symlink(so_copy, symlink_so);
    ASSERT_FALSE(ProofCertLoader::verify_and_open_library(
        symlink_so, cert_bin_path, roots, ProofTier::ProvenKernel, &handle, &err));
    ASSERT_EQ(handle, nullptr);
    ASSERT_FALSE(std::filesystem::exists(canary_path));

    // 1d. Valid .so + valid Morphe cert succeeds and resolves symbol!
    ASSERT_TRUE(ProofCertLoader::verify_and_open_library(
        so_copy, cert_bin_path, roots, ProofTier::ProvenKernel, &handle, &err));
    ASSERT_NE(handle, nullptr);
    ASSERT_TRUE(std::filesystem::exists(canary_path));
    using AnswerFn = int32_t (*)();
    void* sym = ::dlsym(handle, "dendron_dummy_plugin_answer");
    ASSERT_NE(sym, nullptr);
    auto fn = reinterpret_cast<AnswerFn>(sym);
    ASSERT_EQ(fn(), 4242);
    ::dlclose(handle);
    ::unsetenv("DENDRON_DUMMY_PLUGIN_CANARY_PATH");

    // 2. Static archive verification against real libdendron_telos.a
    const std::filesystem::path archive_path = DENDRON_TELOS_ARCHIVE;
    ASSERT_TRUE(std::filesystem::exists(archive_path));
    auto ar_hash = sha256_file_hex(archive_path, &err);
    ASSERT_TRUE(ar_hash.has_value());

    ProofCert ar_cert = make_valid_kernel_cert("loader-k1", *ar_hash, false);
    ar_cert.module_or_bundle = "dendron_telos";
    ASSERT_TRUE(sign_proofcert(ar_cert, kp->private_key_pem, &err));
    const std::filesystem::path ar_cert_json = tmp.path / "dendron_telos.proofcert.json";
    ASSERT_TRUE(write_text(ar_cert_json, pc::to_json(ar_cert)));

    ASSERT_TRUE(ProofCertLoader::verify_static_archive(
        archive_path, ar_cert_json, roots, ProofTier::ProvenKernel, &err));

    // Wrong hash in archive cert rejected
    ProofCert bad_ar_cert = ar_cert;
    bad_ar_cert.artifact_sha256 = repeated_hex('0', 64);
    ASSERT_TRUE(sign_proofcert(bad_ar_cert, kp->private_key_pem, &err));
    const std::filesystem::path bad_ar_cert_path = tmp.path / "bad_ar.proofcert.json";
    ASSERT_TRUE(write_text(bad_ar_cert_path, pc::to_json(bad_ar_cert)));
    ASSERT_FALSE(ProofCertLoader::verify_static_archive(
        archive_path, bad_ar_cert_path, roots, ProofTier::ProvenKernel, &err));

    // 3. In-memory policy bundle verification (both Morphe binary and JSON certs)
    const std::vector<uint8_t> bundle_bytes = {'P', 'O', 'L', 'I', 'C', 'Y', 1, 2, 3, 4};
    const std::string bundle_hash = sha256_hex(bundle_bytes);
    ProofCert pol_cert = make_valid_kernel_cert("loader-k1", bundle_hash, false);
    pol_cert.tier = ProofTier::ProvenPolicy;
    pol_cert.module_or_bundle = "policy_main";
    ASSERT_TRUE(sign_proofcert(pol_cert, kp->private_key_pem, &err));

    morphe::Buffer pol_mbuf = pc::encode_morphe(pol_cert);
    std::string pol_json = pc::to_json(pol_cert);

    ASSERT_TRUE(ProofCertLoader::verify_policy_bundle(
        bundle_bytes,
        std::span<const uint8_t>(pol_mbuf.data(), pol_mbuf.size()),
        roots, ProofTier::ProvenPolicy, &err));
    ASSERT_TRUE(ProofCertLoader::verify_policy_bundle(
        bundle_bytes,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(pol_json.data()),
                                 pol_json.size()),
        roots, ProofTier::ProvenPolicy, &err));

    // Tampered bundle byte fails
    std::vector<uint8_t> tampered_bundle = bundle_bytes;
    tampered_bundle[0] ^= 0xFF;
    ASSERT_FALSE(ProofCertLoader::verify_policy_bundle(
        tampered_bundle,
        std::span<const uint8_t>(pol_mbuf.data(), pol_mbuf.size()),
        roots, ProofTier::ProvenPolicy, &err));

    // 4. Embedded manifest startup attestation
    // Empty manifest fails closed!
    ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
        std::span<const ManifestEntry>{}, roots, ProofTier::ProvenPolicy, &err));

    ManifestEntry e1;
    e1.name = "dendron_telos";
    std::string ar_json_str = pc::to_json(ar_cert);
    e1.cert_bytes = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(ar_json_str.data()), ar_json_str.size());
    e1.expected_artifact_sha256 = *ar_hash;

    ManifestEntry e2;
    e2.name = "policy_main";
    e2.cert_bytes = std::span<const uint8_t>(pol_mbuf.data(), pol_mbuf.size());
    e2.artifact_bytes = bundle_bytes;

    std::array<ManifestEntry, 2> good_manifest = {e1, e2};
    ASSERT_TRUE(ProofCertLoader::verify_embedded_manifest(
        good_manifest, roots, ProofTier::ProvenPolicy, &err));

    // Require ProvenKernel fails because e2 is ProvenPolicy
    ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
        good_manifest, roots, ProofTier::ProvenKernel, &err));

    // Tampered entry fails manifest
    ManifestEntry e2_bad = e2;
    e2_bad.artifact_bytes = tampered_bundle;
    std::array<ManifestEntry, 2> bad_manifest = {e1, e2_bad};
    ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
        bad_manifest, roots, ProofTier::ProvenPolicy, &err));

    // Duplicate module name in manifest fails closed
    std::array<ManifestEntry, 2> dup_manifest = {e1, e1};
    ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
        dup_manifest, roots, ProofTier::ProvenPolicy, &err));
}

TEST(capability_mint_roundtrip_and_isolation) {
    std::string err;
    const std::array<uint8_t, 32> key = {
        0x10, 0x22, 0x34, 0x46, 0x58, 0x6a, 0x7c, 0x8e,
        0x91, 0xa3, 0xb5, 0xc7, 0xd9, 0xeb, 0xfd, 0x0f,
        0x11, 0x23, 0x35, 0x47, 0x59, 0x6b, 0x7d, 0x8f,
        0x90, 0xa2, 0xb4, 0xc6, 0xd8, 0xea, 0xfc, 0x0e,
    };

    // Valid UserOp capability
    Capability user_cap = make_valid_cap(CapKind::UserOp, kOpRead | kOpWrite);
    ASSERT_TRUE(mint_capability(user_cap, key, &err));
    ASSERT_EQ(user_cap.mac_hex.size(), 64u);

    // Morphe binary & JSON round-trip
    morphe::Buffer cbuf = dc::encode_morphe(user_cap);
    auto dec_m = dc::decode_morphe(cbuf.view(), &err);
    ASSERT_TRUE(dec_m.has_value());
    ASSERT_TRUE(*dec_m == user_cap);

    std::string cjson = dc::to_json(user_cap);
    auto dec_j = dc::from_json(cjson, &err);
    ASSERT_TRUE(dec_j.has_value());
    ASSERT_TRUE(*dec_j == user_cap);

    // Strict JSON checks on capability
    ASSERT_FALSE(dc::from_json(cjson + "!", &err).has_value());
    {
        std::string extra = cjson;
        auto p = extra.rfind('}');
        extra.insert(p, ",\"bogus\":1");
        ASSERT_FALSE(dc::from_json(extra, &err).has_value());
    }

    // Valid UserOp passes for both user response and internal path
    VerifyRequest req = make_matching_req(kOpRead, true);
    ASSERT_TRUE(verify_capability(*dec_m, key, req, &err));
    req.expected_policy_digest = user_cap.policy_digest;
    ASSERT_TRUE(verify_capability(*dec_j, key, req, &err));

    // Wrong policy_digest rejected
    {
        VerifyRequest r = req;
        r.expected_policy_digest = repeated_hex('d', 64);
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }

    // Expired boundary (now == expires_at) and past expiry (now > expires_at) rejected
    {
        VerifyRequest r = make_matching_req(kOpRead, true);
        r.now_us = user_cap.expires_at_us;
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
        r.now_us = user_cap.expires_at_us + 1;
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }

    // Disallowed op bit, multi-bit op, and zero op rejected
    ASSERT_FALSE(verify_capability(user_cap, key, make_matching_req(kOpDelete, true), &err));
    ASSERT_FALSE(verify_capability(user_cap, key, make_matching_req(kOpRead | kOpWrite, true), &err));
    ASSERT_FALSE(verify_capability(user_cap, key, make_matching_req(0, true), &err));

    // Stale writer_epoch rejected
    {
        VerifyRequest r = make_matching_req(kOpRead, true);
        r.min_epoch = user_cap.writer_epoch + 1;
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }

    // Wrong zone / repo / branch / target rejected
    {
        VerifyRequest r = make_matching_req(kOpRead, true);
        r.expected_zone = "other-zone";
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }
    {
        VerifyRequest r = make_matching_req(kOpRead, true);
        r.expected_repo = "other-repo";
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }
    {
        VerifyRequest r = make_matching_req(kOpRead, true);
        r.expected_branch = "other-branch";
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }
    {
        VerifyRequest r = make_matching_req(kOpRead, true);
        r.expected_target = "chunks/other";
        ASSERT_FALSE(verify_capability(user_cap, key, r, &err));
    }

    // Tampered MAC rejected
    {
        Capability bad = user_cap;
        bad.mac_hex[0] = (bad.mac_hex[0] == 'a') ? 'b' : 'a';
        ASSERT_FALSE(verify_capability(bad, key, make_matching_req(kOpRead, true), &err));
    }

    // Tampered field rejected (MAC mismatch)
    {
        Capability bad = user_cap;
        bad.obligations_mask = 0;
        ASSERT_FALSE(verify_capability(bad, key, make_matching_req(kOpRead, true), &err));
    }

    // Wrong HMAC key rejected
    {
        auto wrong_key = key;
        wrong_key[0] ^= 0x01;
        ASSERT_FALSE(verify_capability(user_cap, wrong_key, make_matching_req(kOpRead, true), &err));
    }

    // SystemOp capability:
    // - PASSES for internal background operations (is_user_response == false)
    // - STRICTLY REJECTED for user responses (is_user_response == true) even with valid MAC & op bit!
    Capability sys_cap = make_valid_cap(CapKind::SystemOp, kOpRead | kOpReplicate | kOpVerifyFixity);
    ASSERT_TRUE(mint_capability(sys_cap, key, &err));
    ASSERT_TRUE(verify_capability(sys_cap, key, make_matching_req(kOpReplicate, false), &err));
    ASSERT_TRUE(verify_capability(sys_cap, key, make_matching_req(kOpRead, false), &err));
    ASSERT_FALSE(verify_capability(sys_cap, key, make_matching_req(kOpRead, true), &err));
    ASSERT_FALSE(verify_capability(sys_cap, key, make_matching_req(kOpReplicate, true), &err));

    // Bit 63 in allowed_op_mask / obligations_mask round-trips losslessly across Morphe and JSON!
    const uint64_t high_bit = 1ULL << 63;
    Capability high_cap = make_valid_cap(CapKind::UserOp, high_bit);
    high_cap.obligations_mask = high_bit | 1ULL;
    ASSERT_TRUE(mint_capability(high_cap, key, &err));
    auto dec_hi_m = dc::decode_morphe(dc::encode_morphe(high_cap).view(), &err);
    ASSERT_TRUE(dec_hi_m.has_value());
    ASSERT_EQ(dec_hi_m->allowed_op_mask, high_bit);
    ASSERT_EQ(dec_hi_m->obligations_mask, high_bit | 1ULL);
    auto dec_hi_j = dc::from_json(dc::to_json(high_cap), &err);
    ASSERT_TRUE(dec_hi_j.has_value());
    ASSERT_EQ(dec_hi_j->allowed_op_mask, high_bit);
    ASSERT_EQ(dec_hi_j->obligations_mask, high_bit | 1ULL);
    ASSERT_TRUE(verify_capability(*dec_hi_m, key, make_matching_req(high_bit, true), &err));
}

TEST(security_hardening_negative_cases) {
    std::string err;
    auto kp = generate_ed25519_keypair(&err);
    ASSERT_TRUE(kp.has_value());
    auto tk = TrustedKey::from_raw("sec-k1", kp->public_key);
    ASSERT_TRUE(tk.has_value());
    std::array<TrustedKey, 1> roots = {*tk};

    const std::string good_hash = repeated_hex('5', 64);
    ProofCert base = make_valid_kernel_cert("sec-k1", good_hash, false);
    ASSERT_TRUE(sign_proofcert(base, kp->private_key_pem, &err));

    // 1. Non-Ed25519 EC P-256 PEM keys rejected by sign_proofcert and TrustedKey::from_pem,
    //    and encrypted Ed25519 PEM fails closed immediately without blocking.
    static constexpr std::string_view kEcP256PrivPem =
        "-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEIN850Mu1LL+HFD9471CXoKoJOjVVi/lmX7JUOHC62VFQoAoGCCqGSM49\n"
        "AwEHoUQDQgAE6e+ZSNH9U01AuW+FPNdFWEFCclo7cMmmdHaM/3wbn80jd/GdbXyJ\n"
        "ceTUSKua8D+/HbrZSXWvGVvmZwz2jTkh3w==\n"
        "-----END EC PRIVATE KEY-----\n";
    static constexpr std::string_view kEcP256PubPem =
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6e+ZSNH9U01AuW+FPNdFWEFCclo7\n"
        "cMmmdHaM/3wbn80jd/GdbXyJceTUSKua8D+/HbrZSXWvGVvmZwz2jTkh3w==\n"
        "-----END PUBLIC KEY-----\n";
    static constexpr std::string_view kEncryptedEd25519Pem =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        "MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAg+uYSi44HsTQICCAAw\n"
        "DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEPuCQzcBRMeVF3oBl+85qDMEQKAu\n"
        "7HrMdLLhHRxhCDli6RVsrUXGumf6IUoSe/jt0+ndzcOS8ZhtUeD3lJjTjZMfvdhc\n"
        "xdYqWW8iib25Bc1e0dE=\n"
        "-----END ENCRYPTED PRIVATE KEY-----\n";

    {
        ProofCert c = base;
        err.clear();
        ASSERT_FALSE(sign_proofcert(c, kEcP256PrivPem, &err));
        ASSERT_FALSE(err.empty());
    }
    ASSERT_FALSE(TrustedKey::from_pem("ec-key", kEcP256PubPem).has_value());
    {
        ProofCert c = base;
        err.clear();
        ASSERT_FALSE(sign_proofcert(c, kEncryptedEd25519Pem, &err));
        ASSERT_FALSE(err.empty());
    }
    // Oversized PEM (> 64 KiB) and NUL-containing PEM rejected.
    {
        std::string huge_pem = "-----BEGIN PRIVATE KEY-----\n" + std::string(70000, 'A');
        ProofCert c = base;
        ASSERT_FALSE(sign_proofcert(c, huge_pem, &err));
        ASSERT_FALSE(TrustedKey::from_pem("huge", huge_pem).has_value());

        std::string nul_pem = kp->private_key_pem;
        nul_pem.push_back('\0');
        ASSERT_FALSE(sign_proofcert(c, nul_pem, &err));
        std::string nul_pub = kp->public_key_pem;
        nul_pub.push_back('\0');
        ASSERT_FALSE(TrustedKey::from_pem("nul", nul_pub).has_value());
    }

    // 2. JSON edge cases: \u0000, unpaired surrogates, valid surrogate pair,
    //    i64/u64 overflows, leading zero, float, whitespace-after-minus, trailing comma.
    const std::string good_pc_json = pc::to_json(base);
    auto replace_once = [](std::string s, std::string_view from, std::string_view to) {
        const auto pos = s.find(from);
        if (pos != std::string::npos) {
            s.replace(pos, from.size(), to);
        }
        return s;
    };

    // \u0000 rejected
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"lithos_federation\"", "\"lithos\\u0000fed\""), &err).has_value());
    // Unpaired high surrogate rejected
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"lithos_federation\"", "\"bad\\uD83D\""), &err).has_value());
    // Unpaired low surrogate rejected
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"lithos_federation\"", "\"bad\\uDE00\""), &err).has_value());
    // Valid surrogate pair (\uD83D\uDE00 -> U+1F600 -> F0 9F 98 80) decodes cleanly!
    {
        auto parsed = pc::from_json(
            replace_once(good_pc_json, "\"lithos_federation\"", "\"mod_\\uD83D\\uDE00\""), &err);
        ASSERT_TRUE(parsed.has_value());
        ASSERT_EQ(parsed->module_or_bundle, std::string("mod_\xF0\x9F\x98\x80"));
    }
    // i64 positive & negative overflows rejected
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"vcs_passed\":168", "\"vcs_passed\":9223372036854775808"), &err).has_value());
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"vcs_passed\":168", "\"vcs_passed\":-9223372036854775809"), &err).has_value());
    // Leading zero, float, exponent, whitespace-after-minus, trailing comma rejected
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"vcs_passed\":168", "\"vcs_passed\":01"), &err).has_value());
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"vcs_passed\":168", "\"vcs_passed\":1.5"), &err).has_value());
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"vcs_passed\":168", "\"vcs_passed\":1e2"), &err).has_value());
    ASSERT_FALSE(pc::from_json(
        replace_once(good_pc_json, "\"vcs_passed\":168", "\"vcs_passed\":- 1"), &err).has_value());
    {
        std::string trail_comma = good_pc_json;
        auto pos = trail_comma.rfind('}');
        ASSERT_NE(pos, std::string::npos);
        trail_comma.insert(pos, ",");
        ASSERT_FALSE(pc::from_json(trail_comma, &err).has_value());
    }

    // u64 overflow and negative u64 in Capability JSON rejected
    const std::array<uint8_t, 16> hmac_key = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    Capability good_cap = make_valid_cap(CapKind::UserOp, kOpRead);
    ASSERT_TRUE(mint_capability(good_cap, hmac_key, &err));
    const std::string good_cap_json = dc::to_json(good_cap);
    ASSERT_FALSE(dc::from_json(
        replace_once(good_cap_json, "\"allowed_op_mask\":1", "\"allowed_op_mask\":18446744073709551616"),
        &err).has_value());
    ASSERT_FALSE(dc::from_json(
        replace_once(good_cap_json, "\"allowed_op_mask\":1", "\"allowed_op_mask\":-1"),
        &err).has_value());

    // 3. Empty HMAC key & time-inverted capability rejected
    {
        Capability c = make_valid_cap(CapKind::UserOp, kOpRead);
        ASSERT_FALSE(mint_capability(c, std::span<const uint8_t>{}, &err));
        ASSERT_FALSE(verify_capability(good_cap, std::span<const uint8_t>{},
                                       make_matching_req(kOpRead, true), &err));
    }
    {
        Capability inv_eq = make_valid_cap(CapKind::UserOp, kOpRead);
        inv_eq.issued_at_us = inv_eq.expires_at_us;
        ASSERT_FALSE(mint_capability(inv_eq, hmac_key, &err));
        ASSERT_FALSE(verify_capability(inv_eq, hmac_key, make_matching_req(kOpRead, true), &err));

        Capability inv_gt = make_valid_cap(CapKind::UserOp, kOpRead);
        inv_gt.issued_at_us = inv_gt.expires_at_us + 100;
        ASSERT_FALSE(mint_capability(inv_gt, hmac_key, &err));
        ASSERT_FALSE(verify_capability(inv_gt, hmac_key, make_matching_req(kOpRead, true), &err));
    }

    // 4. Malformed/truncated Morphe binary buffers (<96 bytes, non-Object root,
    //    missing required field, wrong field type) with non-empty error messages.
    {
        std::array<uint8_t, 32> tiny{};
        err.clear();
        ASSERT_FALSE(pc::decode_morphe(morphe::BufferView(tiny.data(), tiny.size()), &err).has_value());
        ASSERT_FALSE(err.empty());
        err.clear();
        ASSERT_FALSE(dc::decode_morphe(morphe::BufferView(tiny.data(), tiny.size()), &err).has_value());
        ASSERT_FALSE(err.empty());

        morphe::Buffer arr_root(256);
        arr_root.init_array();
        arr_root.arr_append_i64(0, 1);
        err.clear();
        ASSERT_FALSE(pc::decode_morphe(arr_root.view(), &err).has_value());
        ASSERT_FALSE(err.empty());
        err.clear();
        ASSERT_FALSE(dc::decode_morphe(arr_root.view(), &err).has_value());
        ASSERT_FALSE(err.empty());

        morphe::Buffer missing_obj(256);
        missing_obj.init_object();
        missing_obj.set_str(0, morphe::HashedKey("schema"), kProofCertSchema);
        err.clear();
        ASSERT_FALSE(pc::decode_morphe(missing_obj.view(), &err).has_value());
        ASSERT_FALSE(err.empty());

        morphe::Buffer wrong_type = pc::encode_morphe(base);
        wrong_type.set_str(0, morphe::HashedKey("vcs_passed"), "not-an-i64");
        err.clear();
        ASSERT_FALSE(pc::decode_morphe(wrong_type.view(), &err).has_value());
        ASSERT_FALSE(err.empty());

        morphe::Buffer cap_wrong_type = dc::encode_morphe(good_cap);
        cap_wrong_type.set_str(0, morphe::HashedKey("writer_epoch"), "not-an-i64");
        err.clear();
        ASSERT_FALSE(dc::decode_morphe(cap_wrong_type.view(), &err).has_value());
        ASSERT_FALSE(err.empty());
    }

    // 5. Solver-family delimiter confusion & invalid solver names rejected.
    {
        VerifyOptions opts;
        opts.min_tier = ProofTier::ProvenKernel;
        opts.expected_artifact_sha256 = good_hash;

        const std::vector<std::vector<std::string>> bad_solver_sets = {
            {"z3-4.8.12", "z3:4.12.0"},
            {"z3-4.8.12", "z3.4.12"},
            {"z3-4.8.12", "Z3@4.12"},
            {" z3", "cvc5-1.5.0"},
            {"z3 ", "cvc5-1.5.0"},
            {"...", "cvc5-1.5.0"},
            {"123-z3", "cvc5-1.5.0"},
            {"z3;bad", "cvc5-1.5.0"},
        };
        for (const auto& sv : bad_solver_sets) {
            ProofCert c = base;
            c.solvers = sv;
            ASSERT_TRUE(sign_proofcert(c, kp->private_key_pem, &err));
            ASSERT_FALSE(verify_proofcert(c, roots, opts, &err));
        }
    }

    // 6. ManifestEntry hardening & symlink cert_path rejection.
    {
        morphe::Buffer cbuf = pc::encode_morphe(base);
        const std::span<const uint8_t> cbytes(cbuf.data(), cbuf.size());

        // Missing both artifact_bytes and expected_artifact_sha256 rejected!
        ManifestEntry no_binding;
        no_binding.name = base.module_or_bundle;
        no_binding.cert_bytes = cbytes;
        std::array<ManifestEntry, 1> m1 = {no_binding};
        ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
            m1, roots, ProofTier::ProvenKernel, &err));

        // Empty name rejected!
        ManifestEntry empty_name;
        empty_name.name = "";
        empty_name.cert_bytes = cbytes;
        empty_name.expected_artifact_sha256 = good_hash;
        std::array<ManifestEntry, 1> m2 = {empty_name};
        ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
            m2, roots, ProofTier::ProvenKernel, &err));

        // Conflicting artifact_bytes vs expected_artifact_sha256 rejected!
        const std::vector<uint8_t> art = {'x', 'y', 'z'};
        ProofCert art_cert = make_valid_kernel_cert("sec-k1", sha256_hex(art), false);
        ASSERT_TRUE(sign_proofcert(art_cert, kp->private_key_pem, &err));
        morphe::Buffer abuf = pc::encode_morphe(art_cert);
        ManifestEntry conflict;
        conflict.name = art_cert.module_or_bundle;
        conflict.cert_bytes = std::span<const uint8_t>(abuf.data(), abuf.size());
        conflict.artifact_bytes = art;
        conflict.expected_artifact_sha256 = repeated_hex('9', 64);
        std::array<ManifestEntry, 1> m3 = {conflict};
        ASSERT_FALSE(ProofCertLoader::verify_embedded_manifest(
            m3, roots, ProofTier::ProvenKernel, &err));

        // Symlink cert_path rejected in verify_and_open_library and verify_static_archive!
        TempDir tmp;
        ASSERT_FALSE(tmp.path.empty());
        const std::filesystem::path so_copy = tmp.path / "dummy.so";
        std::filesystem::copy_file(DENDRON_DUMMY_PLUGIN_SO, so_copy);
        auto so_sha = sha256_file_hex(so_copy, &err);
        ASSERT_TRUE(so_sha.has_value());
        ProofCert sc = make_valid_kernel_cert("sec-k1", *so_sha, false);
        ASSERT_TRUE(sign_proofcert(sc, kp->private_key_pem, &err));
        const std::filesystem::path real_cert = tmp.path / "real.proofcert.json";
        ASSERT_TRUE(write_text(real_cert, pc::to_json(sc)));
        const std::filesystem::path link_cert = tmp.path / "link.proofcert.json";
        std::filesystem::create_symlink(real_cert, link_cert);

        void* h = nullptr;
        ASSERT_FALSE(ProofCertLoader::verify_and_open_library(
            so_copy, link_cert, roots, ProofTier::ProvenKernel, &h, &err));
        ASSERT_EQ(h, nullptr);
        ASSERT_FALSE(ProofCertLoader::verify_static_archive(
            so_copy, link_cert, roots, ProofTier::ProvenKernel, &err));
    }
}
