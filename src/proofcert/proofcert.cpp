#include "dendron/proofcert.hpp"
#include "proofcert_internal.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace dendron::proofcert {

namespace {

using detail::append_i64_le;
using detail::append_json_escaped;
using detail::append_len_prefixed;
using detail::append_u64_le;
using detail::append_u8;
using detail::decode_any_hex;
using detail::decode_lower_hex;
using detail::has_nul;
using detail::is_lower_hex;
using detail::kMaxCodecBytes;
using detail::set_err;
using detail::StrictJsonReader;
using detail::to_lower_hex;

inline constexpr size_t kMaxArtifactBytes = 256u * 1024u * 1024u;  // 256 MiB
inline constexpr size_t kMaxPemBytes = 64u * 1024u;                // 64 KiB
inline constexpr size_t kMaxSolvers = 64u;
inline constexpr char kProofCertDomain[] = "dendron.proofcert@1";  // 20 bytes incl. NUL

int reject_pem_password_cb(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) noexcept {
    return -1;
}

struct CleansingBioDeleter {
    void operator()(BIO* b) const noexcept {
        if (b != nullptr) {
            char* ptr = nullptr;
            const long sz = BIO_get_mem_data(b, &ptr);
            if (ptr != nullptr && sz > 0) {
                OPENSSL_cleanse(ptr, static_cast<size_t>(sz));
            }
            BIO_free_all(b);
        }
    }
};

using UniqueSecretBio = std::unique_ptr<BIO, CleansingBioDeleter>;

struct BioDeleter {
    void operator()(BIO* b) const noexcept { BIO_free_all(b); }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* c) const noexcept { EVP_PKEY_CTX_free(c); }
};
struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); }
};

using UniqueBio = std::unique_ptr<BIO, BioDeleter>;
using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueEvpPkeyCtx = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using UniqueEvpMdCtx = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

class UniqueFd {
public:
    explicit UniqueFd(int fd = -1) noexcept : fd_(fd) {}
    ~UniqueFd() noexcept { reset(); }
    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;
    UniqueFd(UniqueFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }
    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }
    void reset() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_ = -1;
};

// Precomputed Morphe HashedKeys for dendron.proofcert@1.
inline constexpr morphe::HashedKey kKeySchema("schema");
inline constexpr morphe::HashedKey kKeyTier("tier");
inline constexpr morphe::HashedKey kKeyModuleOrBundle("module_or_bundle");
inline constexpr morphe::HashedKey kKeyArtifactSha256("artifact_sha256");
inline constexpr morphe::HashedKey kKeyAstSha256("ast_sha256");
inline constexpr morphe::HashedKey kKeySmt2BundleSha256("smt2_bundle_sha256");
inline constexpr morphe::HashedKey kKeySolvers("solvers");
inline constexpr morphe::HashedKey kKeyVcsPassed("vcs_passed");
inline constexpr morphe::HashedKey kKeyVcsFailed("vcs_failed");
inline constexpr morphe::HashedKey kKeyStrength("strength");
inline constexpr morphe::HashedKey kKeyTcbExterns("tcb_externs");
inline constexpr morphe::HashedKey kKeySpecular("specular");
inline constexpr morphe::HashedKey kKeyIssuerKeyId("issuer_key_id");
inline constexpr morphe::HashedKey kKeyIssuedAtUs("issued_at_us");
inline constexpr morphe::HashedKey kKeySignatureEd25519("signature_ed25519");

inline constexpr morphe::HashedKey kKeyStrong("strong");
inline constexpr morphe::HashedKey kKeyPartial("partial");
inline constexpr morphe::HashedKey kKeyUnconstrained("unconstrained");
inline constexpr morphe::HashedKey kKeyVacuous("vacuous");

inline constexpr morphe::HashedKey kKeyContracted("contracted");
inline constexpr morphe::HashedKey kKeyUncontracted("uncontracted");

inline constexpr morphe::HashedKey kKeyProtocol("protocol");
inline constexpr morphe::HashedKey kKeyLoopBOk("loop_b_ok");
inline constexpr morphe::HashedKey kKeyDistinctStates("distinct_states");
inline constexpr morphe::HashedKey kKeyLoopAOk("loop_a_ok");
inline constexpr morphe::HashedKey kKeyTraceActions("trace_actions");
inline constexpr morphe::HashedKey kKeyTelosReplayOk("telos_replay_ok");

bool is_valid_object_view(morphe::BufferView view) noexcept {
    if (view.data() == nullptr || view.size() < morphe::config::node_size ||
        view.size() > kMaxCodecBytes) {
        return false;
    }
    const auto* root_packed =
        reinterpret_cast<const morphe::PackedNodeLayout*>(view.data());
    return morphe::NodeView(root_packed).type() == morphe::Type::Object;
}

bool cert_strings_free_of_nul(const ProofCert& cert) noexcept {
    if (has_nul(cert.schema) || has_nul(cert.module_or_bundle) ||
        has_nul(cert.artifact_sha256) || has_nul(cert.ast_sha256) ||
        has_nul(cert.smt2_bundle_sha256) || has_nul(cert.issuer_key_id) ||
        has_nul(cert.signature_ed25519)) {
        return false;
    }
    for (const auto& s : cert.solvers) {
        if (has_nul(s)) return false;
    }
    if (cert.specular.present) {
        if (has_nul(cert.specular.protocol) || has_nul(cert.specular.trace_actions)) {
            return false;
        }
    }
    return true;
}

bool is_ascii_alpha(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool is_ascii_alnum(unsigned char c) noexcept {
    return is_ascii_alpha(c) || (c >= '0' && c <= '9');
}

bool is_allowed_solver_char(unsigned char c) noexcept {
    return is_ascii_alnum(c) ||
           c == '.' || c == '_' || c == ':' || c == '/' ||
           c == '@' || c == '+' || c == '-';
}

char ascii_tolower(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
}

std::optional<std::string> extract_solver_family(std::string_view solver) {
    if (solver.empty() || has_nul(solver)) {
        return std::nullopt;
    }
    for (unsigned char c : solver) {
        if (!is_allowed_solver_char(c)) {
            return std::nullopt;
        }
    }
    if (!is_ascii_alpha(static_cast<unsigned char>(solver[0]))) {
        return std::nullopt;
    }
    std::string family;
    for (unsigned char c : solver) {
        if (!is_ascii_alnum(c)) {
            break;
        }
        family.push_back(ascii_tolower(c));
    }
    if (family.empty()) {
        return std::nullopt;
    }
    return family;
}

std::optional<std::string> sha256_fd_hex(int fd, size_t max_bytes, std::string* err) {
    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        set_err(err, "fstat failed");
        return std::nullopt;
    }
    if (!S_ISREG(st.st_mode)) {
        set_err(err, "path is not a regular file");
        return std::nullopt;
    }
    if (st.st_size <= 0) {
        set_err(err, "artifact file is empty");
        return std::nullopt;
    }
    if (static_cast<uint64_t>(st.st_size) > static_cast<uint64_t>(max_bytes)) {
        set_err(err, "artifact file exceeds size limit");
        return std::nullopt;
    }

    UniqueEvpMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        ERR_clear_error();
        set_err(err, "EVP_DigestInit_ex failed");
        return std::nullopt;
    }

    std::array<uint8_t, 65536> buf{};
    off_t offset = 0;
    const uint64_t expected_size = static_cast<uint64_t>(st.st_size);
    uint64_t total_read = 0;
    while (true) {
        ssize_t n = 0;
        do {
            n = ::pread(fd, buf.data(), buf.size(), offset);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            set_err(err, "pread failed while hashing artifact");
            return std::nullopt;
        }
        if (n == 0) {
            break;
        }
        const uint64_t chunk = static_cast<uint64_t>(n);
        if (chunk > static_cast<uint64_t>(max_bytes) - total_read) {
            set_err(err, "artifact file grew beyond size limit during hashing");
            return std::nullopt;
        }
        if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<size_t>(n)) != 1) {
            ERR_clear_error();
            set_err(err, "EVP_DigestUpdate failed");
            return std::nullopt;
        }
        total_read += chunk;
        offset += n;
    }
    if (total_read != expected_size) {
        set_err(err, "artifact file size changed concurrently during hashing");
        return std::nullopt;
    }

    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1 || dlen != 32u) {
        ERR_clear_error();
        set_err(err, "EVP_DigestFinal_ex failed");
        return std::nullopt;
    }
    return to_lower_hex(digest);
}

std::optional<std::vector<uint8_t>> read_regular_file_bounded(
    const std::filesystem::path& path,
    size_t max_bytes,
    std::string* err) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd.valid()) {
        set_err(err, "failed to open file");
        return std::nullopt;
    }
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        set_err(err, "cert file is not a regular file");
        return std::nullopt;
    }
    if (st.st_size <= 0 ||
        static_cast<uint64_t>(st.st_size) > static_cast<uint64_t>(max_bytes)) {
        set_err(err, "cert file empty or exceeds maximum size");
        return std::nullopt;
    }
    const size_t expected_size = static_cast<size_t>(st.st_size);
    std::vector<uint8_t> data(expected_size);
    size_t off = 0;
    while (off < expected_size) {
        ssize_t n = 0;
        do {
            n = ::pread(fd.get(), data.data() + off, expected_size - off,
                        static_cast<off_t>(off));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            set_err(err, "failed reading cert file");
            return std::nullopt;
        }
        off += static_cast<size_t>(n);
    }
    uint8_t extra = 0;
    ssize_t eof_probe = 0;
    do {
        eof_probe = ::pread(fd.get(), &extra, 1u, static_cast<off_t>(off));
    } while (eof_probe < 0 && errno == EINTR);
    if (eof_probe != 0) {
        set_err(err, "cert file grew concurrently during read");
        return std::nullopt;
    }
    return data;
}

UniqueEvpPkey load_ed25519_private_key(std::string_view key_input, std::string* err) {
    if (key_input.size() == 32u) {
        UniqueEvpPkey pkey(EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519, nullptr,
            reinterpret_cast<const unsigned char*>(key_input.data()), 32u));
        if (!pkey) {
            ERR_clear_error();
            set_err(err, "invalid raw 32-byte Ed25519 private key");
        }
        return pkey;
    }
    if (key_input.size() == 64u) {
        std::array<uint8_t, 32> raw{};
        if (decode_any_hex(key_input, raw.data(), raw.size())) {
            UniqueEvpPkey pkey(EVP_PKEY_new_raw_private_key(
                EVP_PKEY_ED25519, nullptr, raw.data(), raw.size()));
            OPENSSL_cleanse(raw.data(), raw.size());
            if (!pkey) {
                ERR_clear_error();
                set_err(err, "invalid hex Ed25519 private key");
            }
            return pkey;
        }
        OPENSSL_cleanse(raw.data(), raw.size());
    }
    if (key_input.find("-----BEGIN") != std::string_view::npos) {
        if (key_input.size() > kMaxPemBytes || has_nul(key_input)) {
            set_err(err, "PEM private key exceeds 64 KiB limit or contains NUL byte");
            return nullptr;
        }
        UniqueBio bio(BIO_new_mem_buf(key_input.data(), static_cast<int>(key_input.size())));
        if (!bio) {
            ERR_clear_error();
            set_err(err, "BIO_new_mem_buf failed");
            return nullptr;
        }
        UniqueEvpPkey pkey(
            PEM_read_bio_PrivateKey(bio.get(), nullptr, &reject_pem_password_cb, nullptr));
        if (!pkey) {
            ERR_clear_error();
            set_err(err, "PEM_read_bio_PrivateKey failed (malformed or encrypted PEM)");
            return nullptr;
        }
        if (EVP_PKEY_is_a(pkey.get(), "ED25519") != 1) {
            set_err(err, "PEM private key is not Ed25519");
            return nullptr;
        }
        return pkey;
    }
    set_err(err, "unsupported Ed25519 private key format (expected PEM, 64-hex, or 32-byte raw)");
    return nullptr;
}

int32_t call_proofcert_admit(
    int32_t cert_tier,
    int32_t min_tier,
    int64_t vcs_passed,
    int64_t vcs_failed,
    int64_t strong_cnt,
    int64_t partial_cnt,
    int64_t unconstrained_cnt,
    int64_t vacuous_cnt,
    int64_t uncontracted_tcb,
    int32_t solver_count,
    int32_t requires_specular,
    int32_t specular_ok,
    int32_t sig_ok,
    int32_t hash_ok) noexcept {
#ifdef DENDRON_USE_TELOS
    return ::dendron_proofcert_admit(
        cert_tier, min_tier, vcs_passed, vcs_failed,
        strong_cnt, partial_cnt, unconstrained_cnt, vacuous_cnt,
        uncontracted_tcb, solver_count, requires_specular, specular_ok,
        sig_ok, hash_ok);
#else
    if (sig_ok != 1 || hash_ok != 1) return 0;
    if (cert_tier < 1 || cert_tier > 3 || min_tier < 1 || min_tier > 3) return 0;
    if (cert_tier < min_tier) return 0;
    if (vcs_passed <= 0 || vcs_failed != 0 || uncontracted_tcb != 0) return 0;
    if (strong_cnt < 0 || partial_cnt < 0 || unconstrained_cnt < 0 || vacuous_cnt < 0) return 0;
    if (cert_tier == 1) {
        if (solver_count < 1) return 0;
    } else {
        if (solver_count < 2 || strong_cnt <= 0 ||
            partial_cnt != 0 || unconstrained_cnt != 0 || vacuous_cnt != 0) {
            return 0;
        }
    }
    if (requires_specular == 0) return 1;
    if (requires_specular == 1 && specular_ok == 1) return 1;
    return 0;
#endif
}

bool parse_strength_json(StrictJsonReader& r, StrengthSummary& out, std::string* err) {
    if (!r.consume('{')) {
        set_err(err, "json: expected '{' for strength");
        return false;
    }
    uint32_t seen = 0;
    bool first = true;
    while (true) {
        r.skip_ws();
        if (r.peek() == '}') {
            r.consume('}');
            break;
        }
        if (!first && !r.consume(',')) {
            set_err(err, "json: expected ',' in strength object");
            return false;
        }
        first = false;
        std::string key;
        if (!r.parse_string(key, err) || !r.consume(':')) {
            set_err(err, "json: invalid key in strength object");
            return false;
        }
        uint32_t bit = 0;
        int64_t* dst = nullptr;
        if (key == "strong") { bit = 1u << 0; dst = &out.strong; }
        else if (key == "partial") { bit = 1u << 1; dst = &out.partial; }
        else if (key == "unconstrained") { bit = 1u << 2; dst = &out.unconstrained; }
        else if (key == "vacuous") { bit = 1u << 3; dst = &out.vacuous; }
        else {
            set_err(err, "json: unknown field in strength object");
            return false;
        }
        if ((seen & bit) != 0u) {
            set_err(err, "json: duplicate field in strength object");
            return false;
        }
        if (!r.parse_i64(*dst, err)) return false;
        seen |= bit;
    }
    if (seen != 0x0Fu) {
        set_err(err, "json: missing required field in strength object");
        return false;
    }
    return true;
}

bool parse_tcb_json(StrictJsonReader& r, TcbExternSummary& out, std::string* err) {
    if (!r.consume('{')) {
        set_err(err, "json: expected '{' for tcb_externs");
        return false;
    }
    uint32_t seen = 0;
    bool first = true;
    while (true) {
        r.skip_ws();
        if (r.peek() == '}') {
            r.consume('}');
            break;
        }
        if (!first && !r.consume(',')) {
            set_err(err, "json: expected ',' in tcb_externs object");
            return false;
        }
        first = false;
        std::string key;
        if (!r.parse_string(key, err) || !r.consume(':')) {
            set_err(err, "json: invalid key in tcb_externs object");
            return false;
        }
        uint32_t bit = 0;
        int64_t* dst = nullptr;
        if (key == "contracted") { bit = 1u << 0; dst = &out.contracted; }
        else if (key == "uncontracted") { bit = 1u << 1; dst = &out.uncontracted; }
        else {
            set_err(err, "json: unknown field in tcb_externs object");
            return false;
        }
        if ((seen & bit) != 0u) {
            set_err(err, "json: duplicate field in tcb_externs object");
            return false;
        }
        if (!r.parse_i64(*dst, err)) return false;
        seen |= bit;
    }
    if (seen != 0x03u) {
        set_err(err, "json: missing required field in tcb_externs object");
        return false;
    }
    return true;
}

bool parse_specular_json(StrictJsonReader& r, SpecularVerdict& out, std::string* err) {
    if (r.parse_null()) {
        out = SpecularVerdict{};
        return true;
    }
    if (!r.consume('{')) {
        set_err(err, "json: expected object or null for specular");
        return false;
    }
    out = SpecularVerdict{};
    out.present = true;
    uint32_t seen = 0;
    bool first = true;
    while (true) {
        r.skip_ws();
        if (r.peek() == '}') {
            r.consume('}');
            break;
        }
        if (!first && !r.consume(',')) {
            set_err(err, "json: expected ',' in specular object");
            return false;
        }
        first = false;
        std::string key;
        if (!r.parse_string(key, err) || !r.consume(':')) {
            set_err(err, "json: invalid key in specular object");
            return false;
        }
        if (key == "protocol") {
            if ((seen & (1u << 0)) != 0u) { set_err(err, "json: duplicate specular.protocol"); return false; }
            if (!r.parse_string(out.protocol, err)) return false;
            seen |= 1u << 0;
        } else if (key == "loop_b_ok") {
            if ((seen & (1u << 1)) != 0u) { set_err(err, "json: duplicate specular.loop_b_ok"); return false; }
            if (!r.parse_bool(out.loop_b_ok, err)) return false;
            seen |= 1u << 1;
        } else if (key == "distinct_states") {
            if ((seen & (1u << 2)) != 0u) { set_err(err, "json: duplicate specular.distinct_states"); return false; }
            if (!r.parse_i64(out.distinct_states, err)) return false;
            seen |= 1u << 2;
        } else if (key == "loop_a_ok") {
            if ((seen & (1u << 3)) != 0u) { set_err(err, "json: duplicate specular.loop_a_ok"); return false; }
            if (!r.parse_bool(out.loop_a_ok, err)) return false;
            seen |= 1u << 3;
        } else if (key == "trace_actions") {
            if ((seen & (1u << 4)) != 0u) { set_err(err, "json: duplicate specular.trace_actions"); return false; }
            if (!r.parse_string(out.trace_actions, err)) return false;
            seen |= 1u << 4;
        } else if (key == "telos_replay_ok") {
            if ((seen & (1u << 5)) != 0u) { set_err(err, "json: duplicate specular.telos_replay_ok"); return false; }
            if (!r.parse_bool(out.telos_replay_ok, err)) return false;
            seen |= 1u << 5;
        } else {
            set_err(err, "json: unknown field in specular object");
            return false;
        }
    }
    if (seen != 0x3Fu) {
        set_err(err, "json: missing required field in specular object");
        return false;
    }
    return true;
}

bool decode_strength_morphe(morphe::BufferView view, size_t ofs, StrengthSummary& out, std::string* err) {
    uint32_t seen = 0;
    for (auto it = view.begin(ofs); it != view.end(ofs); ++it) {
        const std::string_view key = it->key;
        if (it->value_type != morphe::Type::Int64) {
            set_err(err, "morphe: strength field has wrong type");
            return false;
        }
        if (key == "strong") {
            if ((seen & (1u << 0)) != 0u) { set_err(err, "morphe: duplicate strength.strong"); return false; }
            auto v = view.try_get_i64(ofs, kKeyStrong);
            if (!v) { set_err(err, "morphe: failed reading strength.strong"); return false; }
            out.strong = *v;
            seen |= 1u << 0;
        } else if (key == "partial") {
            if ((seen & (1u << 1)) != 0u) { set_err(err, "morphe: duplicate strength.partial"); return false; }
            auto v = view.try_get_i64(ofs, kKeyPartial);
            if (!v) { set_err(err, "morphe: failed reading strength.partial"); return false; }
            out.partial = *v;
            seen |= 1u << 1;
        } else if (key == "unconstrained") {
            if ((seen & (1u << 2)) != 0u) { set_err(err, "morphe: duplicate strength.unconstrained"); return false; }
            auto v = view.try_get_i64(ofs, kKeyUnconstrained);
            if (!v) { set_err(err, "morphe: failed reading strength.unconstrained"); return false; }
            out.unconstrained = *v;
            seen |= 1u << 2;
        } else if (key == "vacuous") {
            if ((seen & (1u << 3)) != 0u) { set_err(err, "morphe: duplicate strength.vacuous"); return false; }
            auto v = view.try_get_i64(ofs, kKeyVacuous);
            if (!v) { set_err(err, "morphe: failed reading strength.vacuous"); return false; }
            out.vacuous = *v;
            seen |= 1u << 3;
        } else {
            set_err(err, "morphe: unknown field in strength object");
            return false;
        }
    }
    if (seen != 0x0Fu) {
        set_err(err, "morphe: missing required field in strength object");
        return false;
    }
    return true;
}

bool decode_tcb_morphe(morphe::BufferView view, size_t ofs, TcbExternSummary& out, std::string* err) {
    uint32_t seen = 0;
    for (auto it = view.begin(ofs); it != view.end(ofs); ++it) {
        const std::string_view key = it->key;
        if (it->value_type != morphe::Type::Int64) {
            set_err(err, "morphe: tcb_externs field has wrong type");
            return false;
        }
        if (key == "contracted") {
            if ((seen & (1u << 0)) != 0u) { set_err(err, "morphe: duplicate tcb_externs.contracted"); return false; }
            auto v = view.try_get_i64(ofs, kKeyContracted);
            if (!v) { set_err(err, "morphe: failed reading tcb_externs.contracted"); return false; }
            out.contracted = *v;
            seen |= 1u << 0;
        } else if (key == "uncontracted") {
            if ((seen & (1u << 1)) != 0u) { set_err(err, "morphe: duplicate tcb_externs.uncontracted"); return false; }
            auto v = view.try_get_i64(ofs, kKeyUncontracted);
            if (!v) { set_err(err, "morphe: failed reading tcb_externs.uncontracted"); return false; }
            out.uncontracted = *v;
            seen |= 1u << 1;
        } else {
            set_err(err, "morphe: unknown field in tcb_externs object");
            return false;
        }
    }
    if (seen != 0x03u) {
        set_err(err, "morphe: missing required field in tcb_externs object");
        return false;
    }
    return true;
}

bool decode_specular_morphe(morphe::BufferView view, size_t ofs, SpecularVerdict& out, std::string* err) {
    out = SpecularVerdict{};
    out.present = true;
    uint32_t seen = 0;
    for (auto it = view.begin(ofs); it != view.end(ofs); ++it) {
        const std::string_view key = it->key;
        if (key == "protocol") {
            if ((seen & (1u << 0)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid specular.protocol"); return false; }
            auto v = view.try_get_str(ofs, kKeyProtocol);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid specular.protocol string"); return false; }
            out.protocol = std::string(*v);
            seen |= 1u << 0;
        } else if (key == "loop_b_ok") {
            if ((seen & (1u << 1)) != 0u || it->value_type != morphe::Type::Bool) { set_err(err, "morphe: invalid specular.loop_b_ok"); return false; }
            auto v = view.try_get_bool(ofs, kKeyLoopBOk);
            if (!v) { set_err(err, "morphe: failed reading specular.loop_b_ok"); return false; }
            out.loop_b_ok = *v;
            seen |= 1u << 1;
        } else if (key == "distinct_states") {
            if ((seen & (1u << 2)) != 0u || it->value_type != morphe::Type::Int64) { set_err(err, "morphe: invalid specular.distinct_states"); return false; }
            auto v = view.try_get_i64(ofs, kKeyDistinctStates);
            if (!v) { set_err(err, "morphe: failed reading specular.distinct_states"); return false; }
            out.distinct_states = *v;
            seen |= 1u << 2;
        } else if (key == "loop_a_ok") {
            if ((seen & (1u << 3)) != 0u || it->value_type != morphe::Type::Bool) { set_err(err, "morphe: invalid specular.loop_a_ok"); return false; }
            auto v = view.try_get_bool(ofs, kKeyLoopAOk);
            if (!v) { set_err(err, "morphe: failed reading specular.loop_a_ok"); return false; }
            out.loop_a_ok = *v;
            seen |= 1u << 3;
        } else if (key == "trace_actions") {
            if ((seen & (1u << 4)) != 0u || it->value_type != morphe::Type::String) { set_err(err, "morphe: invalid specular.trace_actions"); return false; }
            auto v = view.try_get_str(ofs, kKeyTraceActions);
            if (!v || has_nul(*v)) { set_err(err, "morphe: invalid specular.trace_actions string"); return false; }
            out.trace_actions = std::string(*v);
            seen |= 1u << 4;
        } else if (key == "telos_replay_ok") {
            if ((seen & (1u << 5)) != 0u || it->value_type != morphe::Type::Bool) { set_err(err, "morphe: invalid specular.telos_replay_ok"); return false; }
            auto v = view.try_get_bool(ofs, kKeyTelosReplayOk);
            if (!v) { set_err(err, "morphe: failed reading specular.telos_replay_ok"); return false; }
            out.telos_replay_ok = *v;
            seen |= 1u << 5;
        } else {
            set_err(err, "morphe: unknown field in specular object");
            return false;
        }
    }
    if (seen != 0x3Fu) {
        set_err(err, "morphe: missing required field in specular object");
        return false;
    }
    return true;
}

}  // namespace

Ed25519KeyPair::~Ed25519KeyPair() {
    OPENSSL_cleanse(private_key.data(), private_key.size());
    if (!private_key_hex.empty()) {
        OPENSSL_cleanse(private_key_hex.data(), private_key_hex.size());
    }
    if (!private_key_pem.empty()) {
        OPENSSL_cleanse(private_key_pem.data(), private_key_pem.size());
    }
}

std::string_view tier_to_string(ProofTier tier) noexcept {
    switch (tier) {
        case ProofTier::VerifiedSafe: return "verified_safe";
        case ProofTier::ProvenPolicy: return "proven_policy";
        case ProofTier::ProvenKernel: return "proven_kernel";
        case ProofTier::Invalid: break;
    }
    return "";
}

std::optional<ProofTier> tier_from_string(std::string_view s) noexcept {
    if (s == "verified_safe") return ProofTier::VerifiedSafe;
    if (s == "proven_policy") return ProofTier::ProvenPolicy;
    if (s == "proven_kernel") return ProofTier::ProvenKernel;
    return std::nullopt;
}

std::optional<TrustedKey> TrustedKey::from_raw(
    std::string key_id,
    std::span<const uint8_t> pubkey_32) {
    if (key_id.empty() || has_nul(key_id) || pubkey_32.size() != 32u) {
        return std::nullopt;
    }
    TrustedKey tk;
    tk.key_id = std::move(key_id);
    std::memcpy(tk.public_key.data(), pubkey_32.data(), 32u);
    tk.has_public_key = true;
    return tk;
}

std::optional<TrustedKey> TrustedKey::from_hex(
    std::string key_id,
    std::string_view pubkey_hex) {
    if (key_id.empty() || has_nul(key_id) || pubkey_hex.size() != 64u) {
        return std::nullopt;
    }
    std::array<uint8_t, 32> raw{};
    if (!decode_any_hex(pubkey_hex, raw.data(), raw.size())) {
        return std::nullopt;
    }
    return from_raw(std::move(key_id), raw);
}

std::optional<TrustedKey> TrustedKey::from_pem(
    std::string key_id,
    std::string_view pubkey_pem) {
    if (key_id.empty() || has_nul(key_id) ||
        pubkey_pem.empty() || pubkey_pem.size() > kMaxPemBytes || has_nul(pubkey_pem)) {
        return std::nullopt;
    }
    UniqueBio bio(BIO_new_mem_buf(pubkey_pem.data(), static_cast<int>(pubkey_pem.size())));
    if (!bio) {
        ERR_clear_error();
        return std::nullopt;
    }
    UniqueEvpPkey pkey(
        PEM_read_bio_PUBKEY(bio.get(), nullptr, &reject_pem_password_cb, nullptr));
    if (!pkey || EVP_PKEY_is_a(pkey.get(), "ED25519") != 1) {
        ERR_clear_error();
        return std::nullopt;
    }
    std::array<uint8_t, 32> raw{};
    size_t len = raw.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), raw.data(), &len) != 1 || len != 32u) {
        ERR_clear_error();
        return std::nullopt;
    }
    return from_raw(std::move(key_id), raw);
}

std::string sha256_hex(std::span<const uint8_t> data) {
    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    UniqueEvpMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx ||
        EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        (!data.empty() && EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1) ||
        EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1 ||
        dlen != 32u) {
        ERR_clear_error();
        return {};
    }
    return to_lower_hex(digest);
}

std::optional<std::string> sha256_file_hex(
    const std::filesystem::path& path,
    std::string* err) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd.valid()) {
        set_err(err, "failed to open file for SHA-256");
        return std::nullopt;
    }
    return sha256_fd_hex(fd.get(), kMaxArtifactBytes, err);
}

morphe::Buffer encode_morphe(const ProofCert& cert) {
    morphe::Buffer buf(1024);
    buf.init_object();
    buf.set_str(0, kKeySchema, cert.schema);
    buf.set_str(0, kKeyTier, tier_to_string(cert.tier));
    buf.set_str(0, kKeyModuleOrBundle, cert.module_or_bundle);
    buf.set_str(0, kKeyArtifactSha256, cert.artifact_sha256);
    buf.set_str(0, kKeyAstSha256, cert.ast_sha256);
    buf.set_str(0, kKeySmt2BundleSha256, cert.smt2_bundle_sha256);

    const size_t solvers_ofs = buf.set_arr(0, kKeySolvers);
    for (const auto& s : cert.solvers) {
        buf.arr_append_str(solvers_ofs, s);
    }

    buf.set_i64(0, kKeyVcsPassed, cert.vcs_passed);
    buf.set_i64(0, kKeyVcsFailed, cert.vcs_failed);

    const size_t strength_ofs = buf.set_obj(0, kKeyStrength);
    buf.set_i64(strength_ofs, kKeyStrong, cert.strength.strong);
    buf.set_i64(strength_ofs, kKeyPartial, cert.strength.partial);
    buf.set_i64(strength_ofs, kKeyUnconstrained, cert.strength.unconstrained);
    buf.set_i64(strength_ofs, kKeyVacuous, cert.strength.vacuous);

    const size_t tcb_ofs = buf.set_obj(0, kKeyTcbExterns);
    buf.set_i64(tcb_ofs, kKeyContracted, cert.tcb_externs.contracted);
    buf.set_i64(tcb_ofs, kKeyUncontracted, cert.tcb_externs.uncontracted);

    if (cert.specular.present) {
        const size_t spec_ofs = buf.set_obj(0, kKeySpecular);
        buf.set_str(spec_ofs, kKeyProtocol, cert.specular.protocol);
        buf.set_bool(spec_ofs, kKeyLoopBOk, cert.specular.loop_b_ok);
        buf.set_i64(spec_ofs, kKeyDistinctStates, cert.specular.distinct_states);
        buf.set_bool(spec_ofs, kKeyLoopAOk, cert.specular.loop_a_ok);
        buf.set_str(spec_ofs, kKeyTraceActions, cert.specular.trace_actions);
        buf.set_bool(spec_ofs, kKeyTelosReplayOk, cert.specular.telos_replay_ok);
    }

    buf.set_str(0, kKeyIssuerKeyId, cert.issuer_key_id);
    buf.set_i64(0, kKeyIssuedAtUs, cert.issued_at_us);
    buf.set_str(0, kKeySignatureEd25519, cert.signature_ed25519);
    return buf;
}

std::optional<ProofCert> decode_morphe(morphe::BufferView view, std::string* err) {
    if (!is_valid_object_view(view)) {
        set_err(err, "morphe: invalid ProofCert root object");
        return std::nullopt;
    }

    ProofCert cert;
    uint32_t seen_required = 0;
    bool seen_specular = false;

    for (auto it = view.begin(0); it != view.end(0); ++it) {
        const std::string_view key = it->key;
        if (key == "schema") {
            if ((seen_required & (1u << 0)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid schema field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeySchema);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading schema string"); return std::nullopt; }
            cert.schema = std::string(*v);
            seen_required |= 1u << 0;
        } else if (key == "tier") {
            if ((seen_required & (1u << 1)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid tier field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeyTier);
            if (!v) { set_err(err, "morphe: failed reading tier string"); return std::nullopt; }
            auto t = tier_from_string(*v);
            if (!t) {
                set_err(err, "morphe: unknown ProofTier value");
                return std::nullopt;
            }
            cert.tier = *t;
            seen_required |= 1u << 1;
        } else if (key == "module_or_bundle") {
            if ((seen_required & (1u << 2)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid module_or_bundle field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeyModuleOrBundle);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading module_or_bundle string"); return std::nullopt; }
            cert.module_or_bundle = std::string(*v);
            seen_required |= 1u << 2;
        } else if (key == "artifact_sha256") {
            if ((seen_required & (1u << 3)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid artifact_sha256 field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeyArtifactSha256);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading artifact_sha256 string"); return std::nullopt; }
            cert.artifact_sha256 = std::string(*v);
            seen_required |= 1u << 3;
        } else if (key == "ast_sha256") {
            if ((seen_required & (1u << 4)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid ast_sha256 field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeyAstSha256);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading ast_sha256 string"); return std::nullopt; }
            cert.ast_sha256 = std::string(*v);
            seen_required |= 1u << 4;
        } else if (key == "smt2_bundle_sha256") {
            if ((seen_required & (1u << 5)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid smt2_bundle_sha256 field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeySmt2BundleSha256);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading smt2_bundle_sha256 string"); return std::nullopt; }
            cert.smt2_bundle_sha256 = std::string(*v);
            seen_required |= 1u << 5;
        } else if (key == "solvers") {
            if ((seen_required & (1u << 6)) != 0u || it->value_type != morphe::Type::Array) {
                set_err(err, "morphe: invalid solvers field");
                return std::nullopt;
            }
            auto arr_ofs = view.try_get_arr(0, kKeySolvers);
            if (!arr_ofs) { set_err(err, "morphe: failed reading solvers array"); return std::nullopt; }
            const uint32_t n = view.arr_size(*arr_ofs);
            if (n > kMaxSolvers) {
                set_err(err, "morphe: solvers array exceeds maximum size");
                return std::nullopt;
            }
            cert.solvers.clear();
            cert.solvers.reserve(n);
            for (uint32_t i = 0; i < n; ++i) {
                auto s = view.arr_try_get_str(*arr_ofs, i);
                if (!s || has_nul(*s)) {
                    set_err(err, "morphe: non-string solver entry");
                    return std::nullopt;
                }
                cert.solvers.emplace_back(*s);
            }
            seen_required |= 1u << 6;
        } else if (key == "vcs_passed") {
            if ((seen_required & (1u << 7)) != 0u || it->value_type != morphe::Type::Int64) {
                set_err(err, "morphe: invalid vcs_passed field");
                return std::nullopt;
            }
            auto v = view.try_get_i64(0, kKeyVcsPassed);
            if (!v) { set_err(err, "morphe: failed reading vcs_passed i64"); return std::nullopt; }
            cert.vcs_passed = *v;
            seen_required |= 1u << 7;
        } else if (key == "vcs_failed") {
            if ((seen_required & (1u << 8)) != 0u || it->value_type != morphe::Type::Int64) {
                set_err(err, "morphe: invalid vcs_failed field");
                return std::nullopt;
            }
            auto v = view.try_get_i64(0, kKeyVcsFailed);
            if (!v) { set_err(err, "morphe: failed reading vcs_failed i64"); return std::nullopt; }
            cert.vcs_failed = *v;
            seen_required |= 1u << 8;
        } else if (key == "strength") {
            if ((seen_required & (1u << 9)) != 0u || it->value_type != morphe::Type::Object) {
                set_err(err, "morphe: invalid strength field");
                return std::nullopt;
            }
            auto sub_ofs = view.try_get_obj(0, kKeyStrength);
            if (!sub_ofs) { set_err(err, "morphe: failed reading strength object"); return std::nullopt; }
            if (!decode_strength_morphe(view, *sub_ofs, cert.strength, err)) {
                return std::nullopt;
            }
            seen_required |= 1u << 9;
        } else if (key == "tcb_externs") {
            if ((seen_required & (1u << 10)) != 0u || it->value_type != morphe::Type::Object) {
                set_err(err, "morphe: invalid tcb_externs field");
                return std::nullopt;
            }
            auto sub_ofs = view.try_get_obj(0, kKeyTcbExterns);
            if (!sub_ofs) { set_err(err, "morphe: failed reading tcb_externs object"); return std::nullopt; }
            if (!decode_tcb_morphe(view, *sub_ofs, cert.tcb_externs, err)) {
                return std::nullopt;
            }
            seen_required |= 1u << 10;
        } else if (key == "specular") {
            if (seen_specular) {
                set_err(err, "morphe: duplicate specular field");
                return std::nullopt;
            }
            seen_specular = true;
            if (it->value_type == morphe::Type::Null) {
                cert.specular = SpecularVerdict{};
            } else if (it->value_type == morphe::Type::Object) {
                auto sub_ofs = view.try_get_obj(0, kKeySpecular);
                if (!sub_ofs) { set_err(err, "morphe: failed reading specular object"); return std::nullopt; }
                if (!decode_specular_morphe(view, *sub_ofs, cert.specular, err)) {
                    return std::nullopt;
                }
            } else {
                set_err(err, "morphe: invalid specular field type");
                return std::nullopt;
            }
        } else if (key == "issuer_key_id") {
            if ((seen_required & (1u << 11)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid issuer_key_id field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeyIssuerKeyId);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading issuer_key_id string"); return std::nullopt; }
            cert.issuer_key_id = std::string(*v);
            seen_required |= 1u << 11;
        } else if (key == "issued_at_us") {
            if ((seen_required & (1u << 12)) != 0u || it->value_type != morphe::Type::Int64) {
                set_err(err, "morphe: invalid issued_at_us field");
                return std::nullopt;
            }
            auto v = view.try_get_i64(0, kKeyIssuedAtUs);
            if (!v) { set_err(err, "morphe: failed reading issued_at_us i64"); return std::nullopt; }
            cert.issued_at_us = *v;
            seen_required |= 1u << 12;
        } else if (key == "signature_ed25519") {
            if ((seen_required & (1u << 13)) != 0u || it->value_type != morphe::Type::String) {
                set_err(err, "morphe: invalid signature_ed25519 field");
                return std::nullopt;
            }
            auto v = view.try_get_str(0, kKeySignatureEd25519);
            if (!v || has_nul(*v)) { set_err(err, "morphe: failed reading signature_ed25519 string"); return std::nullopt; }
            cert.signature_ed25519 = std::string(*v);
            seen_required |= 1u << 13;
        } else {
            set_err(err, "morphe: unknown field in ProofCert root object");
            return std::nullopt;
        }
    }

    if (seen_required != ((1u << 14) - 1u)) {
        set_err(err, "morphe: missing required field in ProofCert");
        return std::nullopt;
    }
    return cert;
}

std::string to_json(const ProofCert& cert) {
    std::string out;
    out.reserve(1024);
    out.append("{\"schema\":");
    append_json_escaped(out, cert.schema);
    out.append(",\"tier\":");
    append_json_escaped(out, tier_to_string(cert.tier));
    out.append(",\"module_or_bundle\":");
    append_json_escaped(out, cert.module_or_bundle);
    out.append(",\"artifact_sha256\":");
    append_json_escaped(out, cert.artifact_sha256);
    out.append(",\"ast_sha256\":");
    append_json_escaped(out, cert.ast_sha256);
    out.append(",\"smt2_bundle_sha256\":");
    append_json_escaped(out, cert.smt2_bundle_sha256);
    out.append(",\"solvers\":[");
    for (size_t i = 0; i < cert.solvers.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_escaped(out, cert.solvers[i]);
    }
    out.append("],\"vcs_passed\":");
    out.append(std::to_string(cert.vcs_passed));
    out.append(",\"vcs_failed\":");
    out.append(std::to_string(cert.vcs_failed));
    out.append(",\"strength\":{\"strong\":");
    out.append(std::to_string(cert.strength.strong));
    out.append(",\"partial\":");
    out.append(std::to_string(cert.strength.partial));
    out.append(",\"unconstrained\":");
    out.append(std::to_string(cert.strength.unconstrained));
    out.append(",\"vacuous\":");
    out.append(std::to_string(cert.strength.vacuous));
    out.append("},\"tcb_externs\":{\"contracted\":");
    out.append(std::to_string(cert.tcb_externs.contracted));
    out.append(",\"uncontracted\":");
    out.append(std::to_string(cert.tcb_externs.uncontracted));
    out.push_back('}');
    if (cert.specular.present) {
        out.append(",\"specular\":{\"protocol\":");
        append_json_escaped(out, cert.specular.protocol);
        out.append(",\"loop_b_ok\":");
        out.append(cert.specular.loop_b_ok ? "true" : "false");
        out.append(",\"distinct_states\":");
        out.append(std::to_string(cert.specular.distinct_states));
        out.append(",\"loop_a_ok\":");
        out.append(cert.specular.loop_a_ok ? "true" : "false");
        out.append(",\"trace_actions\":");
        append_json_escaped(out, cert.specular.trace_actions);
        out.append(",\"telos_replay_ok\":");
        out.append(cert.specular.telos_replay_ok ? "true" : "false");
        out.push_back('}');
    }
    out.append(",\"issuer_key_id\":");
    append_json_escaped(out, cert.issuer_key_id);
    out.append(",\"issued_at_us\":");
    out.append(std::to_string(cert.issued_at_us));
    out.append(",\"signature_ed25519\":");
    append_json_escaped(out, cert.signature_ed25519);
    out.push_back('}');
    return out;
}

std::optional<ProofCert> from_json(std::string_view json_text, std::string* err) {
    StrictJsonReader r(json_text);
    if (!r.validate_input(err)) {
        return std::nullopt;
    }
    if (!r.consume('{')) {
        set_err(err, "json: expected '{' at root of ProofCert");
        return std::nullopt;
    }

    ProofCert cert;
    uint32_t seen_required = 0;
    bool seen_specular = false;
    bool first = true;

    while (true) {
        r.skip_ws();
        if (r.peek() == '}') {
            r.consume('}');
            break;
        }
        if (!first && !r.consume(',')) {
            set_err(err, "json: expected ',' in ProofCert object");
            return std::nullopt;
        }
        first = false;
        std::string key;
        if (!r.parse_string(key, err) || !r.consume(':')) {
            set_err(err, "json: invalid key in ProofCert object");
            return std::nullopt;
        }

        if (key == "schema") {
            if ((seen_required & (1u << 0)) != 0u) { set_err(err, "json: duplicate schema"); return std::nullopt; }
            if (!r.parse_string(cert.schema, err)) return std::nullopt;
            seen_required |= 1u << 0;
        } else if (key == "tier") {
            if ((seen_required & (1u << 1)) != 0u) { set_err(err, "json: duplicate tier"); return std::nullopt; }
            std::string ts;
            if (!r.parse_string(ts, err)) return std::nullopt;
            auto t = tier_from_string(ts);
            if (!t) {
                set_err(err, "json: unknown tier value");
                return std::nullopt;
            }
            cert.tier = *t;
            seen_required |= 1u << 1;
        } else if (key == "module_or_bundle") {
            if ((seen_required & (1u << 2)) != 0u) { set_err(err, "json: duplicate module_or_bundle"); return std::nullopt; }
            if (!r.parse_string(cert.module_or_bundle, err)) return std::nullopt;
            seen_required |= 1u << 2;
        } else if (key == "artifact_sha256") {
            if ((seen_required & (1u << 3)) != 0u) { set_err(err, "json: duplicate artifact_sha256"); return std::nullopt; }
            if (!r.parse_string(cert.artifact_sha256, err)) return std::nullopt;
            seen_required |= 1u << 3;
        } else if (key == "ast_sha256") {
            if ((seen_required & (1u << 4)) != 0u) { set_err(err, "json: duplicate ast_sha256"); return std::nullopt; }
            if (!r.parse_string(cert.ast_sha256, err)) return std::nullopt;
            seen_required |= 1u << 4;
        } else if (key == "smt2_bundle_sha256") {
            if ((seen_required & (1u << 5)) != 0u) { set_err(err, "json: duplicate smt2_bundle_sha256"); return std::nullopt; }
            if (!r.parse_string(cert.smt2_bundle_sha256, err)) return std::nullopt;
            seen_required |= 1u << 5;
        } else if (key == "solvers") {
            if ((seen_required & (1u << 6)) != 0u) { set_err(err, "json: duplicate solvers"); return std::nullopt; }
            if (!r.consume('[')) {
                set_err(err, "json: expected '[' for solvers");
                return std::nullopt;
            }
            cert.solvers.clear();
            bool arr_first = true;
            while (true) {
                r.skip_ws();
                if (r.peek() == ']') {
                    r.consume(']');
                    break;
                }
                if (!arr_first && !r.consume(',')) {
                    set_err(err, "json: expected ',' in solvers array");
                    return std::nullopt;
                }
                arr_first = false;
                if (cert.solvers.size() >= kMaxSolvers) {
                    set_err(err, "json: solvers array exceeds maximum size");
                    return std::nullopt;
                }
                std::string s;
                if (!r.parse_string(s, err)) return std::nullopt;
                cert.solvers.push_back(std::move(s));
            }
            seen_required |= 1u << 6;
        } else if (key == "vcs_passed") {
            if ((seen_required & (1u << 7)) != 0u) { set_err(err, "json: duplicate vcs_passed"); return std::nullopt; }
            if (!r.parse_i64(cert.vcs_passed, err)) return std::nullopt;
            seen_required |= 1u << 7;
        } else if (key == "vcs_failed") {
            if ((seen_required & (1u << 8)) != 0u) { set_err(err, "json: duplicate vcs_failed"); return std::nullopt; }
            if (!r.parse_i64(cert.vcs_failed, err)) return std::nullopt;
            seen_required |= 1u << 8;
        } else if (key == "strength") {
            if ((seen_required & (1u << 9)) != 0u) { set_err(err, "json: duplicate strength"); return std::nullopt; }
            if (!parse_strength_json(r, cert.strength, err)) return std::nullopt;
            seen_required |= 1u << 9;
        } else if (key == "tcb_externs") {
            if ((seen_required & (1u << 10)) != 0u) { set_err(err, "json: duplicate tcb_externs"); return std::nullopt; }
            if (!parse_tcb_json(r, cert.tcb_externs, err)) return std::nullopt;
            seen_required |= 1u << 10;
        } else if (key == "specular") {
            if (seen_specular) { set_err(err, "json: duplicate specular"); return std::nullopt; }
            seen_specular = true;
            if (!parse_specular_json(r, cert.specular, err)) return std::nullopt;
        } else if (key == "issuer_key_id") {
            if ((seen_required & (1u << 11)) != 0u) { set_err(err, "json: duplicate issuer_key_id"); return std::nullopt; }
            if (!r.parse_string(cert.issuer_key_id, err)) return std::nullopt;
            seen_required |= 1u << 11;
        } else if (key == "issued_at_us") {
            if ((seen_required & (1u << 12)) != 0u) { set_err(err, "json: duplicate issued_at_us"); return std::nullopt; }
            if (!r.parse_i64(cert.issued_at_us, err)) return std::nullopt;
            seen_required |= 1u << 12;
        } else if (key == "signature_ed25519") {
            if ((seen_required & (1u << 13)) != 0u) { set_err(err, "json: duplicate signature_ed25519"); return std::nullopt; }
            if (!r.parse_string(cert.signature_ed25519, err)) return std::nullopt;
            seen_required |= 1u << 13;
        } else {
            set_err(err, "json: unknown field in ProofCert");
            return std::nullopt;
        }
    }

    if (!r.finish(err)) {
        return std::nullopt;
    }
    if (seen_required != ((1u << 14) - 1u)) {
        set_err(err, "json: missing required field in ProofCert");
        return std::nullopt;
    }
    return cert;
}

std::optional<ProofCert> decode_auto(std::span<const uint8_t> bytes, std::string* err) {
    if (bytes.empty() || bytes.size() > kMaxCodecBytes) {
        set_err(err, "proofcert: empty or oversized certificate bytes");
        return std::nullopt;
    }
    size_t i = 0;
    while (i < bytes.size() &&
           (bytes[i] == ' ' || bytes[i] == '\t' || bytes[i] == '\r' || bytes[i] == '\n')) {
        ++i;
    }
    if (i < bytes.size() && bytes[i] == '{') {
        return from_json(
            std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()),
            err);
    }
    return decode_morphe(morphe::BufferView(bytes.data(), bytes.size()), err);
}

std::optional<Ed25519KeyPair> generate_ed25519_keypair(std::string* err) {
    UniqueEvpPkeyCtx kctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    if (!kctx || EVP_PKEY_keygen_init(kctx.get()) != 1) {
        ERR_clear_error();
        set_err(err, "EVP_PKEY_keygen_init failed");
        return std::nullopt;
    }
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_keygen(kctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
        ERR_clear_error();
        set_err(err, "EVP_PKEY_keygen failed");
        return std::nullopt;
    }
    UniqueEvpPkey pkey(raw_pkey);

    Ed25519KeyPair kp;
    size_t pub_len = kp.public_key.size();
    size_t priv_len = kp.private_key.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), kp.public_key.data(), &pub_len) != 1 ||
        pub_len != 32u ||
        EVP_PKEY_get_raw_private_key(pkey.get(), kp.private_key.data(), &priv_len) != 1 ||
        priv_len != 32u) {
        ERR_clear_error();
        set_err(err, "failed extracting raw Ed25519 keys");
        return std::nullopt;
    }
    kp.public_key_hex = to_lower_hex(kp.public_key);
    kp.private_key_hex = to_lower_hex(kp.private_key);

    UniqueBio pub_bio(BIO_new(BIO_s_mem()));
    UniqueSecretBio priv_bio(BIO_new(BIO_s_mem()));
    if (!pub_bio || !priv_bio ||
        PEM_write_bio_PUBKEY(pub_bio.get(), pkey.get()) != 1 ||
        PEM_write_bio_PrivateKey(priv_bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        ERR_clear_error();
        set_err(err, "failed encoding Ed25519 keys to PEM");
        return std::nullopt;
    }

    char* pub_ptr = nullptr;
    const long pub_sz = BIO_get_mem_data(pub_bio.get(), &pub_ptr);
    char* priv_ptr = nullptr;
    const long priv_sz = BIO_get_mem_data(priv_bio.get(), &priv_ptr);
    if (pub_ptr == nullptr || pub_sz <= 0 || priv_ptr == nullptr || priv_sz <= 0) {
        ERR_clear_error();
        set_err(err, "BIO_get_mem_data failed");
        return std::nullopt;
    }
    kp.public_key_pem.assign(pub_ptr, static_cast<size_t>(pub_sz));
    kp.private_key_pem.assign(priv_ptr, static_cast<size_t>(priv_sz));
    return kp;
}

std::optional<std::array<uint8_t, 32>> canonical_signing_digest(
    const ProofCert& cert,
    std::string* err) {
    const std::string_view tier_sv = tier_to_string(cert.tier);
    if (tier_sv.empty()) {
        set_err(err, "proofcert: invalid ProofTier for signing digest");
        return std::nullopt;
    }
    if (!cert_strings_free_of_nul(cert)) {
        set_err(err, "proofcert: NUL byte in field rejected");
        return std::nullopt;
    }

    std::vector<uint8_t> payload;
    payload.reserve(512);
    payload.insert(payload.end(),
                   reinterpret_cast<const uint8_t*>(kProofCertDomain),
                   reinterpret_cast<const uint8_t*>(kProofCertDomain) + sizeof(kProofCertDomain));
    append_len_prefixed(payload, cert.schema);
    append_len_prefixed(payload, tier_sv);
    append_len_prefixed(payload, cert.module_or_bundle);
    append_len_prefixed(payload, cert.artifact_sha256);
    append_len_prefixed(payload, cert.ast_sha256);
    append_len_prefixed(payload, cert.smt2_bundle_sha256);
    append_u64_le(payload, static_cast<uint64_t>(cert.solvers.size()));
    for (const auto& s : cert.solvers) {
        append_len_prefixed(payload, s);
    }
    append_i64_le(payload, cert.vcs_passed);
    append_i64_le(payload, cert.vcs_failed);
    append_i64_le(payload, cert.strength.strong);
    append_i64_le(payload, cert.strength.partial);
    append_i64_le(payload, cert.strength.unconstrained);
    append_i64_le(payload, cert.strength.vacuous);
    append_i64_le(payload, cert.tcb_externs.contracted);
    append_i64_le(payload, cert.tcb_externs.uncontracted);
    append_u8(payload, cert.specular.present ? 1u : 0u);
    if (cert.specular.present) {
        append_len_prefixed(payload, cert.specular.protocol);
        append_u8(payload, cert.specular.loop_b_ok ? 1u : 0u);
        append_i64_le(payload, cert.specular.distinct_states);
        append_u8(payload, cert.specular.loop_a_ok ? 1u : 0u);
        append_len_prefixed(payload, cert.specular.trace_actions);
        append_u8(payload, cert.specular.telos_replay_ok ? 1u : 0u);
    }
    append_len_prefixed(payload, cert.issuer_key_id);
    append_i64_le(payload, cert.issued_at_us);

    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    UniqueEvpMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx ||
        EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), payload.data(), payload.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1 ||
        dlen != 32u) {
        ERR_clear_error();
        set_err(err, "EVP_sha256 failed computing canonical signing digest");
        return std::nullopt;
    }
    return digest;
}

bool sign_proofcert(
    ProofCert& cert,
    std::string_view pem_or_raw_privkey,
    std::string* err) {
    if (cert.schema.empty()) {
        cert.schema = std::string(kProofCertSchema);
    }
    if (cert.schema != kProofCertSchema) {
        set_err(err, "proofcert: unsupported schema for signing");
        return false;
    }
    auto digest = canonical_signing_digest(cert, err);
    if (!digest) return false;

    UniqueEvpPkey pkey = load_ed25519_private_key(pem_or_raw_privkey, err);
    if (!pkey) return false;

    UniqueEvpMdCtx mctx(EVP_MD_CTX_new());
    if (!mctx || EVP_DigestSignInit(mctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        ERR_clear_error();
        set_err(err, "EVP_DigestSignInit failed");
        return false;
    }

    std::array<uint8_t, 64> sig{};
    size_t sig_len = sig.size();
    if (EVP_DigestSign(mctx.get(), sig.data(), &sig_len, digest->data(), digest->size()) != 1 ||
        sig_len != 64u) {
        ERR_clear_error();
        set_err(err, "EVP_DigestSign failed");
        return false;
    }
    cert.signature_ed25519 = to_lower_hex(sig);
    return true;
}

bool verify_proofcert(
    const ProofCert& cert,
    std::span<const TrustedKey> trust_roots,
    ProofTier min_tier,
    std::string* err) {
    VerifyOptions opts;
    opts.min_tier = min_tier;
    return verify_proofcert(cert, trust_roots, opts, err);
}

bool verify_proofcert(
    const ProofCert& cert,
    std::span<const TrustedKey> trust_roots,
    const VerifyOptions& opts,
    std::string* err) {
    // 1. Structural, schema, hex, and hash checks.
    bool structural_ok =
        (cert.schema == kProofCertSchema) &&
        !cert.module_or_bundle.empty() &&
        !cert.issuer_key_id.empty() &&
        cert.issued_at_us >= 0 &&
        cert.tcb_externs.contracted >= 0 &&
        cert_strings_free_of_nul(cert);

    bool hashes_valid =
        is_lower_hex(cert.artifact_sha256, 64u) &&
        is_lower_hex(cert.ast_sha256, 64u) &&
        is_lower_hex(cert.smt2_bundle_sha256, 64u);

    int32_t hash_ok = 0;
    if (hashes_valid) {
        if (opts.expected_artifact_sha256.empty()) {
            hash_ok = 1;
        } else if (is_lower_hex(opts.expected_artifact_sha256, 64u) &&
                   CRYPTO_memcmp(cert.artifact_sha256.data(),
                                 opts.expected_artifact_sha256.data(), 64u) == 0) {
            hash_ok = 1;
        }
    }

    // 2. Cryptographic Ed25519 signature verification against pinned trust roots.
    int32_t sig_ok = 0;
    if (structural_ok && !trust_roots.empty()) {
        std::array<uint8_t, 64> sig_bytes{};
        if (decode_lower_hex(cert.signature_ed25519, sig_bytes.data(), sig_bytes.size())) {
            const TrustedKey* matched = nullptr;
            bool ambiguous_root = false;
            for (const auto& tk : trust_roots) {
                if (tk.has_public_key && tk.key_id == cert.issuer_key_id) {
                    if (matched == nullptr) {
                        matched = &tk;
                    } else if (CRYPTO_memcmp(matched->public_key.data(),
                                             tk.public_key.data(), 32u) != 0) {
                        ambiguous_root = true;
                        break;
                    }
                }
            }
            if (matched != nullptr && !ambiguous_root) {
                std::string digest_err;
                auto digest = canonical_signing_digest(cert, &digest_err);
                if (digest) {
                    UniqueEvpPkey pkey(EVP_PKEY_new_raw_public_key(
                        EVP_PKEY_ED25519, nullptr, matched->public_key.data(),
                        matched->public_key.size()));
                    UniqueEvpMdCtx mctx(EVP_MD_CTX_new());
                    if (pkey && mctx &&
                        EVP_DigestVerifyInit(mctx.get(), nullptr, nullptr, nullptr, pkey.get()) == 1 &&
                        EVP_DigestVerify(mctx.get(), sig_bytes.data(), sig_bytes.size(),
                                         digest->data(), digest->size()) == 1) {
                        sig_ok = 1;
                    } else {
                        ERR_clear_error();
                    }
                }
            }
        }
    }

    // 3. Independent solver-family deduplication.
    int32_t solver_count = 0;
    bool solvers_valid = !cert.solvers.empty() && cert.solvers.size() <= kMaxSolvers;
    std::set<std::string> families;
    if (solvers_valid) {
        for (const auto& s : cert.solvers) {
            auto fam = extract_solver_family(s);
            if (!fam) {
                solvers_valid = false;
                break;
            }
            families.insert(std::move(*fam));
        }
    }
    if (solvers_valid) {
        solver_count = static_cast<int32_t>(
            std::min<size_t>(families.size(), static_cast<size_t>(std::numeric_limits<int32_t>::max())));
    }

    // 4. Specular verdict check (enforced when caller requires it OR when cert includes specular).
    const int32_t requires_specular = (opts.require_specular || cert.specular.present) ? 1 : 0;
    const int32_t specular_ok =
        (cert.specular.present &&
         !cert.specular.protocol.empty() &&
         cert.specular.loop_b_ok &&
         cert.specular.loop_a_ok &&
         cert.specular.telos_replay_ok &&
         cert.specular.distinct_states > 0 &&
         !cert.specular.trace_actions.empty())
            ? 1
            : 0;

    // 5. Final admission decision delegated directly to @proven_kernel dendron_proofcert_admit.
    const int32_t admit = call_proofcert_admit(
        static_cast<int32_t>(cert.tier),
        static_cast<int32_t>(opts.min_tier),
        cert.vcs_passed,
        cert.vcs_failed,
        cert.strength.strong,
        cert.strength.partial,
        cert.strength.unconstrained,
        cert.strength.vacuous,
        cert.tcb_externs.uncontracted,
        solver_count,
        requires_specular,
        specular_ok,
        sig_ok,
        hash_ok);

    if (admit != 1) {
        if (!structural_ok) {
            set_err(err, "proofcert: structural or schema validation failed");
        } else if (sig_ok != 1) {
            set_err(err, "proofcert: Ed25519 signature verification failed");
        } else if (hash_ok != 1) {
            set_err(err, "proofcert: artifact or digest SHA-256 mismatch");
        } else if (static_cast<int32_t>(cert.tier) < static_cast<int32_t>(opts.min_tier)) {
            set_err(err, "proofcert: certificate tier below required minimum");
        } else if (requires_specular == 1 && specular_ok != 1) {
            set_err(err, "proofcert: Specular protocol verdict missing or failed");
        } else {
            set_err(err, "proofcert: rejected by dendron_proofcert_admit kernel");
        }
        return false;
    }
    return true;
}

bool ProofCertLoader::verify_and_open_library(
    const std::filesystem::path& so_path,
    const std::filesystem::path& cert_path,
    std::span<const TrustedKey> trust_roots,
    ProofTier min_tier,
    void** out_handle,
    std::string* err,
    bool require_specular) {
    if (out_handle == nullptr) {
        set_err(err, "proofcert loader: out_handle is null");
        return false;
    }
    *out_handle = nullptr;

    UniqueFd so_fd(::open(so_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!so_fd.valid()) {
        set_err(err, "proofcert loader: failed to open shared library");
        return false;
    }

    auto computed_sha = sha256_fd_hex(so_fd.get(), kMaxArtifactBytes, err);
    if (!computed_sha) {
        return false;
    }

    auto cert_bytes = read_regular_file_bounded(cert_path, kMaxCodecBytes, err);
    if (!cert_bytes) {
        return false;
    }

    auto cert = decode_auto(*cert_bytes, err);
    if (!cert) {
        return false;
    }

    VerifyOptions opts;
    opts.min_tier = min_tier;
    opts.require_specular = require_specular;
    opts.expected_artifact_sha256 = *computed_sha;

    if (!verify_proofcert(*cert, trust_roots, opts, err)) {
        return false;
    }

    // Verified! Load directly from the already-opened, already-hashed fd via /proc/self/fd/<N>
    // to eliminate TOCTOU between SHA-256 verification and dlopen().
    const std::string fd_path = "/proc/self/fd/" + std::to_string(so_fd.get());
    ::dlerror();
    void* handle = ::dlopen(fd_path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char* dlerr = ::dlerror();
        set_err(err, dlerr != nullptr ? dlerr : "proofcert loader: dlopen failed");
        return false;
    }

    *out_handle = handle;
    return true;
}

bool ProofCertLoader::verify_static_archive(
    const std::filesystem::path& archive_path,
    const std::filesystem::path& cert_path,
    std::span<const TrustedKey> trust_roots,
    ProofTier min_tier,
    std::string* err,
    bool require_specular) {
    UniqueFd ar_fd(::open(archive_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!ar_fd.valid()) {
        set_err(err, "proofcert loader: failed to open static archive");
        return false;
    }
    auto computed_sha = sha256_fd_hex(ar_fd.get(), kMaxArtifactBytes, err);
    if (!computed_sha) {
        return false;
    }
    auto cert_bytes = read_regular_file_bounded(cert_path, kMaxCodecBytes, err);
    if (!cert_bytes) {
        return false;
    }
    auto cert = decode_auto(*cert_bytes, err);
    if (!cert) {
        return false;
    }
    VerifyOptions opts;
    opts.min_tier = min_tier;
    opts.require_specular = require_specular;
    opts.expected_artifact_sha256 = *computed_sha;
    return verify_proofcert(*cert, trust_roots, opts, err);
}

bool ProofCertLoader::verify_policy_bundle(
    std::span<const uint8_t> bundle_bytes,
    std::span<const uint8_t> cert_bytes,
    std::span<const TrustedKey> trust_roots,
    ProofTier min_tier,
    std::string* err,
    bool require_specular) {
    if (bundle_bytes.empty()) {
        set_err(err, "proofcert loader: policy bundle is empty");
        return false;
    }
    if (bundle_bytes.size() > kMaxArtifactBytes) {
        set_err(err, "proofcert loader: policy bundle exceeds size limit");
        return false;
    }
    const std::string computed_sha = sha256_hex(bundle_bytes);
    if (computed_sha.size() != 64u) {
        set_err(err, "proofcert loader: failed computing policy bundle SHA-256");
        return false;
    }
    auto cert = decode_auto(cert_bytes, err);
    if (!cert) {
        return false;
    }
    VerifyOptions opts;
    opts.min_tier = min_tier;
    opts.require_specular = require_specular;
    opts.expected_artifact_sha256 = computed_sha;
    return verify_proofcert(*cert, trust_roots, opts, err);
}

bool ProofCertLoader::verify_embedded_manifest(
    std::span<const ManifestEntry> manifest_entries,
    std::span<const TrustedKey> trust_roots,
    ProofTier min_tier,
    std::string* err) {
    if (manifest_entries.empty()) {
        set_err(err, "proofcert loader: embedded manifest is empty");
        return false;
    }
    if (trust_roots.empty()) {
        set_err(err, "proofcert loader: trust roots are empty");
        return false;
    }

    std::unordered_set<std::string> seen_modules;
    seen_modules.reserve(manifest_entries.size());

    for (const auto& entry : manifest_entries) {
        if (entry.name.empty() || has_nul(entry.name)) {
            set_err(err, "proofcert loader: manifest entry name must be non-empty without NUL");
            return false;
        }
        if (entry.artifact_bytes.empty() && entry.expected_artifact_sha256.empty()) {
            set_err(err, "proofcert loader: manifest entry must bind artifact_bytes or expected_artifact_sha256");
            return false;
        }
        if (entry.artifact_bytes.size() > kMaxArtifactBytes) {
            set_err(err, "proofcert loader: manifest artifact_bytes exceeds size limit");
            return false;
        }

        auto cert = decode_auto(entry.cert_bytes, err);
        if (!cert) {
            return false;
        }
        if (cert->module_or_bundle != entry.name) {
            set_err(err, "proofcert loader: manifest entry name does not match certificate module_or_bundle");
            return false;
        }
        if (!seen_modules.insert(cert->module_or_bundle).second) {
            set_err(err, "proofcert loader: duplicate module_or_bundle in embedded manifest");
            return false;
        }

        VerifyOptions opts;
        opts.min_tier = min_tier;
        opts.require_specular = entry.require_specular;

        if (!entry.artifact_bytes.empty()) {
            const std::string computed_sha = sha256_hex(entry.artifact_bytes);
            if (computed_sha.size() != 64u) {
                set_err(err, "proofcert loader: failed hashing manifest artifact bytes");
                return false;
            }
            if (!entry.expected_artifact_sha256.empty()) {
                if (!is_lower_hex(entry.expected_artifact_sha256, 64u) ||
                    CRYPTO_memcmp(computed_sha.data(),
                                  entry.expected_artifact_sha256.data(), 64u) != 0) {
                    set_err(err, "proofcert loader: manifest artifact bytes disagree with expected_artifact_sha256");
                    return false;
                }
            }
            opts.expected_artifact_sha256 = computed_sha;
        } else {
            opts.expected_artifact_sha256 = entry.expected_artifact_sha256;
        }

        if (!verify_proofcert(*cert, trust_roots, opts, err)) {
            return false;
        }
    }
    return true;
}

}  // namespace dendron::proofcert
