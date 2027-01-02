#include "dendron/proofcert.hpp"
#include "proofcert_internal.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace pc = dendron::proofcert;
namespace detail = dendron::proofcert::detail;

inline constexpr size_t kMaxPemBytes = 64u * 1024u;              // 64 KiB
inline constexpr size_t kMaxAstFileBytes = 16u * 1024u * 1024u;  // 16 MiB
inline constexpr size_t kMaxSubprocStdout = 8u * 1024u * 1024u;  // 8 MiB
inline constexpr size_t kMaxSubprocStderr = 1u * 1024u * 1024u;  // 1 MiB
inline constexpr int kDefaultSubprocTimeoutMs = 120000;          // 120s
inline constexpr int kMaxJsonDepth = 64;

int reject_pem_password_cb(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*userdata*/) noexcept {
    return -1;
}

struct BioDeleter {
    void operator()(BIO* b) const noexcept { BIO_free_all(b); }
};
struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); }
};

using UniqueBio = std::unique_ptr<BIO, BioDeleter>;
using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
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
    int release() noexcept {
        const int fd = fd_;
        fd_ = -1;
        return fd;
    }
    void reset() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_ = -1;
};

// RAII buffer that cleanses sensitive key material on destruction.
class SecretString {
public:
    SecretString() = default;
    ~SecretString() noexcept { clear(); }
    SecretString(const SecretString&) = delete;
    SecretString& operator=(const SecretString&) = delete;
    SecretString(SecretString&& other) noexcept : data_(std::move(other.data_)) {}
    SecretString& operator=(SecretString&& other) noexcept {
        if (this != &other) {
            clear();
            data_ = std::move(other.data_);
        }
        return *this;
    }

    std::string& mutable_str() noexcept { return data_; }
    std::string_view view() const noexcept { return data_; }
    bool empty() const noexcept { return data_.empty(); }

    void clear() noexcept {
        if (!data_.empty()) {
            OPENSSL_cleanse(data_.data(), data_.size());
            data_.clear();
        }
    }

private:
    std::string data_;
};

// RAII temporary directory created with mkdtemp (0700).
class ScopedTempDir {
public:
    ScopedTempDir() = default;
    ~ScopedTempDir() noexcept { cleanup(); }
    ScopedTempDir(const ScopedTempDir&) = delete;
    ScopedTempDir& operator=(const ScopedTempDir&) = delete;
    ScopedTempDir(ScopedTempDir&& other) noexcept : path_(std::move(other.path_)) {
        other.path_.clear();
    }
    ScopedTempDir& operator=(ScopedTempDir&& other) noexcept {
        if (this != &other) {
            cleanup();
            path_ = std::move(other.path_);
            other.path_.clear();
        }
        return *this;
    }

    static std::optional<ScopedTempDir> create(std::string_view prefix, std::string* err) {
        std::string base = "/tmp";
        if (const char* env_tmp = std::getenv("TMPDIR"); env_tmp != nullptr && env_tmp[0] != '\0') {
            std::string_view tv(env_tmp);
            if (!detail::has_nul(tv)) {
                std::error_code ec;
                if (fs::is_directory(fs::path(tv), ec) && !ec) {
                    base.assign(tv);
                }
            }
        }
        while (base.size() > 1u && base.back() == '/') {
            base.pop_back();
        }
        std::string tmpl = base + "/" + std::string(prefix) + "_XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        if (::mkdtemp(buf.data()) == nullptr) {
            detail::set_err(err, std::string("mkdtemp failed: ") + std::strerror(errno));
            return std::nullopt;
        }
        ScopedTempDir dir;
        dir.path_ = fs::path(buf.data());
        return dir;
    }

    const fs::path& path() const noexcept { return path_; }

private:
    void cleanup() noexcept {
        if (!path_.empty()) {
            std::error_code ec;
            fs::remove_all(path_, ec);
            path_.clear();
        }
    }

    fs::path path_;
};

bool is_ascii_alpha(unsigned char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool is_ascii_digit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
}

bool is_ascii_alnum(unsigned char c) noexcept {
    return is_ascii_alpha(c) || is_ascii_digit(c);
}

bool is_valid_key_id(std::string_view sv) noexcept {
    if (sv.empty() || sv.size() > 256u || detail::has_nul(sv)) return false;
    for (unsigned char c : sv) {
        if (c < 0x20u || c == 0x7Fu) return false;
    }
    return true;
}

bool is_valid_module_name(std::string_view sv) noexcept {
    if (sv.empty() || sv.size() > 256u || detail::has_nul(sv)) return false;
    const unsigned char c0 = static_cast<unsigned char>(sv[0]);
    if (!(is_ascii_alnum(c0) || c0 == '_')) return false;
    for (unsigned char c : sv) {
        if (!(is_ascii_alnum(c) || c == '_' || c == '.' || c == '-')) {
            return false;
        }
    }
    return true;
}

bool is_valid_cpp_symbol(std::string_view sv) noexcept {
    if (sv.empty() || sv.size() > 128u || detail::has_nul(sv)) return false;
    const unsigned char c0 = static_cast<unsigned char>(sv[0]);
    if (!(is_ascii_alpha(c0) || c0 == '_')) return false;
    for (unsigned char c : sv) {
        if (!(is_ascii_alnum(c) || c == '_')) {
            return false;
        }
    }
    return true;
}

bool is_valid_path_arg(std::string_view sv) noexcept {
    return !sv.empty() && !detail::has_nul(sv);
}

bool ends_with(std::string_view sv, std::string_view suffix) noexcept {
    return sv.size() >= suffix.size() &&
           sv.compare(sv.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool starts_with(std::string_view sv, std::string_view prefix) noexcept {
    return sv.size() >= prefix.size() && sv.compare(0, prefix.size(), prefix) == 0;
}

std::string cap_message(std::string_view sv, size_t max_chars = 1000u) {
    if (sv.size() <= max_chars) return std::string(sv);
    std::string out(sv.substr(0, max_chars - 3u));
    out.append("...");
    return out;
}

// Strict bounded regular-file reader (refuses symlinks via O_NOFOLLOW).
std::optional<std::vector<uint8_t>> read_regular_file_bytes(
    const fs::path& path,
    size_t max_bytes,
    bool allow_empty,
    std::string* err) {
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd.valid()) {
        detail::set_err(err, "failed to open regular file '" + path.string() + "': " + std::strerror(errno));
        return std::nullopt;
    }
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0) {
        detail::set_err(err, "fstat failed on '" + path.string() + "'");
        return std::nullopt;
    }
    if (!S_ISREG(st.st_mode)) {
        detail::set_err(err, "path is not a regular file: '" + path.string() + "'");
        return std::nullopt;
    }
    if (st.st_size < 0 || (!allow_empty && st.st_size == 0)) {
        detail::set_err(err, "file is empty: '" + path.string() + "'");
        return std::nullopt;
    }
    if (static_cast<uint64_t>(st.st_size) > static_cast<uint64_t>(max_bytes)) {
        detail::set_err(err, "file exceeds maximum size limit: '" + path.string() + "'");
        return std::nullopt;
    }
    const size_t expected_size = static_cast<size_t>(st.st_size);
    std::vector<uint8_t> data(expected_size);
    size_t off = 0;
    while (off < expected_size) {
        ssize_t n = 0;
        do {
            n = ::pread(fd.get(), data.data() + off, expected_size - off, static_cast<off_t>(off));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            detail::set_err(err, "failed reading file '" + path.string() + "'");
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
        detail::set_err(err, "file size changed concurrently during read: '" + path.string() + "'");
        return std::nullopt;
    }
    return data;
}

bool read_secret_file(const fs::path& path, size_t max_bytes, SecretString& out, std::string* err) {
    out.clear();
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd.valid()) {
        detail::set_err(err, "failed to open private key '" + path.string() + "': " + std::strerror(errno));
        return false;
    }
    struct stat st {};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        detail::set_err(err, "private key path is not a regular file");
        return false;
    }
    if (st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > static_cast<uint64_t>(max_bytes)) {
        detail::set_err(err, "private key file is empty or exceeds size limit");
        return false;
    }
    const size_t expected = static_cast<size_t>(st.st_size);
    std::string& dst = out.mutable_str();
    dst.resize(expected);
    size_t off = 0;
    while (off < expected) {
        ssize_t n = 0;
        do {
            n = ::pread(fd.get(), dst.data() + off, expected - off, static_cast<off_t>(off));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            out.clear();
            detail::set_err(err, "failed reading private key file");
            return false;
        }
        off += static_cast<size_t>(n);
    }
    uint8_t extra = 0;
    ssize_t eof_probe = 0;
    do {
        eof_probe = ::pread(fd.get(), &extra, 1u, static_cast<off_t>(off));
    } while (eof_probe < 0 && errno == EINTR);
    if (eof_probe != 0) {
        out.clear();
        detail::set_err(err, "private key file size changed concurrently during read");
        return false;
    }
    return true;
}

// Atomic file write via O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW temp file + rename.
// Never writes through symlinks and refuses to overwrite any non-regular file.
bool atomic_write_file(
    const fs::path& target,
    std::span<const uint8_t> data,
    mode_t mode,
    std::string* err) {
    if (target.empty()) {
        detail::set_err(err, "output path is empty");
        return false;
    }

    struct stat target_st {};
    if (::lstat(target.c_str(), &target_st) == 0) {
        if (!S_ISREG(target_st.st_mode)) {
            detail::set_err(err, "refusing to overwrite non-regular file: '" + target.string() + "'");
            return false;
        }
    } else if (errno != ENOENT) {
        detail::set_err(err, "lstat failed on output path '" + target.string() + "': " + std::strerror(errno));
        return false;
    }

    fs::path parent = target.parent_path();
    if (parent.empty()) {
        parent = fs::path(".");
    }
    struct stat parent_st {};
    if (::stat(parent.c_str(), &parent_st) != 0 || !S_ISDIR(parent_st.st_mode)) {
        detail::set_err(err, "parent directory does not exist: '" + parent.string() + "'");
        return false;
    }

    std::string base_name = target.filename().string();
    if (base_name.empty() || base_name == "." || base_name == "..") {
        detail::set_err(err, "invalid output filename: '" + target.string() + "'");
        return false;
    }

    UniqueFd fd;
    fs::path tmp_path;
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::array<uint8_t, 8> rnd{};
        if (RAND_bytes(rnd.data(), static_cast<int>(rnd.size())) != 1) {
            ERR_clear_error();
            detail::set_err(err, "RAND_bytes failed generating temporary filename");
            return false;
        }
        const std::string suffix = detail::to_lower_hex(rnd);
        tmp_path = parent / ("." + base_name + ".tmp." + std::to_string(::getpid()) + "." + suffix);
        const int raw_fd = ::open(
            tmp_path.c_str(),
            O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC,
            mode);
        if (raw_fd >= 0) {
            fd = UniqueFd(raw_fd);
            break;
        }
        if (errno != EEXIST) {
            detail::set_err(err, "failed creating temp file in '" + parent.string() + "': " + std::strerror(errno));
            return false;
        }
    }
    if (!fd.valid()) {
        detail::set_err(err, "exhausted retries creating unique temp file");
        return false;
    }

    auto cleanup_tmp = [&]() noexcept {
        fd.reset();
        ::unlink(tmp_path.c_str());
    };

    if (::fchmod(fd.get(), mode) != 0) {
        const std::string msg = std::string("fchmod failed: ") + std::strerror(errno);
        cleanup_tmp();
        detail::set_err(err, msg);
        return false;
    }

    size_t written = 0;
    while (written < data.size()) {
        ssize_t n = 0;
        do {
            n = ::write(fd.get(), data.data() + written, data.size() - written);
        } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            const std::string msg = std::string("write failed: ") + std::strerror(errno);
            cleanup_tmp();
            detail::set_err(err, msg);
            return false;
        }
        written += static_cast<size_t>(n);
    }

    if (::fsync(fd.get()) != 0 && errno != EINVAL && errno != EROFS) {
        const std::string msg = std::string("fsync failed: ") + std::strerror(errno);
        cleanup_tmp();
        detail::set_err(err, msg);
        return false;
    }

    const int raw_fd = fd.release();
    if (::close(raw_fd) != 0) {
        const std::string msg = std::string("close failed: ") + std::strerror(errno);
        ::unlink(tmp_path.c_str());
        detail::set_err(err, msg);
        return false;
    }

    // Re-check target immediately before rename so we never clobber non-regular files.
    if (::lstat(target.c_str(), &target_st) == 0 && !S_ISREG(target_st.st_mode)) {
        ::unlink(tmp_path.c_str());
        detail::set_err(err, "refusing to overwrite non-regular file: '" + target.string() + "'");
        return false;
    }

    if (::rename(tmp_path.c_str(), target.c_str()) != 0) {
        const std::string msg = std::string("rename failed: ") + std::strerror(errno);
        ::unlink(tmp_path.c_str());
        detail::set_err(err, msg);
        return false;
    }
    return true;
}

void remove_stale_regular_file(const fs::path& target) noexcept {
    if (target.empty()) return;
    struct stat st {};
    if (::lstat(target.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        ::unlink(target.c_str());
    }
}

// ============================================================================
// Strict Generic JSON Parser (rejects NUL, duplicate keys, trailing garbage,
// unescaped control chars, deep nesting).
// ============================================================================
struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue, std::less<>>;

struct JsonValue {
    std::variant<std::nullptr_t, bool, int64_t, double, std::string, JsonArray, JsonObject> data;

    bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data); }
    bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }
    bool is_i64() const noexcept { return std::holds_alternative<int64_t>(data); }
    bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
    bool is_array() const noexcept { return std::holds_alternative<JsonArray>(data); }
    bool is_object() const noexcept { return std::holds_alternative<JsonObject>(data); }

    const JsonObject* as_object() const noexcept { return std::get_if<JsonObject>(&data); }
    const JsonArray* as_array() const noexcept { return std::get_if<JsonArray>(&data); }
    const std::string* as_string() const noexcept { return std::get_if<std::string>(&data); }
    const bool* as_bool() const noexcept { return std::get_if<bool>(&data); }
    const int64_t* as_i64() const noexcept { return std::get_if<int64_t>(&data); }

    const JsonValue* find(std::string_view key) const noexcept {
        const auto* obj = as_object();
        if (!obj) return nullptr;
        auto it = obj->find(key);
        return (it != obj->end()) ? &it->second : nullptr;
    }
};

class GenericJsonParser {
public:
    explicit GenericJsonParser(std::string_view src) noexcept : src_(src) {}

    bool parse(JsonValue& out, std::string* err) {
        if (src_.empty()) {
            detail::set_err(err, "json: empty input");
            return false;
        }
        if (src_.size() > kMaxSubprocStdout) {
            detail::set_err(err, "json: input exceeds size limit");
            return false;
        }
        if (detail::has_nul(src_)) {
            detail::set_err(err, "json: NUL byte rejected");
            return false;
        }
        if (!parse_value(out, 0, err)) {
            return false;
        }
        skip_ws();
        if (pos_ != src_.size()) {
            detail::set_err(err, "json: trailing characters after root value");
            return false;
        }
        return true;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < src_.size()) {
            const char c = src_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool parse_hex4(uint32_t& out) noexcept {
        if (pos_ + 4u > src_.size()) return false;
        uint32_t v = 0;
        for (size_t i = 0; i < 4u; ++i) {
            const int d = detail::any_hex_nibble(src_[pos_ + i]);
            if (d < 0) return false;
            v = (v << 4u) | static_cast<uint32_t>(d);
        }
        pos_ += 4u;
        out = v;
        return true;
    }

    bool parse_string(std::string& out, std::string* err) {
        skip_ws();
        if (pos_ >= src_.size() || src_[pos_] != '"') {
            detail::set_err(err, "json: expected string");
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            const unsigned char c = static_cast<unsigned char>(src_[pos_++]);
            if (c == '"') return true;
            if (c < 0x20u) {
                detail::set_err(err, "json: unescaped control character in string");
                return false;
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= src_.size()) {
                detail::set_err(err, "json: unterminated escape sequence");
                return false;
            }
            const char esc = src_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(cp)) {
                        detail::set_err(err, "json: invalid \\uXXXX escape");
                        return false;
                    }
                    if (cp == 0u) {
                        detail::set_err(err, "json: NUL codepoint \\u0000 rejected");
                        return false;
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (pos_ + 2u > src_.size() || src_[pos_] != '\\' || src_[pos_ + 1u] != 'u') {
                            detail::set_err(err, "json: unpaired high surrogate");
                            return false;
                        }
                        pos_ += 2u;
                        uint32_t lo = 0;
                        if (!parse_hex4(lo) || lo < 0xDC00u || lo > 0xDFFFu) {
                            detail::set_err(err, "json: invalid low surrogate");
                            return false;
                        }
                        cp = 0x10000u + (((cp - 0xD800u) << 10u) | (lo - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        detail::set_err(err, "json: unexpected low surrogate");
                        return false;
                    }
                    detail::append_utf8_codepoint(out, cp);
                    break;
                }
                default:
                    detail::set_err(err, "json: invalid escape sequence");
                    return false;
            }
        }
        detail::set_err(err, "json: unterminated string");
        return false;
    }

    bool parse_number(JsonValue& out, std::string* err) {
        const size_t start = pos_;
        bool neg = false;
        if (pos_ < src_.size() && src_[pos_] == '-') {
            neg = true;
            ++pos_;
        }
        if (pos_ >= src_.size() || !is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
            detail::set_err(err, "json: invalid number");
            return false;
        }
        uint64_t mag = 0;
        bool i64_overflow = false;
        if (src_[pos_] == '0') {
            ++pos_;
            if (pos_ < src_.size() && is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
                detail::set_err(err, "json: leading zero in number");
                return false;
            }
        } else {
            while (pos_ < src_.size() && is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
                const uint64_t d = static_cast<uint64_t>(src_[pos_] - '0');
                if (!i64_overflow) {
                    if (mag > (std::numeric_limits<uint64_t>::max() - d) / 10u) {
                        i64_overflow = true;
                    } else {
                        mag = mag * 10u + d;
                    }
                }
                ++pos_;
            }
        }
        bool is_float = false;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= src_.size() || !is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
                detail::set_err(err, "json: expected digit after decimal point");
                return false;
            }
            while (pos_ < src_.size() && is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
                ++pos_;
            }
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= src_.size() || !is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
                detail::set_err(err, "json: expected digit in exponent");
                return false;
            }
            while (pos_ < src_.size() && is_ascii_digit(static_cast<unsigned char>(src_[pos_]))) {
                ++pos_;
            }
        }

        if (is_float || i64_overflow) {
            std::string num_s(src_.substr(start, pos_ - start));
            char* endp = nullptr;
            errno = 0;
            const double val = std::strtod(num_s.c_str(), &endp);
            if (errno != 0 || endp != num_s.c_str() + num_s.size()) {
                detail::set_err(err, "json: floating-point number out of range");
                return false;
            }
            out.data = val;
            return true;
        }

        if (!neg) {
            if (mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                out.data = static_cast<double>(mag);
                return true;
            }
            out.data = static_cast<int64_t>(mag);
        } else {
            constexpr uint64_t kMaxNeg = static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1u;
            if (mag > kMaxNeg) {
                out.data = -static_cast<double>(mag);
                return true;
            }
            out.data = (mag == kMaxNeg) ? std::numeric_limits<int64_t>::min()
                                        : -static_cast<int64_t>(mag);
        }
        return true;
    }

    bool parse_value(JsonValue& out, int depth, std::string* err) {
        if (depth > kMaxJsonDepth) {
            detail::set_err(err, "json: nesting depth exceeded");
            return false;
        }
        skip_ws();
        if (pos_ >= src_.size()) {
            detail::set_err(err, "json: unexpected end of input");
            return false;
        }
        const char c = src_[pos_];
        if (c == '{') {
            ++pos_;
            JsonObject obj;
            bool first = true;
            while (true) {
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == '}') {
                    ++pos_;
                    out.data = std::move(obj);
                    return true;
                }
                if (!first) {
                    if (pos_ >= src_.size() || src_[pos_] != ',') {
                        detail::set_err(err, "json: expected ',' in object");
                        return false;
                    }
                    ++pos_;
                }
                first = false;
                std::string key;
                if (!parse_string(key, err)) return false;
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':') {
                    detail::set_err(err, "json: expected ':' in object");
                    return false;
                }
                ++pos_;
                JsonValue val;
                if (!parse_value(val, depth + 1, err)) return false;
                if (!obj.emplace(std::move(key), std::move(val)).second) {
                    detail::set_err(err, "json: duplicate object key rejected");
                    return false;
                }
            }
        }
        if (c == '[') {
            ++pos_;
            JsonArray arr;
            bool first = true;
            while (true) {
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ']') {
                    ++pos_;
                    out.data = std::move(arr);
                    return true;
                }
                if (!first) {
                    if (pos_ >= src_.size() || src_[pos_] != ',') {
                        detail::set_err(err, "json: expected ',' in array");
                        return false;
                    }
                    ++pos_;
                }
                first = false;
                JsonValue elem;
                if (!parse_value(elem, depth + 1, err)) return false;
                arr.push_back(std::move(elem));
            }
        }
        if (c == '"') {
            std::string s;
            if (!parse_string(s, err)) return false;
            out.data = std::move(s);
            return true;
        }
        if (src_.substr(pos_, 4u) == "true") {
            pos_ += 4u;
            out.data = true;
            return true;
        }
        if (src_.substr(pos_, 5u) == "false") {
            pos_ += 5u;
            out.data = false;
            return true;
        }
        if (src_.substr(pos_, 4u) == "null") {
            pos_ += 4u;
            out.data = nullptr;
            return true;
        }
        if (c == '-' || is_ascii_digit(static_cast<unsigned char>(c))) {
            return parse_number(out, err);
        }
        detail::set_err(err, "json: unexpected token");
        return false;
    }

    std::string_view src_;
    size_t pos_ = 0;
};

// ============================================================================
// Secure Subprocess Runner (fork + execv/execvp, NEVER system() or /bin/sh)
// ============================================================================
struct SubprocessResult {
    int exit_code = -1;
    bool signaled = false;
    bool timed_out = false;
    bool output_exceeded = false;
    std::string stdout_data;
    std::string stderr_data;
};

bool set_cloexec_and_nonblock(int read_fd, int write_fd) noexcept {
    if (::fcntl(read_fd, F_SETFD, FD_CLOEXEC) != 0) return false;
    if (::fcntl(write_fd, F_SETFD, FD_CLOEXEC) != 0) return false;
    const int flags = ::fcntl(read_fd, F_GETFL, 0);
    if (flags < 0) return false;
    if (::fcntl(read_fd, F_SETFL, flags | O_NONBLOCK) != 0) return false;
    return true;
}

bool run_subprocess(
    const std::vector<std::string>& args,
    size_t max_stdout,
    size_t max_stderr,
    int timeout_ms,
    SubprocessResult& res,
    std::string* err) {
    res = SubprocessResult{};
    if (args.empty() || args[0].empty()) {
        detail::set_err(err, "subprocess: empty argv");
        return false;
    }
    for (const auto& a : args) {
        if (detail::has_nul(a)) {
            detail::set_err(err, "subprocess: NUL byte rejected in argv");
            return false;
        }
    }

    int out_fds[2] = {-1, -1};
    int err_fds[2] = {-1, -1};
    if (::pipe(out_fds) != 0) {
        detail::set_err(err, std::string("pipe(stdout) failed: ") + std::strerror(errno));
        return false;
    }
    UniqueFd out_r(out_fds[0]);
    UniqueFd out_w(out_fds[1]);
    if (::pipe(err_fds) != 0) {
        detail::set_err(err, std::string("pipe(stderr) failed: ") + std::strerror(errno));
        return false;
    }
    UniqueFd err_r(err_fds[0]);
    UniqueFd err_w(err_fds[1]);

    if (!set_cloexec_and_nonblock(out_r.get(), out_w.get()) ||
        !set_cloexec_and_nonblock(err_r.get(), err_w.get())) {
        detail::set_err(err, "fcntl failed configuring subprocess pipes");
        return false;
    }

    // Prepare execv/execvp argv BEFORE fork so child performs only async-signal-safe calls.
    std::vector<char*> exec_argv;
    exec_argv.reserve(args.size() + 1u);
    for (const auto& a : args) {
        exec_argv.push_back(const_cast<char*>(a.c_str()));
    }
    exec_argv.push_back(nullptr);
    const bool has_slash = (args[0].find('/') != std::string::npos);

    const pid_t pid = ::fork();
    if (pid < 0) {
        detail::set_err(err, std::string("fork failed: ") + std::strerror(errno));
        return false;
    }

    if (pid == 0) {
        // Child process: own process group so timeouts/errors cleanly kill grandchildren too.
        (void)::setpgid(0, 0);

        int out_w_fd = out_w.get();
        int err_w_fd = err_w.get();
        const int out_r_fd = out_r.get();
        const int err_r_fd = err_r.get();

        // If err_w_fd sits on STDOUT_FILENO, relocate it above fd 2 before dup2'ing stdout.
        if (err_w_fd == STDOUT_FILENO) {
            const int moved = ::fcntl(err_w_fd, F_DUPFD_CLOEXEC, 3);
            if (moved < 0) ::_exit(126);
            err_w_fd = moved;
        }
        // If out_w_fd sits on STDIN_FILENO, relocate it above fd 2 before dup2'ing stdin.
        if (out_w_fd == STDIN_FILENO) {
            const int moved = ::fcntl(out_w_fd, F_DUPFD_CLOEXEC, 3);
            if (moved < 0) ::_exit(126);
            out_w_fd = moved;
        }
        if (err_w_fd == STDIN_FILENO) {
            const int moved = ::fcntl(err_w_fd, F_DUPFD_CLOEXEC, 3);
            if (moved < 0) ::_exit(126);
            err_w_fd = moved;
        }

        auto dup_to_std = [](int fd, int target_std) noexcept {
            if (fd == target_std) {
                const int fl = ::fcntl(fd, F_GETFD, 0);
                if (fl < 0 || ::fcntl(fd, F_SETFD, fl & ~FD_CLOEXEC) != 0) ::_exit(126);
            } else {
                if (::dup2(fd, target_std) < 0) ::_exit(126);
            }
        };

        const int devnull = ::open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup_to_std(devnull, STDIN_FILENO);
            if (devnull > 2) ::close(devnull);
        } else {
            ::close(STDIN_FILENO);
        }
        dup_to_std(out_w_fd, STDOUT_FILENO);
        dup_to_std(err_w_fd, STDERR_FILENO);

        if (out_r_fd > 2) ::close(out_r_fd);
        if (out_w_fd > 2) ::close(out_w_fd);
        if (err_r_fd > 2) ::close(err_r_fd);
        if (err_w_fd > 2) ::close(err_w_fd);

        if (has_slash) {
            ::execv(exec_argv[0], exec_argv.data());
        } else {
            ::execvp(exec_argv[0], exec_argv.data());
        }
        ::_exit(127);
    }

    // Parent process: ensure child has its own process group (best-effort; ignores EACCES/ESRCH).
    (void)::setpgid(pid, pid);
    out_w.reset();
    err_w.reset();

    auto kill_child_group = [pid]() noexcept {
        (void)::kill(-pid, SIGKILL);
        (void)::kill(pid, SIGKILL);
    };

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    bool out_open = true;
    bool err_open = true;
    bool poll_failed = false;
    int poll_errno = 0;
    std::array<char, 8192> chunk{};

    auto drain_fd = [&](int fd, std::string& dst, size_t cap, bool& is_open) -> bool {
        while (true) {
            const ssize_t n = ::read(fd, chunk.data(), chunk.size());
            if (n > 0) {
                const size_t u = static_cast<size_t>(n);
                if (u > cap - dst.size()) {
                    res.output_exceeded = true;
                    return false;
                }
                dst.append(chunk.data(), u);
            } else if (n == 0) {
                is_open = false;
                return true;
            } else {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return true;
                is_open = false;
                return true;
            }
        }
    };

    while (out_open || err_open) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            res.timed_out = true;
            break;
        }
        const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const int poll_timeout = static_cast<int>(std::min<int64_t>(rem_ms, 500));

        struct pollfd pfds[2]{};
        nfds_t nfds = 0;
        int out_idx = -1;
        int err_idx = -1;
        if (out_open) {
            out_idx = static_cast<int>(nfds);
            pfds[nfds].fd = out_r.get();
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (err_open) {
            err_idx = static_cast<int>(nfds);
            pfds[nfds].fd = err_r.get();
            pfds[nfds].events = POLLIN;
            ++nfds;
        }

        const int prc = ::poll(pfds, nfds, poll_timeout);
        if (prc < 0) {
            if (errno == EINTR) continue;
            poll_failed = true;
            poll_errno = errno;
            break;
        }
        if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (!drain_fd(out_r.get(), res.stdout_data, max_stdout, out_open)) {
                break;
            }
            if (!out_open) out_r.reset();
        }
        if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            if (!drain_fd(err_r.get(), res.stderr_data, max_stderr, err_open)) {
                break;
            }
            if (!err_open) err_r.reset();
        }
    }

    out_r.reset();
    err_r.reset();

    if (res.timed_out || res.output_exceeded || poll_failed) {
        kill_child_group();
    }

    int status = 0;
    while (true) {
        const pid_t w = ::waitpid(
            pid, &status, (res.timed_out || res.output_exceeded || poll_failed) ? 0 : WNOHANG);
        if (w == pid) {
            break;
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            detail::set_err(err, std::string("waitpid failed: ") + std::strerror(errno));
            return false;
        }
        // Child still alive after closing stdout/stderr: wait up to deadline.
        if (std::chrono::steady_clock::now() >= deadline) {
            res.timed_out = true;
            kill_child_group();
            continue;
        }
        ::poll(nullptr, 0, 10);
    }

    if (poll_failed) {
        detail::set_err(err, std::string("poll failed: ") + std::strerror(poll_errno));
        return false;
    }
    if (res.timed_out) {
        detail::set_err(err, "subprocess timed out: " + args[0]);
        return false;
    }
    if (res.output_exceeded) {
        detail::set_err(err, "subprocess output exceeded size cap: " + args[0]);
        return false;
    }
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.signaled = true;
        res.exit_code = -1;
    }
    return true;
}

// ============================================================================
// Binary & Script Auto-Discovery Helpers
// ============================================================================
bool is_executable_file(const fs::path& p) noexcept {
    std::error_code ec;
    if (!fs::is_regular_file(p, ec) || ec) return false;
    return ::access(p.c_str(), X_OK) == 0;
}

bool is_regular_existing_file(const fs::path& p) noexcept {
    std::error_code ec;
    return fs::is_regular_file(p, ec) && !ec;
}

std::optional<fs::path> find_in_path(std::string_view exe_name) {
    const char* path_env = std::getenv("PATH");
    if (path_env == nullptr || path_env[0] == '\0') return std::nullopt;
    std::string_view sv(path_env);
    size_t start = 0;
    while (start <= sv.size()) {
        const size_t colon = sv.find(':', start);
        const std::string_view dir = (colon == std::string_view::npos)
                                         ? sv.substr(start)
                                         : sv.substr(start, colon - start);
        if (!dir.empty() && !detail::has_nul(dir)) {
            fs::path cand = fs::path(dir) / std::string(exe_name);
            if (is_executable_file(cand)) {
                std::error_code ec;
                fs::path resolved = fs::canonical(cand, ec);
                return ec ? cand : resolved;
            }
        }
        if (colon == std::string_view::npos) break;
        start = colon + 1u;
    }
    return std::nullopt;
}

fs::path get_self_exe_dir() {
    std::array<char, 4096> buf{};
    const ssize_t n = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1u);
    if (n > 0) {
        buf[static_cast<size_t>(n)] = '\0';
        return fs::path(buf.data()).parent_path();
    }
    return {};
}

std::optional<fs::path> discover_telos_bin(const std::string& explicit_bin, std::string* err) {
    if (!explicit_bin.empty()) {
        fs::path p(explicit_bin);
        if (is_executable_file(p)) {
            std::error_code ec;
            fs::path c = fs::canonical(p, ec);
            return ec ? p : c;
        }
        detail::set_err(err, "explicit --telos-bin not found or not executable: " + explicit_bin);
        return std::nullopt;
    }

    if (const char* env_bin = std::getenv("TELOS_BIN"); env_bin != nullptr && env_bin[0] != '\0') {
        std::string_view ev(env_bin);
        if (!detail::has_nul(ev)) {
            fs::path p(ev);
            if (is_executable_file(p)) {
                std::error_code ec;
                fs::path c = fs::canonical(p, ec);
                return ec ? p : c;
            }
        }
    }

    std::vector<fs::path> candidates;
#ifdef DENDRON_DEFAULT_TELOS_BIN
    candidates.emplace_back(DENDRON_DEFAULT_TELOS_BIN);
#endif
    const fs::path exe_dir = get_self_exe_dir();
    if (!exe_dir.empty()) {
        candidates.push_back(exe_dir / "telos");
        candidates.push_back(exe_dir / ".." / ".." / "project_telos" / "build" / "telos");
    }

    for (const auto& cand : candidates) {
        if (is_executable_file(cand)) {
            std::error_code ec;
            fs::path c = fs::canonical(cand, ec);
            return ec ? cand : c;
        }
    }

    if (auto p = find_in_path("telos")) {
        return p;
    }
    detail::set_err(err, "could not locate 'telos' binary (pass --telos-bin or set TELOS_BIN)");
    return std::nullopt;
}

std::optional<fs::path> discover_dual_solver_script(const std::string& explicit_script, std::string* err) {
    if (!explicit_script.empty()) {
        fs::path p(explicit_script);
        if (is_regular_existing_file(p)) {
            std::error_code ec;
            fs::path c = fs::canonical(p, ec);
            return ec ? p : c;
        }
        detail::set_err(err, "explicit --dual-solver-script not found: " + explicit_script);
        return std::nullopt;
    }

    std::vector<fs::path> candidates;
    const fs::path exe_dir = get_self_exe_dir();
    if (!exe_dir.empty()) {
        candidates.push_back(exe_dir / ".." / "tools" / "specular" / "dual_solver_check.py");
        candidates.push_back(exe_dir / "tools" / "specular" / "dual_solver_check.py");
    }
#ifdef DENDRON_DEFAULT_DUAL_SOLVER_SCRIPT
    candidates.emplace_back(DENDRON_DEFAULT_DUAL_SOLVER_SCRIPT);
#endif
    candidates.emplace_back("tools/specular/dual_solver_check.py");

    for (const auto& cand : candidates) {
        if (is_regular_existing_file(cand)) {
            std::error_code ec;
            fs::path c = fs::canonical(cand, ec);
            return ec ? cand : c;
        }
    }
    detail::set_err(err, "could not locate dual_solver_check.py (pass --dual-solver-script)");
    return std::nullopt;
}

std::optional<fs::path> discover_cvc5_bin(
    const std::string& explicit_bin,
    const fs::path& dual_script_path,
    std::string* err) {
    if (!explicit_bin.empty()) {
        fs::path p(explicit_bin);
        if (is_executable_file(p)) {
            std::error_code ec;
            fs::path c = fs::canonical(p, ec);
            return ec ? p : c;
        }
        detail::set_err(err, "explicit --cvc5-bin not found or not executable: " + explicit_bin);
        return std::nullopt;
    }

    if (const char* env_bin = std::getenv("CVC5_BIN"); env_bin != nullptr && env_bin[0] != '\0') {
        std::string_view ev(env_bin);
        if (!detail::has_nul(ev)) {
            fs::path p(ev);
            if (is_executable_file(p)) {
                std::error_code ec;
                fs::path c = fs::canonical(p, ec);
                return ec ? p : c;
            }
        }
    }

    std::vector<fs::path> candidates;
    if (!dual_script_path.empty()) {
        candidates.push_back(dual_script_path.parent_path() / "cache" / "cvc5");
    }
    const fs::path exe_dir = get_self_exe_dir();
    if (!exe_dir.empty()) {
        candidates.push_back(exe_dir / ".." / "tools" / "specular" / "cache" / "cvc5");
    }
#ifdef DENDRON_DEFAULT_CVC5_BIN
    candidates.emplace_back(DENDRON_DEFAULT_CVC5_BIN);
#endif

    for (const auto& cand : candidates) {
        if (is_executable_file(cand)) {
            std::error_code ec;
            fs::path c = fs::canonical(cand, ec);
            return ec ? cand : c;
        }
    }

    if (auto p = find_in_path("cvc5")) {
        return p;
    }
    detail::set_err(err, "could not locate 'cvc5' binary (pass --cvc5-bin or run tools/specular/fetch_cvc5.sh)");
    return std::nullopt;
}

// ============================================================================
// Private Key Public-Key Derivation (for self-verification before writing)
// ============================================================================
std::optional<pc::TrustedKey> derive_trusted_key_from_privkey(
    const std::string& key_id,
    std::string_view privkey_input,
    std::string* err) {
    UniqueEvpPkey pkey;
    if (privkey_input.size() == 32u) {
        pkey.reset(EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519, nullptr,
            reinterpret_cast<const unsigned char*>(privkey_input.data()), 32u));
    } else if (privkey_input.size() == 64u) {
        std::array<uint8_t, 32> raw{};
        if (detail::decode_any_hex(privkey_input, raw.data(), raw.size())) {
            pkey.reset(EVP_PKEY_new_raw_private_key(
                EVP_PKEY_ED25519, nullptr, raw.data(), raw.size()));
        }
        OPENSSL_cleanse(raw.data(), raw.size());
    } else if (privkey_input.find("-----BEGIN") != std::string_view::npos) {
        if (privkey_input.size() > kMaxPemBytes || detail::has_nul(privkey_input)) {
            detail::set_err(err, "PEM private key exceeds limit or contains NUL");
            return std::nullopt;
        }
        UniqueBio bio(BIO_new_mem_buf(privkey_input.data(), static_cast<int>(privkey_input.size())));
        if (bio) {
            pkey.reset(PEM_read_bio_PrivateKey(bio.get(), nullptr, &reject_pem_password_cb, nullptr));
        }
    }

    if (!pkey || EVP_PKEY_is_a(pkey.get(), "ED25519") != 1) {
        ERR_clear_error();
        detail::set_err(err, "invalid or non-Ed25519 private key");
        return std::nullopt;
    }

    std::array<uint8_t, 32> pub_raw{};
    size_t pub_len = pub_raw.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pub_raw.data(), &pub_len) != 1 || pub_len != 32u) {
        ERR_clear_error();
        detail::set_err(err, "failed deriving Ed25519 public key from private key");
        return std::nullopt;
    }

    auto tk = pc::TrustedKey::from_raw(key_id, pub_raw);
    if (!tk) {
        detail::set_err(err, "failed constructing TrustedKey");
        return std::nullopt;
    }
    return tk;
}

// ============================================================================
// Deterministic Workspace AST SHA-256
// Framing: <relpath_utf8>\0<ascii_decimal_len>\0<file_bytes> over sorted relpaths
// ============================================================================
bool is_path_contained_in(const fs::path& candidate_canon, const fs::path& root_canon) {
    auto r_it = root_canon.begin();
    auto c_it = candidate_canon.begin();
    for (; r_it != root_canon.end(); ++r_it, ++c_it) {
        if (c_it == candidate_canon.end() || *c_it != *r_it) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> compute_workspace_ast_sha256(
    const fs::path& ws_dir,
    std::string& out_ws_name,
    std::string* err) {
    std::error_code ec;
    const fs::path ws_canon = fs::canonical(ws_dir, ec);
    if (ec || !fs::is_directory(ws_canon, ec) || ec) {
        detail::set_err(err, "workspace directory does not exist or is not a directory: " + ws_dir.string());
        return std::nullopt;
    }

    const fs::path ws_json = ws_canon / "telos.workspace.json";
    {
        struct stat st {};
        if (::lstat(ws_json.c_str(), &st) != 0) {
            detail::set_err(err, "workspace missing telos.workspace.json");
            return std::nullopt;
        }
        if (S_ISLNK(st.st_mode)) {
            fs::path target_canon = fs::canonical(ws_json, ec);
            if (ec || !is_path_contained_in(target_canon, ws_canon) ||
                !fs::is_regular_file(target_canon, ec) || ec) {
                detail::set_err(err, "telos.workspace.json symlink is broken, non-regular, or escapes workspace");
                return std::nullopt;
            }
        } else if (!S_ISREG(st.st_mode)) {
            detail::set_err(err, "telos.workspace.json is not a regular file");
            return std::nullopt;
        }
    }

    std::vector<std::pair<std::string, fs::path>> files;
    std::vector<fs::path> dir_stack;
    dir_stack.push_back(ws_canon);

    while (!dir_stack.empty()) {
        fs::path cur = std::move(dir_stack.back());
        dir_stack.pop_back();

        fs::directory_iterator it(cur, fs::directory_options::none, ec);
        if (ec) {
            detail::set_err(err, "failed traversing workspace directory: " + ec.message());
            return std::nullopt;
        }
        for (; it != fs::directory_iterator(); it.increment(ec)) {
            if (ec) {
                detail::set_err(err, "error iterating workspace directory: " + ec.message());
                return std::nullopt;
            }
            const fs::path entry_path = it->path();
            const fs::file_status st = it->symlink_status(ec);
            if (ec) {
                detail::set_err(err, "failed inspecting workspace entry '" + entry_path.string() + "': " + ec.message());
                return std::nullopt;
            }

            if (fs::is_symlink(st)) {
                fs::path resolved = fs::canonical(entry_path, ec);
                if (ec) {
                    detail::set_err(err, "broken symlink inside workspace rejected fail-closed: " + entry_path.string());
                    return std::nullopt;
                }
                if (!is_path_contained_in(resolved, ws_canon)) {
                    detail::set_err(err, "escaping symlink inside workspace rejected fail-closed: " + entry_path.string());
                    return std::nullopt;
                }
                if (fs::is_directory(resolved, ec) || ec) {
                    detail::set_err(err, "directory symlink inside workspace rejected fail-closed: " + entry_path.string());
                    return std::nullopt;
                }
                if (!fs::is_regular_file(resolved, ec) || ec) {
                    detail::set_err(err, "non-regular symlink inside workspace rejected fail-closed: " + entry_path.string());
                    return std::nullopt;
                }
                const std::string rel = entry_path.lexically_relative(ws_canon).generic_string();
                if (rel == "telos.workspace.json" || ends_with(rel, ".telos") || ends_with(rel, ".telos.json")) {
                    files.emplace_back(rel, resolved);
                }
                continue;
            }

            if (fs::is_directory(st)) {
                const std::string name = entry_path.filename().string();
                if (name == ".git" || name == ".telos_ws" || name == ".telos_cache") {
                    continue;
                }
                dir_stack.push_back(entry_path);
                continue;
            }

            if (!fs::is_regular_file(st)) {
                continue;
            }

            const std::string rel = entry_path.lexically_relative(ws_canon).generic_string();
            if (rel == "telos.workspace.json" || ends_with(rel, ".telos") || ends_with(rel, ".telos.json")) {
                files.emplace_back(rel, entry_path);
            }
        }
    }

    std::sort(files.begin(), files.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    bool saw_workspace_json = false;
    size_t module_file_count = 0;

    UniqueEvpMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        ERR_clear_error();
        detail::set_err(err, "EVP_DigestInit_ex failed computing ast_sha256");
        return std::nullopt;
    }

    for (const auto& [rel, full_path] : files) {
        if (detail::has_nul(rel)) {
            detail::set_err(err, "workspace relative path contains NUL");
            return std::nullopt;
        }
        auto bytes = read_regular_file_bytes(full_path, kMaxAstFileBytes, /*allow_empty=*/true, err);
        if (!bytes) return std::nullopt;

        if (rel == "telos.workspace.json") {
            saw_workspace_json = true;
            // Opportunistically extract workspace_name for default module_or_bundle.
            JsonValue ws_doc;
            std::string parse_err;
            GenericJsonParser jp(std::string_view(reinterpret_cast<const char*>(bytes->data()), bytes->size()));
            if (jp.parse(ws_doc, &parse_err)) {
                if (const auto* wn = ws_doc.find("workspace_name"); wn && wn->is_string() && !wn->as_string()->empty()) {
                    out_ws_name = *wn->as_string();
                }
            }
        } else {
            ++module_file_count;
        }

        const std::string len_str = std::to_string(bytes->size());
        const uint8_t nul = 0u;
        if (EVP_DigestUpdate(ctx.get(), rel.data(), rel.size()) != 1 ||
            EVP_DigestUpdate(ctx.get(), &nul, 1u) != 1 ||
            EVP_DigestUpdate(ctx.get(), len_str.data(), len_str.size()) != 1 ||
            EVP_DigestUpdate(ctx.get(), &nul, 1u) != 1 ||
            (!bytes->empty() && EVP_DigestUpdate(ctx.get(), bytes->data(), bytes->size()) != 1)) {
            ERR_clear_error();
            detail::set_err(err, "EVP_DigestUpdate failed computing ast_sha256");
            return std::nullopt;
        }
    }

    if (!saw_workspace_json || module_file_count == 0u) {
        detail::set_err(err, "workspace must contain telos.workspace.json and at least one .telos/.telos.json file");
        return std::nullopt;
    }

    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1 || dlen != 32u) {
        ERR_clear_error();
        detail::set_err(err, "EVP_DigestFinal_ex failed computing ast_sha256");
        return std::nullopt;
    }
    if (out_ws_name.empty()) {
        out_ws_name = ws_canon.filename().string();
    }
    return detail::to_lower_hex(digest);
}

// ============================================================================
// Solver Name Normalization (strictly matches proofcert.cpp allowed char set)
// ============================================================================
bool is_allowed_solver_char(unsigned char c) noexcept {
    return is_ascii_alnum(c) ||
           c == '.' || c == '_' || c == ':' || c == '/' ||
           c == '@' || c == '+' || c == '-';
}

std::string sanitize_version_token(std::string_view raw) {
    std::string out;
    for (unsigned char c : raw) {
        if (is_allowed_solver_char(c)) {
            out.push_back(static_cast<char>(c));
        } else {
            break;
        }
    }
    return out;
}

std::string build_z3_solver_string(const fs::path& telos_bin) {
    SubprocessResult res;
    std::string err;
    if (run_subprocess({telos_bin.string(), "--version"}, 4096u, 4096u, 5000, res, &err) &&
        res.exit_code == 0) {
        // E.g. "telos-self 1.0.0 (Telos-in-Telos self-hosted)"
        std::string_view out(res.stdout_data);
        const size_t sp1 = out.find(' ');
        if (sp1 != std::string_view::npos) {
            std::string_view rest = out.substr(sp1 + 1u);
            const std::string ver = sanitize_version_token(rest);
            if (!ver.empty()) {
                return "z3-telos-" + ver;
            }
        }
    }
    return "z3-telos";
}

std::string normalize_cvc5_solver_string(std::string_view raw_version) {
    // E.g. "cvc5 1.5.0 [git 2a078f0 on branch HEAD]" -> "cvc5-1.5.0"
    size_t i = 0;
    while (i < raw_version.size() && (raw_version[i] == ' ' || raw_version[i] == '\t')) ++i;
    std::string_view trimmed = raw_version.substr(i);
    if (starts_with(trimmed, "cvc5 ") || starts_with(trimmed, "cvc5-")) {
        const std::string ver = sanitize_version_token(trimmed.substr(5u));
        if (!ver.empty()) {
            return "cvc5-" + ver;
        }
    }
    const std::string direct = sanitize_version_token(trimmed);
    if (starts_with(direct, "cvc5")) {
        return direct;
    }
    return "cvc5";
}

// ============================================================================
// C++20 Embedded Manifest Header Emission
// ============================================================================
void append_cpp_string_literal(std::string& out, std::string_view sv) {
    out.push_back('"');
    for (unsigned char c : sv) {
        switch (c) {
            case '\\': out.append("\\\\"); break;
            case '"': out.append("\\\""); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20u || c >= 0x7Fu) {
                    char oct[5];
                    std::snprintf(oct, sizeof(oct), "\\%03o", static_cast<unsigned>(c));
                    out.append(oct);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

bool emit_manifest_header_file(
    const fs::path& out_path,
    const pc::ProofCert& cert,
    std::span<const uint8_t> cert_bytes,
    std::string_view symbol_prefix,
    std::string* err) {
    if (!symbol_prefix.empty() && !is_valid_cpp_symbol(symbol_prefix)) {
        detail::set_err(err, "invalid C++ symbol prefix (must match ^[A-Za-z_][A-Za-z0-9_]*$)");
        return false;
    }
    if (cert_bytes.empty()) {
        detail::set_err(err, "cannot emit manifest header for empty certificate bytes");
        return false;
    }

    std::string hdr;
    hdr.reserve(1024u + cert_bytes.size() * 6u);
    hdr.append("// AUTO-GENERATED BY dendron-proofcert emit-manifest-header — DO NOT EDIT.\n");
    hdr.append("#pragma once\n\n");
    hdr.append("#include <cstddef>\n");
    hdr.append("#include <cstdint>\n");
    hdr.append("#include <span>\n");
    hdr.append("#include <string_view>\n\n");
    hdr.append("namespace dendron::proofcert::embedded {\n\n");

    const std::string sym(symbol_prefix);
    hdr.append("inline constexpr std::string_view k");
    hdr.append(sym);
    hdr.append("ModuleName = ");
    append_cpp_string_literal(hdr, cert.module_or_bundle);
    hdr.append(";\n");

    hdr.append("inline constexpr std::string_view k");
    hdr.append(sym);
    hdr.append("ArtifactSha256 = ");
    append_cpp_string_literal(hdr, cert.artifact_sha256);
    hdr.append(";\n");

    hdr.append("inline constexpr std::string_view k");
    hdr.append(sym);
    hdr.append("Tier = ");
    append_cpp_string_literal(hdr, pc::tier_to_string(cert.tier));
    hdr.append(";\n");

    hdr.append("inline constexpr uint8_t k");
    hdr.append(sym);
    hdr.append("CertBytes[] = {\n");

    static constexpr char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < cert_bytes.size(); ++i) {
        if ((i % 12u) == 0u) {
            hdr.append("    ");
        }
        hdr.append("0x");
        hdr.push_back(kHex[(cert_bytes[i] >> 4u) & 0x0Fu]);
        hdr.push_back(kHex[cert_bytes[i] & 0x0Fu]);
        if (i + 1u < cert_bytes.size()) {
            hdr.push_back(',');
            if ((i % 12u) == 11u) {
                hdr.push_back('\n');
            } else {
                hdr.push_back(' ');
            }
        } else {
            hdr.push_back('\n');
        }
    }
    hdr.append("};\n");

    hdr.append("inline constexpr std::size_t k");
    hdr.append(sym);
    hdr.append("CertLen = sizeof(k");
    hdr.append(sym);
    hdr.append("CertBytes);\n");

    hdr.append("inline constexpr std::span<const uint8_t> k");
    hdr.append(sym);
    hdr.append("CertSpan{k");
    hdr.append(sym);
    hdr.append("CertBytes, k");
    hdr.append(sym);
    hdr.append("CertLen};\n\n");

    hdr.append("}  // namespace dendron::proofcert::embedded\n");

    return atomic_write_file(
        out_path,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size()),
        0644,
        err);
}

// ============================================================================
// Specular JSON Parser (strict 6-field SpecularVerdict)
// ============================================================================
bool parse_specular_file(const fs::path& path, pc::SpecularVerdict& out, std::string* err) {
    auto raw = read_regular_file_bytes(path, detail::kMaxCodecBytes, /*allow_empty=*/false, err);
    if (!raw) return false;

    JsonValue doc;
    GenericJsonParser jp(std::string_view(reinterpret_cast<const char*>(raw->data()), raw->size()));
    if (!jp.parse(doc, err)) return false;

    const auto* obj = doc.as_object();
    if (!obj) {
        detail::set_err(err, "specular JSON root must be an object");
        return false;
    }

    auto require_str = [&](std::string_view key, std::string& dst) -> bool {
        const auto* v = doc.find(key);
        if (!v || !v->is_string()) {
            detail::set_err(err, "specular JSON missing or non-string field: " + std::string(key));
            return false;
        }
        dst = *v->as_string();
        return true;
    };
    auto require_bool = [&](std::string_view key, bool& dst) -> bool {
        const auto* v = doc.find(key);
        if (!v || !v->is_bool()) {
            detail::set_err(err, "specular JSON missing or non-bool field: " + std::string(key));
            return false;
        }
        dst = *v->as_bool();
        return true;
    };
    auto require_i64 = [&](std::string_view key, int64_t& dst) -> bool {
        const auto* v = doc.find(key);
        if (!v || !v->is_i64()) {
            detail::set_err(err, "specular JSON missing or non-integer field: " + std::string(key));
            return false;
        }
        dst = *v->as_i64();
        return true;
    };

    out = pc::SpecularVerdict{};
    if (!require_str("protocol", out.protocol) ||
        !require_bool("loop_b_ok", out.loop_b_ok) ||
        !require_i64("distinct_states", out.distinct_states) ||
        !require_bool("loop_a_ok", out.loop_a_ok) ||
        !require_str("trace_actions", out.trace_actions) ||
        !require_bool("telos_replay_ok", out.telos_replay_ok)) {
        return false;
    }
    out.present = true;
    return true;
}

// ============================================================================
// Subcommand 1: keygen
// ============================================================================
int cmd_keygen(int argc, char** argv) {
    std::string out_priv;
    std::string out_pub;
    std::string key_id;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        auto take_val = [&](std::string& dst, std::string_view flag) -> bool {
            if (!dst.empty()) {
                std::cerr << "error: duplicate flag " << flag << "\n";
                return false;
            }
            if (i + 1 >= argc) {
                std::cerr << "error: missing value for " << flag << "\n";
                return false;
            }
            const std::string_view val(argv[++i]);
            if (!is_valid_path_arg(val)) {
                std::cerr << "error: invalid empty value for " << flag << "\n";
                return false;
            }
            dst.assign(val);
            return true;
        };
        if (arg == "--out-priv") {
            if (!take_val(out_priv, arg)) return 1;
        } else if (arg == "--out-pub") {
            if (!take_val(out_pub, arg)) return 1;
        } else if (arg == "--key-id") {
            if (!take_val(key_id, arg)) return 1;
        } else {
            std::cerr << "error: unknown flag for keygen: " << arg << "\n";
            return 1;
        }
    }

    if (out_priv.empty() || out_pub.empty() || key_id.empty()) {
        std::cerr << "usage: dendron-proofcert keygen --out-priv <priv.pem> --out-pub <pub.pem> --key-id <id>\n";
        return 1;
    }
    if (!is_valid_key_id(key_id)) {
        std::cerr << "error: invalid --key-id\n";
        return 1;
    }

    std::error_code ec;
    const fs::path priv_path(out_priv);
    const fs::path pub_path(out_pub);
    if (fs::weakly_canonical(priv_path, ec) == fs::weakly_canonical(pub_path, ec) && !ec) {
        std::cerr << "error: --out-priv and --out-pub must be distinct paths\n";
        return 1;
    }

    std::string err;
    auto kp = pc::generate_ed25519_keypair(&err);
    if (!kp) {
        std::cerr << "error: keygen failed: " << err << "\n";
        return 1;
    }

    if (!atomic_write_file(
            priv_path,
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(kp->private_key_pem.data()),
                kp->private_key_pem.size()),
            0600,
            &err)) {
        std::cerr << "error: failed writing private key: " << err << "\n";
        return 1;
    }

    if (!atomic_write_file(
            pub_path,
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(kp->public_key_pem.data()),
                kp->public_key_pem.size()),
            0644,
            &err)) {
        remove_stale_regular_file(priv_path);
        std::cerr << "error: failed writing public key: " << err << "\n";
        return 1;
    }

    std::cout << "keygen ok: key_id=" << key_id << " pubkey_hex=" << kp->public_key_hex << "\n";
    return 0;
}

// ============================================================================
// Subcommand 2: issue
// ============================================================================
int cmd_issue(int argc, char** argv) {
    std::string workspace;
    std::string artifact;
    std::string tier_str;
    std::string priv_key_path;
    std::string key_id;
    std::string out_path;
    std::string format;
    std::string module_name;
    std::string telos_bin_arg;
    std::string cvc5_bin_arg;
    std::string dual_script_arg;
    std::string specular_json_path;
    std::string emit_manifest_hdr;
    std::string manifest_symbol;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        auto take_val = [&](std::string& dst, std::string_view flag) -> bool {
            if (!dst.empty()) {
                std::cerr << "error: duplicate flag " << flag << "\n";
                return false;
            }
            if (i + 1 >= argc) {
                std::cerr << "error: missing value for " << flag << "\n";
                return false;
            }
            const std::string_view val(argv[++i]);
            if (!is_valid_path_arg(val)) {
                std::cerr << "error: invalid empty value for " << flag << "\n";
                return false;
            }
            dst.assign(val);
            return true;
        };

        if (arg == "--workspace") { if (!take_val(workspace, arg)) return 1; }
        else if (arg == "--artifact") { if (!take_val(artifact, arg)) return 1; }
        else if (arg == "--tier") { if (!take_val(tier_str, arg)) return 1; }
        else if (arg == "--priv-key") { if (!take_val(priv_key_path, arg)) return 1; }
        else if (arg == "--key-id") { if (!take_val(key_id, arg)) return 1; }
        else if (arg == "--out") { if (!take_val(out_path, arg)) return 1; }
        else if (arg == "--format") { if (!take_val(format, arg)) return 1; }
        else if (arg == "--module") { if (!take_val(module_name, arg)) return 1; }
        else if (arg == "--telos-bin") { if (!take_val(telos_bin_arg, arg)) return 1; }
        else if (arg == "--cvc5-bin") { if (!take_val(cvc5_bin_arg, arg)) return 1; }
        else if (arg == "--dual-solver-script") { if (!take_val(dual_script_arg, arg)) return 1; }
        else if (arg == "--specular-json") { if (!take_val(specular_json_path, arg)) return 1; }
        else if (arg == "--emit-manifest-header") { if (!take_val(emit_manifest_hdr, arg)) return 1; }
        else if (arg == "--manifest-symbol") { if (!take_val(manifest_symbol, arg)) return 1; }
        else {
            std::cerr << "error: unknown flag for issue: " << arg << "\n";
            return 1;
        }
    }

    if (workspace.empty() || artifact.empty() || tier_str.empty() ||
        priv_key_path.empty() || key_id.empty() || out_path.empty()) {
        std::cerr << "usage: dendron-proofcert issue --workspace <dir> --artifact <file> "
                     "--tier <verified_safe|proven_policy|proven_kernel> --priv-key <priv.pem> "
                     "--key-id <id> --out <out.proofcert> [options]\n";
        return 1;
    }

    const fs::path out_cert_path(out_path);
    const fs::path out_manifest_path(emit_manifest_hdr);
    auto fail_issue = [&](const std::string& msg) {
        remove_stale_regular_file(out_cert_path);
        if (!emit_manifest_hdr.empty()) {
            remove_stale_regular_file(out_manifest_path);
        }
        std::cerr << "error: " << msg << "\n";
        return 1;
    };

    const auto tier = pc::tier_from_string(tier_str);
    if (!tier) {
        return fail_issue("invalid --tier '" + tier_str + "' (expected verified_safe|proven_policy|proven_kernel)");
    }
    if (!is_valid_key_id(key_id)) {
        return fail_issue("invalid --key-id");
    }
    if (!module_name.empty() && !is_valid_module_name(module_name)) {
        return fail_issue("invalid --module identifier '" + module_name + "'");
    }
    if (!manifest_symbol.empty() && !is_valid_cpp_symbol(manifest_symbol)) {
        return fail_issue("invalid --manifest-symbol '" + manifest_symbol + "'");
    }

    bool use_json_format = false;
    if (format.empty()) {
        use_json_format = ends_with(out_path, ".json");
    } else if (format == "morphe") {
        use_json_format = false;
    } else if (format == "json") {
        use_json_format = true;
    } else {
        return fail_issue("invalid --format '" + format + "' (expected morphe|json)");
    }

    std::string err;

    // Load and validate private key early (fail fast before running solvers).
    SecretString priv_key_pem;
    if (!read_secret_file(fs::path(priv_key_path), kMaxPemBytes, priv_key_pem, &err)) {
        return fail_issue(err);
    }
    auto self_trust_key = derive_trusted_key_from_privkey(key_id, priv_key_pem.view(), &err);
    if (!self_trust_key) {
        return fail_issue(err);
    }

    // b. Hash --artifact.
    auto artifact_sha = pc::sha256_file_hex(fs::path(artifact), &err);
    if (!artifact_sha) {
        return fail_issue("failed hashing --artifact: " + err);
    }

    // c. Compute deterministic ast_sha256 over workspace sources.
    std::string detected_ws_name;
    auto ast_sha = compute_workspace_ast_sha256(fs::path(workspace), detected_ws_name, &err);
    if (!ast_sha) {
        return fail_issue("failed computing workspace ast_sha256: " + err);
    }

    // d. Create secure temp dir for --emit-smt2.
    auto tmp_smt2 = ScopedTempDir::create("dendron_proofcert_smt2", &err);
    if (!tmp_smt2) {
        return fail_issue(err);
    }

    // e. Auto-discover telos and run `telos ws verify --dir <ws_dir> --emit-smt2 <tmp_smt2> --json`.
    auto telos_bin = discover_telos_bin(telos_bin_arg, &err);
    if (!telos_bin) {
        return fail_issue(err);
    }

    std::error_code ec;
    const fs::path ws_canon = fs::canonical(fs::path(workspace), ec);
    if (ec) {
        return fail_issue("failed canonicalizing --workspace");
    }

    SubprocessResult verify_res;
    if (!run_subprocess(
            {telos_bin->string(), "ws", "verify",
             "--dir", ws_canon.string(),
             "--emit-smt2", tmp_smt2->path().string(),
             "--json"},
            kMaxSubprocStdout, kMaxSubprocStderr, kDefaultSubprocTimeoutMs,
            verify_res, &err)) {
        return fail_issue("telos ws verify execution failed: " + err);
    }
    if (verify_res.exit_code != 0) {
        return fail_issue("telos ws verify failed (exit " + std::to_string(verify_res.exit_code) + "): " +
                          cap_message(!verify_res.stderr_data.empty() ? verify_res.stderr_data : verify_res.stdout_data));
    }

    JsonValue verify_doc;
    {
        GenericJsonParser jp(verify_res.stdout_data);
        if (!jp.parse(verify_doc, &err) || !verify_doc.is_object()) {
            return fail_issue("failed parsing telos ws verify JSON: " + err);
        }
    }
    const auto* v_ok = verify_doc.find("ok");
    if (!v_ok || !v_ok->is_bool() || !*v_ok->as_bool()) {
        return fail_issue("telos ws verify reported ok != true");
    }
    if (const auto* diags = verify_doc.find("diagnostics"); diags != nullptr) {
        if (!diags->is_array() || !diags->as_array()->empty()) {
            return fail_issue("telos ws verify reported non-empty diagnostics");
        }
    }

    int64_t vcs_passed = 0;
    int64_t vcs_failed = 0;
    if (const auto* rep = verify_doc.find("report"); rep != nullptr) {
        if (!rep->is_object()) {
            return fail_issue("telos ws verify report is not an object");
        }
        const auto* rp = rep->find("vc_checks_passed");
        const auto* rf = rep->find("vc_checks_failed");
        if (!rp || !rp->is_i64() || !rf || !rf->is_i64()) {
            return fail_issue("telos ws verify report missing integer vc_checks_passed/vc_checks_failed");
        }
        vcs_passed = *rp->as_i64();
        vcs_failed = *rf->as_i64();
        if (const auto* top_vp = verify_doc.find("vc_checks_passed"); top_vp != nullptr) {
            if (!top_vp->is_i64() || *top_vp->as_i64() != vcs_passed) {
                return fail_issue("telos ws verify top-level vc_checks_passed disagrees with report");
            }
        }
    } else {
        const auto* vp = verify_doc.find("vc_checks_passed");
        const auto* vf = verify_doc.find("vc_checks_failed");
        if (!vp || !vp->is_i64() || !vf || !vf->is_i64()) {
            return fail_issue("telos ws verify JSON missing integer vc_checks_passed/vc_checks_failed");
        }
        vcs_passed = *vp->as_i64();
        vcs_failed = *vf->as_i64();
    }

    if (vcs_failed != 0 || vcs_passed <= 0) {
        return fail_issue("telos ws verify failed VC invariants (passed=" + std::to_string(vcs_passed) +
                          ", failed=" + std::to_string(vcs_failed) + ")");
    }

    if (!module_name.empty()) {
        const auto* mrs = verify_doc.find("module_reports");
        if (!mrs || !mrs->is_object()) {
            return fail_issue("telos ws verify JSON missing module_reports object");
        }
        const auto* mr = mrs->find(module_name);
        if (!mr || !mr->is_object()) {
            return fail_issue("module '" + module_name + "' not found in telos ws verify module_reports");
        }
        const auto* mok = mr->find("ok");
        if (!mok || !mok->is_bool() || !*mok->as_bool()) {
            return fail_issue("module '" + module_name + "' did not pass verification");
        }
    }

    std::vector<std::string> solvers;
    solvers.push_back(build_z3_solver_string(*telos_bin));

    // f. Strictly parse <tmp_smt2>/manifest.json and compute module-scoped digest/count when --module is set.
    std::string smt2_bundle_sha;
    int64_t expected_vc_count = 0;
    {
        auto manifest_bytes = read_regular_file_bytes(
            tmp_smt2->path() / "manifest.json",
            detail::kMaxCodecBytes,
            /*allow_empty=*/false,
            &err);
        if (!manifest_bytes) {
            return fail_issue("failed reading emitted manifest.json: " + err);
        }
        JsonValue mdoc;
        GenericJsonParser jp(std::string_view(
            reinterpret_cast<const char*>(manifest_bytes->data()), manifest_bytes->size()));
        if (!jp.parse(mdoc, &err) || !mdoc.is_object()) {
            return fail_issue("invalid manifest.json: " + err);
        }
        const auto* sv = mdoc.find("schema_version");
        const auto* alg = mdoc.find("digest_alg");
        const auto* sha = mdoc.find("smt2_bundle_sha256");
        const auto* files_val = mdoc.find("files");
        if (!sv || !sv->is_i64() || *sv->as_i64() != 1 ||
            !alg || !alg->is_string() || *alg->as_string() != "sha256" ||
            !sha || !sha->is_string() || !detail::is_lower_hex(*sha->as_string(), 64u) ||
            !files_val || !files_val->is_array() || files_val->as_array()->empty()) {
            return fail_issue("manifest.json failed schema/digest/files validation");
        }

        std::vector<std::string> manifest_files;
        std::set<std::string> seen_files;
        manifest_files.reserve(files_val->as_array()->size());
        for (const auto& item : *files_val->as_array()) {
            if (!item.is_string()) {
                return fail_issue("manifest.json files entry is not a string");
            }
            const std::string& fn = *item.as_string();
            if (fn.empty() || detail::has_nul(fn) ||
                fn.find('/') != std::string::npos || fn.find('\\') != std::string::npos ||
                fn == "." || fn == ".." || !ends_with(fn, ".smt2")) {
                return fail_issue("manifest.json contains invalid relative .smt2 filename: " + fn);
            }
            if (!seen_files.insert(fn).second) {
                return fail_issue("manifest.json contains duplicate filename: " + fn);
            }
            manifest_files.push_back(fn);
        }

        if (module_name.empty()) {
            smt2_bundle_sha = *sha->as_string();
            expected_vc_count = static_cast<int64_t>(manifest_files.size());
        } else {
            const std::string mod_prefix = module_name + "__";
            std::vector<std::string> filtered_files;
            for (const auto& fn : manifest_files) {
                if (starts_with(fn, mod_prefix)) {
                    filtered_files.push_back(fn);
                }
            }
            if (filtered_files.empty()) {
                return fail_issue("no emitted .smt2 VCs found matching module '" + module_name + "'");
            }

            // Canonical framing matching dual_solver_check.py: <filename>\0<dec_len>\0<bytes>.
            UniqueEvpMdCtx mctx(EVP_MD_CTX_new());
            if (!mctx || EVP_DigestInit_ex(mctx.get(), EVP_sha256(), nullptr) != 1) {
                ERR_clear_error();
                return fail_issue("EVP_DigestInit_ex failed computing module smt2_bundle_sha256");
            }
            const uint8_t nul = 0u;
            for (const auto& fn : filtered_files) {
                auto fbytes = read_regular_file_bytes(
                    tmp_smt2->path() / fn, kMaxAstFileBytes, /*allow_empty=*/false, &err);
                if (!fbytes) {
                    return fail_issue("failed reading emitted .smt2 file '" + fn + "': " + err);
                }
                const std::string len_str = std::to_string(fbytes->size());
                if (EVP_DigestUpdate(mctx.get(), fn.data(), fn.size()) != 1 ||
                    EVP_DigestUpdate(mctx.get(), &nul, 1u) != 1 ||
                    EVP_DigestUpdate(mctx.get(), len_str.data(), len_str.size()) != 1 ||
                    EVP_DigestUpdate(mctx.get(), &nul, 1u) != 1 ||
                    EVP_DigestUpdate(mctx.get(), fbytes->data(), fbytes->size()) != 1) {
                    ERR_clear_error();
                    return fail_issue("EVP_DigestUpdate failed computing module smt2_bundle_sha256");
                }
            }
            std::array<uint8_t, 32> digest{};
            unsigned int dlen = 0;
            if (EVP_DigestFinal_ex(mctx.get(), digest.data(), &dlen) != 1 || dlen != 32u) {
                ERR_clear_error();
                return fail_issue("EVP_DigestFinal_ex failed computing module smt2_bundle_sha256");
            }
            smt2_bundle_sha = detail::to_lower_hex(digest);
            expected_vc_count = static_cast<int64_t>(filtered_files.size());
            vcs_passed = expected_vc_count;
        }
    }

    // g. Run `telos ws explain --dir <ws_dir> [--module <name>] --max-examples 0 --max-rejected 0 --json`.
    std::vector<std::string> explain_argv = {
        telos_bin->string(), "ws", "explain",
        "--dir", ws_canon.string(),
    };
    if (!module_name.empty()) {
        explain_argv.emplace_back("--module");
        explain_argv.push_back(module_name);
    }
    explain_argv.emplace_back("--max-examples");
    explain_argv.emplace_back("0");
    explain_argv.emplace_back("--max-rejected");
    explain_argv.emplace_back("0");
    explain_argv.emplace_back("--json");

    SubprocessResult explain_res;
    if (!run_subprocess(
            explain_argv,
            kMaxSubprocStdout, kMaxSubprocStderr, kDefaultSubprocTimeoutMs,
            explain_res, &err)) {
        return fail_issue("telos ws explain execution failed: " + err);
    }
    if (explain_res.exit_code != 0) {
        return fail_issue("telos ws explain failed (exit " + std::to_string(explain_res.exit_code) + "): " +
                          cap_message(!explain_res.stderr_data.empty() ? explain_res.stderr_data : explain_res.stdout_data));
    }

    JsonValue explain_doc;
    {
        GenericJsonParser jp(explain_res.stdout_data);
        if (!jp.parse(explain_doc, &err) || !explain_doc.is_object()) {
            return fail_issue("failed parsing telos ws explain JSON: " + err);
        }
    }
    const auto* ex_ok = explain_doc.find("ok");
    const auto* ex_fns = explain_doc.find("functions");
    if (!ex_ok || !ex_ok->is_bool() || !*ex_ok->as_bool() || !ex_fns || !ex_fns->is_array()) {
        return fail_issue("telos ws explain JSON reported failure or missing functions array");
    }

    pc::StrengthSummary strength{};
    std::set<std::string> contracted_tcb_keys;
    std::set<std::string> uncontracted_tcb_keys;
    int64_t raw_uncontracted_sum = 0;
    int64_t matched_fn_count = 0;

    for (const auto& fn_val : *ex_fns->as_array()) {
        if (!fn_val.is_object()) {
            return fail_issue("non-object function entry in telos ws explain JSON");
        }
        if (!module_name.empty()) {
            const auto* fm = fn_val.find("module_name");
            if (!fm || !fm->is_string() || *fm->as_string() != module_name) {
                continue;
            }
        }
        ++matched_fn_count;
        const auto* st_v = fn_val.find("strength");
        if (!st_v || !st_v->is_string()) {
            return fail_issue("function missing strength string in telos ws explain JSON");
        }
        const std::string& st_s = *st_v->as_string();
        if (st_s == "strong") {
            ++strength.strong;
        } else if (st_s == "partial") {
            ++strength.partial;
        } else if (st_s == "unconstrained") {
            ++strength.unconstrained;
        } else if (st_s == "vacuous" || st_s == "tautological") {
            ++strength.vacuous;
        } else {
            return fail_issue("unrecognized strength rating '" + st_s + "' in telos ws explain JSON");
        }

        const auto* unc_cnt = fn_val.find("tcb_uncontracted_count");
        if (!unc_cnt || !unc_cnt->is_i64() || *unc_cnt->as_i64() < 0) {
            return fail_issue("function missing valid tcb_uncontracted_count in telos ws explain JSON");
        }
        raw_uncontracted_sum += *unc_cnt->as_i64();

        const auto* tcb_arr = fn_val.find("tcb_assumptions");
        if (!tcb_arr || !tcb_arr->is_array()) {
            return fail_issue("function missing tcb_assumptions array in telos ws explain JSON");
        }
        for (const auto& a_val : *tcb_arr->as_array()) {
            if (!a_val.is_object()) {
                return fail_issue("non-object entry in tcb_assumptions");
            }
            const auto* has_c = a_val.find("has_contract");
            const auto* sym_v = a_val.find("symbol");
            if (!has_c || !has_c->is_bool() || !sym_v || !sym_v->is_string()) {
                return fail_issue("malformed tcb_assumptions entry");
            }
            std::string dedup_key;
            if (const auto* k = a_val.find("kind"); k && k->is_string()) dedup_key += *k->as_string();
            dedup_key.push_back('\x1f');
            if (const auto* m = a_val.find("module_name"); m && m->is_string()) dedup_key += *m->as_string();
            dedup_key.push_back('\x1f');
            dedup_key += *sym_v->as_string();
            dedup_key.push_back('\x1f');
            if (const auto* cn = a_val.find("c_name"); cn && cn->is_string()) dedup_key += *cn->as_string();

            if (*has_c->as_bool()) {
                contracted_tcb_keys.insert(std::move(dedup_key));
            } else {
                uncontracted_tcb_keys.insert(std::move(dedup_key));
            }
        }
    }

    if (!module_name.empty() && matched_fn_count == 0) {
        return fail_issue("module '" + module_name + "' matched 0 functions in telos ws explain JSON");
    }

    pc::TcbExternSummary tcb_externs{};
    tcb_externs.contracted = static_cast<int64_t>(contracted_tcb_keys.size());
    tcb_externs.uncontracted = static_cast<int64_t>(uncontracted_tcb_keys.size());
    if (tcb_externs.uncontracted == 0 && raw_uncontracted_sum > 0) {
        tcb_externs.uncontracted = raw_uncontracted_sum;
    }

    // h. Dual-solver cvc5 check if proven_policy / proven_kernel or explicit --cvc5-bin / --dual-solver-script.
    const bool run_dual_solver =
        (*tier == pc::ProofTier::ProvenPolicy ||
         *tier == pc::ProofTier::ProvenKernel ||
         !cvc5_bin_arg.empty() ||
         !dual_script_arg.empty());

    if (run_dual_solver) {
        auto script_path = discover_dual_solver_script(dual_script_arg, &err);
        if (!script_path) {
            return fail_issue(err);
        }
        auto cvc5_path = discover_cvc5_bin(cvc5_bin_arg, *script_path, &err);
        if (!cvc5_path) {
            return fail_issue(err);
        }

        std::vector<std::string> dual_argv = {
            "python3",
            script_path->string(),
            "--smt2-dir", tmp_smt2->path().string(),
            "--cvc5", cvc5_path->string(),
            "--json",
        };
        if (!module_name.empty()) {
            dual_argv.emplace_back("--filter-prefix");
            dual_argv.push_back(module_name + "__");
        }

        SubprocessResult dual_res;
        if (!run_subprocess(
                dual_argv,
                kMaxSubprocStdout, kMaxSubprocStderr, kDefaultSubprocTimeoutMs,
                dual_res, &err)) {
            return fail_issue("dual_solver_check execution failed: " + err);
        }
        if (dual_res.exit_code != 0) {
            return fail_issue("dual_solver_check (cvc5) failed (exit " + std::to_string(dual_res.exit_code) + "): " +
                              cap_message(!dual_res.stdout_data.empty() ? dual_res.stdout_data : dual_res.stderr_data));
        }

        JsonValue dual_doc;
        {
            GenericJsonParser jp(dual_res.stdout_data);
            if (!jp.parse(dual_doc, &err) || !dual_doc.is_object()) {
                return fail_issue("failed parsing dual_solver_check JSON: " + err);
            }
        }
        const auto* d_ok = dual_doc.find("ok");
        const auto* d_chk = dual_doc.find("checked");
        const auto* d_unsat = dual_doc.find("unsat");
        const auto* d_dis = dual_doc.find("disagreements");
        const auto* d_ver = dual_doc.find("solver_version");
        const auto* d_sha = dual_doc.find("smt2_bundle_sha256");
        if (!d_ok || !d_ok->is_bool() || !*d_ok->as_bool() ||
            !d_chk || !d_chk->is_i64() || *d_chk->as_i64() <= 0 ||
            !d_unsat || !d_unsat->is_i64() || *d_unsat->as_i64() != *d_chk->as_i64() ||
            !d_dis || !d_dis->is_array() || !d_dis->as_array()->empty() ||
            !d_sha || !d_sha->is_string() || !detail::is_lower_hex(*d_sha->as_string(), 64u)) {
            return fail_issue("dual_solver_check (cvc5) did not satisfy fail-closed unsat invariants");
        }
        if (*d_chk->as_i64() != expected_vc_count) {
            return fail_issue("dual_solver_check checked count (" + std::to_string(*d_chk->as_i64()) +
                              ") disagrees with expected VC count (" + std::to_string(expected_vc_count) + ")");
        }
        if (*d_sha->as_string() != smt2_bundle_sha) {
            return fail_issue("dual_solver_check smt2_bundle_sha256 disagrees with manifest/module digest");
        }
        const std::string raw_cvc5_ver = (d_ver && d_ver->is_string()) ? *d_ver->as_string() : "";
        solvers.push_back(normalize_cvc5_solver_string(raw_cvc5_ver));
    }

    // i. Optional --specular-json.
    pc::SpecularVerdict specular{};
    if (!specular_json_path.empty()) {
        if (!parse_specular_file(fs::path(specular_json_path), specular, &err)) {
            return fail_issue("invalid --specular-json: " + err);
        }
    }

    // j. Populate ProofCert, sign, and self-verify against dendron_proofcert_admit BEFORE writing.
    pc::ProofCert cert;
    cert.schema = std::string(pc::kProofCertSchema);
    cert.tier = *tier;
    cert.module_or_bundle = !module_name.empty() ? module_name : detected_ws_name;
    cert.artifact_sha256 = *artifact_sha;
    cert.ast_sha256 = *ast_sha;
    cert.smt2_bundle_sha256 = smt2_bundle_sha;
    cert.solvers = std::move(solvers);
    cert.vcs_passed = vcs_passed;
    cert.vcs_failed = vcs_failed;
    cert.strength = strength;
    cert.tcb_externs = tcb_externs;
    cert.specular = std::move(specular);
    cert.issuer_key_id = key_id;
    cert.issued_at_us = std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count();

    if (!pc::sign_proofcert(cert, priv_key_pem.view(), &err)) {
        return fail_issue("sign_proofcert failed: " + err);
    }
    priv_key_pem.clear();

    pc::VerifyOptions vopts;
    vopts.min_tier = *tier;
    vopts.require_specular = cert.specular.present;
    vopts.expected_artifact_sha256 = *artifact_sha;
    const std::array<pc::TrustedKey, 1> roots = {*self_trust_key};
    if (!pc::verify_proofcert(cert, roots, vopts, &err)) {
        return fail_issue("issued certificate rejected by proof admission gate (refusing to write output): " + err);
    }

    // k. Serialize and write atomically.
    std::vector<uint8_t> serialized_bytes;
    if (use_json_format) {
        std::string js = pc::to_json(cert);
        js.push_back('\n');
        serialized_bytes.assign(
            reinterpret_cast<const uint8_t*>(js.data()),
            reinterpret_cast<const uint8_t*>(js.data()) + js.size());
    } else {
        morphe::Buffer mbuf = pc::encode_morphe(cert);
        const auto view = mbuf.view();
        serialized_bytes.assign(view.data(), view.data() + view.size());
    }

    if (!atomic_write_file(out_cert_path, serialized_bytes, 0644, &err)) {
        return fail_issue("failed writing certificate: " + err);
    }

    if (!emit_manifest_hdr.empty()) {
        if (!emit_manifest_header_file(
                out_manifest_path, cert, serialized_bytes, manifest_symbol, &err)) {
            return fail_issue("failed writing manifest header: " + err);
        }
    }

    std::cout << "issued " << pc::tier_to_string(cert.tier)
              << " proofcert for " << cert.module_or_bundle
              << " -> " << out_path << "\n";
    return 0;
}

// ============================================================================
// Subcommand 3: verify
// ============================================================================
void print_verify_json(
    bool ok,
    std::string_view module_or_bundle,
    std::string_view tier,
    std::string_view artifact_sha256,
    std::string_view error) {
    std::string out;
    out.reserve(256);
    out.append("{\"ok\":");
    out.append(ok ? "true" : "false");
    out.append(",\"module_or_bundle\":");
    detail::append_json_escaped(out, module_or_bundle);
    out.append(",\"tier\":");
    detail::append_json_escaped(out, tier);
    out.append(",\"artifact_sha256\":");
    detail::append_json_escaped(out, artifact_sha256);
    out.append(",\"error\":");
    detail::append_json_escaped(out, error);
    out.append("}\n");
    std::cout << out;
}

int cmd_verify(int argc, char** argv) {
    std::string artifact;
    std::string cert_path;
    std::string pub_key_path;
    std::string key_id;
    std::string min_tier_str;
    bool require_specular = false;
    bool as_json = false;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        auto take_val = [&](std::string& dst, std::string_view flag) -> bool {
            if (!dst.empty()) {
                std::cerr << "error: duplicate flag " << flag << "\n";
                return false;
            }
            if (i + 1 >= argc) {
                std::cerr << "error: missing value for " << flag << "\n";
                return false;
            }
            const std::string_view val(argv[++i]);
            if (!is_valid_path_arg(val)) {
                std::cerr << "error: invalid empty value for " << flag << "\n";
                return false;
            }
            dst.assign(val);
            return true;
        };

        if (arg == "--artifact") { if (!take_val(artifact, arg)) return 1; }
        else if (arg == "--cert") { if (!take_val(cert_path, arg)) return 1; }
        else if (arg == "--pub-key") { if (!take_val(pub_key_path, arg)) return 1; }
        else if (arg == "--key-id") { if (!take_val(key_id, arg)) return 1; }
        else if (arg == "--min-tier") { if (!take_val(min_tier_str, arg)) return 1; }
        else if (arg == "--require-specular") { require_specular = true; }
        else if (arg == "--json") { as_json = true; }
        else {
            std::cerr << "error: unknown flag for verify: " << arg << "\n";
            return 1;
        }
    }

    auto fail_out = [&](std::string_view mod, std::string_view tier, std::string_view sha, std::string_view msg) {
        if (as_json) {
            print_verify_json(false, mod, tier, sha, msg);
        } else {
            std::cerr << "verify FAIL: " << msg << "\n";
        }
        return 1;
    };

    if (artifact.empty() || cert_path.empty() || pub_key_path.empty() || min_tier_str.empty()) {
        return fail_out("", "", "",
                        "usage: dendron-proofcert verify --artifact <file> --cert <file.proofcert> "
                        "--pub-key <pub.pem> [--key-id <id>] --min-tier <tier> [--require-specular] [--json]");
    }

    const auto min_tier = pc::tier_from_string(min_tier_str);
    if (!min_tier) {
        return fail_out("", "", "", "invalid --min-tier '" + min_tier_str + "'");
    }
    if (!key_id.empty() && !is_valid_key_id(key_id)) {
        return fail_out("", "", "", "invalid --key-id");
    }

    std::string err;
    auto pub_bytes = read_regular_file_bytes(fs::path(pub_key_path), kMaxPemBytes, /*allow_empty=*/false, &err);
    if (!pub_bytes) {
        return fail_out("", "", "", "failed reading --pub-key: " + err);
    }
    const std::string_view pub_pem(reinterpret_cast<const char*>(pub_bytes->data()), pub_bytes->size());

    // Hash artifact once and read/decode cert once (no TOCTOU double-read).
    auto artifact_sha = pc::sha256_file_hex(fs::path(artifact), &err);
    if (!artifact_sha) {
        return fail_out("", "", "", "failed hashing --artifact: " + err);
    }

    auto cert_bytes = read_regular_file_bytes(fs::path(cert_path), detail::kMaxCodecBytes, /*allow_empty=*/false, &err);
    if (!cert_bytes) {
        return fail_out("", "", "", "failed reading --cert: " + err);
    }
    auto decoded = pc::decode_auto(*cert_bytes, &err);
    if (!decoded) {
        return fail_out("", "", "", "failed decoding --cert: " + err);
    }

    const std::string effective_key_id = !key_id.empty() ? key_id : decoded->issuer_key_id;
    if (effective_key_id.empty()) {
        return fail_out(decoded->module_or_bundle, pc::tier_to_string(decoded->tier),
                        decoded->artifact_sha256, "certificate issuer_key_id is empty");
    }

    auto tk = pc::TrustedKey::from_pem(effective_key_id, pub_pem);
    if (!tk) {
        return fail_out(decoded->module_or_bundle, pc::tier_to_string(decoded->tier),
                        decoded->artifact_sha256, "invalid Ed25519 public key PEM");
    }

    pc::VerifyOptions vopts;
    vopts.min_tier = *min_tier;
    vopts.require_specular = require_specular;
    vopts.expected_artifact_sha256 = *artifact_sha;
    const std::array<pc::TrustedKey, 1> roots = {*tk};
    if (!pc::verify_proofcert(*decoded, roots, vopts, &err)) {
        return fail_out(decoded->module_or_bundle, pc::tier_to_string(decoded->tier),
                        decoded->artifact_sha256, err);
    }

    if (as_json) {
        print_verify_json(true, decoded->module_or_bundle, pc::tier_to_string(decoded->tier),
                          decoded->artifact_sha256, "");
    } else {
        std::cout << "verify OK: module=" << decoded->module_or_bundle
                  << " tier=" << pc::tier_to_string(decoded->tier)
                  << " artifact_sha256=" << decoded->artifact_sha256 << "\n";
    }
    return 0;
}

// ============================================================================
// Subcommand 4: inspect
// ============================================================================
int cmd_inspect(int argc, char** argv) {
    std::string cert_path;
    bool as_json = false;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--cert") {
            if (!cert_path.empty() || i + 1 >= argc) {
                std::cerr << "error: duplicate or missing value for --cert\n";
                return 1;
            }
            const std::string_view val(argv[++i]);
            if (!is_valid_path_arg(val)) {
                std::cerr << "error: empty --cert\n";
                return 1;
            }
            cert_path.assign(val);
        } else if (arg == "--json") {
            as_json = true;
        } else {
            std::cerr << "error: unknown flag for inspect: " << arg << "\n";
            return 1;
        }
    }

    if (cert_path.empty()) {
        std::cerr << "usage: dendron-proofcert inspect --cert <file.proofcert> [--json]\n";
        return 1;
    }

    std::string err;
    auto cert_bytes = read_regular_file_bytes(fs::path(cert_path), detail::kMaxCodecBytes, /*allow_empty=*/false, &err);
    if (!cert_bytes) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }
    auto cert = pc::decode_auto(*cert_bytes, &err);
    if (!cert) {
        std::cerr << "error: " << err << "\n";
        return 1;
    }

    if (as_json) {
        std::cout << pc::to_json(*cert) << "\n";
    } else {
        std::cout << "schema:             " << cert->schema << "\n"
                  << "tier:               " << pc::tier_to_string(cert->tier) << "\n"
                  << "module_or_bundle:   " << cert->module_or_bundle << "\n"
                  << "artifact_sha256:    " << cert->artifact_sha256 << "\n"
                  << "ast_sha256:         " << cert->ast_sha256 << "\n"
                  << "smt2_bundle_sha256: " << cert->smt2_bundle_sha256 << "\n"
                  << "solvers:            ";
        for (size_t i = 0; i < cert->solvers.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << cert->solvers[i];
        }
        std::cout << "\n"
                  << "vcs:                passed=" << cert->vcs_passed
                  << " failed=" << cert->vcs_failed << "\n"
                  << "strength:           strong=" << cert->strength.strong
                  << " partial=" << cert->strength.partial
                  << " unconstrained=" << cert->strength.unconstrained
                  << " vacuous=" << cert->strength.vacuous << "\n"
                  << "tcb_externs:        contracted=" << cert->tcb_externs.contracted
                  << " uncontracted=" << cert->tcb_externs.uncontracted << "\n"
                  << "specular:           " << (cert->specular.present ? cert->specular.protocol : "(none)") << "\n"
                  << "issuer_key_id:      " << cert->issuer_key_id << "\n"
                  << "issued_at_us:       " << cert->issued_at_us << "\n";
    }
    return 0;
}

// ============================================================================
// Subcommand 5: emit-manifest-header
// ============================================================================
int cmd_emit_manifest_header(int argc, char** argv) {
    std::string cert_path;
    std::string artifact;
    std::string pub_key_path;
    std::string key_id;
    std::string min_tier_str;
    std::string out_path;
    std::string symbol_prefix;
    bool require_specular = false;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        auto take_val = [&](std::string& dst, std::string_view flag) -> bool {
            if (!dst.empty()) {
                std::cerr << "error: duplicate flag " << flag << "\n";
                return false;
            }
            if (i + 1 >= argc) {
                std::cerr << "error: missing value for " << flag << "\n";
                return false;
            }
            const std::string_view val(argv[++i]);
            if (!is_valid_path_arg(val)) {
                std::cerr << "error: invalid empty value for " << flag << "\n";
                return false;
            }
            dst.assign(val);
            return true;
        };

        if (arg == "--cert") { if (!take_val(cert_path, arg)) return 1; }
        else if (arg == "--artifact") { if (!take_val(artifact, arg)) return 1; }
        else if (arg == "--pub-key") { if (!take_val(pub_key_path, arg)) return 1; }
        else if (arg == "--key-id") { if (!take_val(key_id, arg)) return 1; }
        else if (arg == "--min-tier") { if (!take_val(min_tier_str, arg)) return 1; }
        else if (arg == "--out") { if (!take_val(out_path, arg)) return 1; }
        else if (arg == "--symbol") { if (!take_val(symbol_prefix, arg)) return 1; }
        else if (arg == "--require-specular") { require_specular = true; }
        else {
            std::cerr << "error: unknown flag for emit-manifest-header: " << arg << "\n";
            return 1;
        }
    }

    if (cert_path.empty() || artifact.empty() || pub_key_path.empty() ||
        min_tier_str.empty() || out_path.empty()) {
        std::cerr << "usage: dendron-proofcert emit-manifest-header --cert <file.proofcert> "
                     "--artifact <file> --pub-key <pub.pem> [--key-id <id>] --min-tier <tier> "
                     "[--require-specular] --out <out.h> [--symbol <prefix>]\n";
        return 1;
    }

    const fs::path out_hdr_path(out_path);
    auto fail_closed = [&](std::string_view msg) {
        remove_stale_regular_file(out_hdr_path);
        std::cerr << "error: emit-manifest-header: " << msg << "\n";
        return 1;
    };

    const auto min_tier = pc::tier_from_string(min_tier_str);
    if (!min_tier) {
        return fail_closed("invalid --min-tier '" + min_tier_str + "'");
    }
    if (!key_id.empty() && !is_valid_key_id(key_id)) {
        return fail_closed("invalid --key-id");
    }
    if (!symbol_prefix.empty() && !is_valid_cpp_symbol(symbol_prefix)) {
        return fail_closed("invalid --symbol (must match ^[A-Za-z_][A-Za-z0-9_]*$)");
    }

    std::string err;
    auto pub_bytes = read_regular_file_bytes(fs::path(pub_key_path), kMaxPemBytes, /*allow_empty=*/false, &err);
    if (!pub_bytes) {
        return fail_closed("failed reading --pub-key: " + err);
    }
    const std::string_view pub_pem(reinterpret_cast<const char*>(pub_bytes->data()), pub_bytes->size());

    auto artifact_sha = pc::sha256_file_hex(fs::path(artifact), &err);
    if (!artifact_sha) {
        return fail_closed("failed hashing --artifact: " + err);
    }

    auto cert_bytes = read_regular_file_bytes(fs::path(cert_path), detail::kMaxCodecBytes, /*allow_empty=*/false, &err);
    if (!cert_bytes) {
        return fail_closed("failed reading --cert: " + err);
    }

    auto cert = pc::decode_auto(*cert_bytes, &err);
    if (!cert) {
        return fail_closed("failed decoding --cert: " + err);
    }

    const std::string effective_key_id = !key_id.empty() ? key_id : cert->issuer_key_id;
    if (effective_key_id.empty()) {
        return fail_closed("certificate issuer_key_id is empty");
    }

    auto tk = pc::TrustedKey::from_pem(effective_key_id, pub_pem);
    if (!tk) {
        return fail_closed("invalid Ed25519 public key PEM");
    }

    pc::VerifyOptions vopts;
    vopts.min_tier = *min_tier;
    vopts.require_specular = require_specular;
    vopts.expected_artifact_sha256 = *artifact_sha;
    const std::array<pc::TrustedKey, 1> roots = {*tk};
    if (!pc::verify_proofcert(*cert, roots, vopts, &err)) {
        return fail_closed("verification failed: " + err);
    }

    if (!emit_manifest_header_file(out_hdr_path, *cert, *cert_bytes, symbol_prefix, &err)) {
        return fail_closed("failed writing manifest header: " + err);
    }

    std::cout << "emitted verified manifest header -> " << out_path << "\n";
    return 0;
}

void print_usage() {
    std::cerr << "Usage: dendron-proofcert <subcommand> [options]\n"
              << "Subcommands:\n"
              << "  keygen                Generate an Ed25519 issuer keypair\n"
              << "  issue                 Verify workspace, run dual-solver, and sign a ProofCert\n"
              << "  verify                Verify an artifact against a ProofCert and pinned public key\n"
              << "  inspect               Decode and inspect a Morphe or JSON ProofCert\n"
              << "  emit-manifest-header  Verify and emit an embedded C++20 manifest header\n";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }
    const std::string_view cmd(argv[1]);
    if (cmd == "keygen") return cmd_keygen(argc, argv);
    if (cmd == "issue") return cmd_issue(argc, argv);
    if (cmd == "verify") return cmd_verify(argc, argv);
    if (cmd == "inspect") return cmd_inspect(argc, argv);
    if (cmd == "emit-manifest-header") return cmd_emit_manifest_header(argc, argv);
    if (cmd == "--help" || cmd == "-h") {
        print_usage();
        return 0;
    }
    std::cerr << "error: unknown subcommand '" << cmd << "'\n";
    print_usage();
    return 1;
}
