#pragma once

#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace dendron::proofcert::detail {

inline constexpr size_t kMaxCodecBytes = 4u * 1024u * 1024u;  // 4 MiB

inline void set_err(std::string* err, std::string_view msg) {
    if (err != nullptr) {
        err->assign(msg.data(), msg.size());
    }
}

inline bool has_nul(std::string_view sv) noexcept {
    return sv.find('\0') != std::string_view::npos;
}

inline std::string to_lower_hex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(bytes.size() * 2u);
    for (size_t i = 0; i < bytes.size(); ++i) {
        out[i * 2u] = kHex[(bytes[i] >> 4u) & 0x0Fu];
        out[i * 2u + 1u] = kHex[bytes[i] & 0x0Fu];
    }
    return out;
}

inline int lower_hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    return -1;
}

inline int any_hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

inline bool is_lower_hex(std::string_view sv, size_t expected_len) noexcept {
    if (sv.size() != expected_len) return false;
    for (char c : sv) {
        if (lower_hex_nibble(c) < 0) return false;
    }
    return true;
}

inline bool decode_lower_hex(std::string_view sv, uint8_t* out, size_t out_len) noexcept {
    if (sv.size() != out_len * 2u) return false;
    for (size_t i = 0; i < out_len; ++i) {
        const int hi = lower_hex_nibble(sv[i * 2u]);
        const int lo = lower_hex_nibble(sv[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

inline bool decode_any_hex(std::string_view sv, uint8_t* out, size_t out_len) noexcept {
    if (sv.size() != out_len * 2u) return false;
    for (size_t i = 0; i < out_len; ++i) {
        const int hi = any_hex_nibble(sv[i * 2u]);
        const int lo = any_hex_nibble(sv[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

inline void append_u8(std::vector<uint8_t>& buf, uint8_t v) {
    buf.push_back(v);
}

inline void append_u64_le(std::vector<uint8_t>& buf, uint64_t v) {
    for (unsigned i = 0; i < 8u; ++i) {
        buf.push_back(static_cast<uint8_t>((v >> (i * 8u)) & 0xFFu));
    }
}

inline void append_i64_le(std::vector<uint8_t>& buf, int64_t v) {
    append_u64_le(buf, static_cast<uint64_t>(v));
}

inline void append_len_prefixed(std::vector<uint8_t>& buf, std::string_view sv) {
    append_u64_le(buf, static_cast<uint64_t>(sv.size()));
    if (!sv.empty()) {
        const auto* p = reinterpret_cast<const uint8_t*>(sv.data());
        buf.insert(buf.end(), p, p + sv.size());
    }
}

inline void append_json_escaped(std::string& out, std::string_view sv) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    for (unsigned char c : sv) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20u) {
                    out.append("\\u00");
                    out.push_back(kHex[(c >> 4u) & 0x0Fu]);
                    out.push_back(kHex[c & 0x0Fu]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

inline void append_utf8_codepoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6u)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class StrictJsonReader {
public:
    explicit StrictJsonReader(std::string_view src) noexcept : src_(src) {}

    bool validate_input(std::string* err) const {
        if (src_.empty()) {
            set_err(err, "json: empty input");
            return false;
        }
        if (src_.size() > kMaxCodecBytes) {
            set_err(err, "json: input exceeds maximum size");
            return false;
        }
        if (has_nul(src_)) {
            set_err(err, "json: NUL byte rejected");
            return false;
        }
        return true;
    }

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

    bool eof() const noexcept { return pos_ >= src_.size(); }

    char peek() const noexcept { return pos_ < src_.size() ? src_[pos_] : '\0'; }

    bool consume(char expected) noexcept {
        skip_ws();
        if (pos_ < src_.size() && src_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool parse_null() noexcept {
        skip_ws();
        if (src_.substr(pos_, 4u) == "null") {
            pos_ += 4u;
            return true;
        }
        return false;
    }

    bool parse_bool(bool& out, std::string* err) noexcept {
        skip_ws();
        if (src_.substr(pos_, 4u) == "true") {
            pos_ += 4u;
            out = true;
            return true;
        }
        if (src_.substr(pos_, 5u) == "false") {
            pos_ += 5u;
            out = false;
            return true;
        }
        set_err(err, "json: expected boolean");
        return false;
    }

    bool parse_u64(uint64_t& out, std::string* err) noexcept {
        skip_ws();
        if (eof()) {
            set_err(err, "json: expected unsigned integer");
            return false;
        }
        const char first = src_[pos_];
        if (first < '0' || first > '9') {
            set_err(err, "json: expected unsigned integer");
            return false;
        }
        uint64_t val = 0;
        if (first == '0') {
            ++pos_;
            if (!eof() && src_[pos_] >= '0' && src_[pos_] <= '9') {
                set_err(err, "json: leading zero not allowed");
                return false;
            }
        } else {
            while (!eof() && src_[pos_] >= '0' && src_[pos_] <= '9') {
                const uint64_t d = static_cast<uint64_t>(src_[pos_] - '0');
                if (val > (std::numeric_limits<uint64_t>::max() - d) / 10u) {
                    set_err(err, "json: u64 integer overflow");
                    return false;
                }
                val = val * 10u + d;
                ++pos_;
            }
        }
        if (!eof() && (src_[pos_] == '.' || src_[pos_] == 'e' || src_[pos_] == 'E')) {
            set_err(err, "json: fractional or exponent number rejected for integer field");
            return false;
        }
        out = val;
        return true;
    }

    bool parse_i64(int64_t& out, std::string* err) noexcept {
        skip_ws();
        if (eof()) {
            set_err(err, "json: expected signed integer");
            return false;
        }
        bool neg = false;
        if (src_[pos_] == '-') {
            neg = true;
            ++pos_;
            if (eof() || src_[pos_] < '0' || src_[pos_] > '9') {
                set_err(err, "json: expected digit immediately after '-'");
                return false;
            }
        }
        uint64_t mag = 0;
        if (!parse_u64(mag, err)) {
            return false;
        }
        if (!neg) {
            if (mag > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                set_err(err, "json: i64 positive overflow");
                return false;
            }
            out = static_cast<int64_t>(mag);
        } else {
            constexpr uint64_t kMaxNegMag =
                static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1u;
            if (mag > kMaxNegMag) {
                set_err(err, "json: i64 negative overflow");
                return false;
            }
            if (mag == kMaxNegMag) {
                out = std::numeric_limits<int64_t>::min();
            } else {
                out = -static_cast<int64_t>(mag);
            }
        }
        return true;
    }

    bool parse_hex4(uint32_t& out) noexcept {
        if (pos_ + 4u > src_.size()) return false;
        uint32_t v = 0;
        for (size_t i = 0; i < 4u; ++i) {
            const int d = any_hex_nibble(src_[pos_ + i]);
            if (d < 0) return false;
            v = (v << 4u) | static_cast<uint32_t>(d);
        }
        pos_ += 4u;
        out = v;
        return true;
    }

    bool parse_string(std::string& out, std::string* err) {
        skip_ws();
        if (eof() || src_[pos_] != '"') {
            set_err(err, "json: expected string");
            return false;
        }
        ++pos_;
        out.clear();
        while (!eof()) {
            const unsigned char c = static_cast<unsigned char>(src_[pos_++]);
            if (c == '"') {
                return true;
            }
            if (c < 0x20u) {
                set_err(err, "json: unescaped control character in string");
                return false;
            }
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (eof()) {
                set_err(err, "json: unterminated escape sequence");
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
                        set_err(err, "json: invalid \\uXXXX escape");
                        return false;
                    }
                    if (cp == 0u) {
                        set_err(err, "json: NUL codepoint \\u0000 rejected");
                        return false;
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (pos_ + 2u > src_.size() || src_[pos_] != '\\' || src_[pos_ + 1u] != 'u') {
                            set_err(err, "json: unpaired high surrogate");
                            return false;
                        }
                        pos_ += 2u;
                        uint32_t lo = 0;
                        if (!parse_hex4(lo) || lo < 0xDC00u || lo > 0xDFFFu) {
                            set_err(err, "json: invalid low surrogate");
                            return false;
                        }
                        cp = 0x10000u + (((cp - 0xD800u) << 10u) | (lo - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        set_err(err, "json: unexpected low surrogate");
                        return false;
                    }
                    append_utf8_codepoint(out, cp);
                    break;
                }
                default:
                    set_err(err, "json: invalid escape sequence");
                    return false;
            }
        }
        set_err(err, "json: unterminated string");
        return false;
    }

    bool finish(std::string* err) noexcept {
        skip_ws();
        if (!eof()) {
            set_err(err, "json: trailing garbage after root object");
            return false;
        }
        return true;
    }

private:
    std::string_view src_;
    size_t pos_ = 0;
};

}  // namespace dendron::proofcert::detail
