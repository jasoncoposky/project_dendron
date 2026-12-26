#include "dendron/synth.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

inline constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

void secure_zero(void* ptr, size_t len) noexcept {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

class Sha256State {
public:
    Sha256State() noexcept = default;

    void update(std::span<const uint8_t> data) noexcept {
        size_t offset = 0;
        total_bytes_ += static_cast<uint64_t>(data.size());

        if (buf_len_ > 0) {
            const size_t take = std::min(data.size(), size_t{64} - buf_len_);
            if (take > 0) {
                std::memcpy(buf_.data() + buf_len_, data.data(), take);
                buf_len_ += take;
                offset += take;
            }
            if (buf_len_ == 64) {
                compress(buf_.data());
                buf_len_ = 0;
            }
        }

        while (offset + 64 <= data.size()) {
            compress(data.data() + offset);
            offset += 64;
        }

        const size_t rem = data.size() - offset;
        if (rem > 0) {
            std::memcpy(buf_.data(), data.data() + offset, rem);
            buf_len_ = rem;
        }
    }

    std::array<uint8_t, 32> finalize() noexcept {
        const uint64_t total_bits = total_bytes_ * 8u;

        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56) {
            std::memset(buf_.data() + buf_len_, 0, 64 - buf_len_);
            compress(buf_.data());
            buf_len_ = 0;
        }
        std::memset(buf_.data() + buf_len_, 0, 56 - buf_len_);

        for (size_t i = 0; i < 8; ++i) {
            buf_[56 + i] = static_cast<uint8_t>((total_bits >> (56u - 8u * i)) & 0xFFu);
        }
        compress(buf_.data());

        std::array<uint8_t, 32> out{};
        for (size_t i = 0; i < 8; ++i) {
            out[4 * i + 0] = static_cast<uint8_t>((h_[i] >> 24u) & 0xFFu);
            out[4 * i + 1] = static_cast<uint8_t>((h_[i] >> 16u) & 0xFFu);
            out[4 * i + 2] = static_cast<uint8_t>((h_[i] >> 8u) & 0xFFu);
            out[4 * i + 3] = static_cast<uint8_t>(h_[i] & 0xFFu);
        }
        secure_zero(buf_.data(), buf_.size());
        return out;
    }

private:
    void compress(const uint8_t block[64]) noexcept {
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[4 * i + 0]) << 24u) |
                   (static_cast<uint32_t>(block[4 * i + 1]) << 16u) |
                   (static_cast<uint32_t>(block[4 * i + 2]) << 8u) |
                   static_cast<uint32_t>(block[4 * i + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3u);
            const uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10u);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h_[0];
        uint32_t b = h_[1];
        uint32_t c = h_[2];
        uint32_t d = h_[3];
        uint32_t e = h_[4];
        uint32_t f = h_[5];
        uint32_t g = h_[6];
        uint32_t h = h_[7];

        for (size_t i = 0; i < 64; ++i) {
            const uint32_t S1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
            const uint32_t S0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h_[0] += a;
        h_[1] += b;
        h_[2] += c;
        h_[3] += d;
        h_[4] += e;
        h_[5] += f;
        h_[6] += g;
        h_[7] += h;
    }

    std::array<uint32_t, 8> h_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    std::array<uint8_t, 64> buf_{};
    size_t buf_len_ = 0;
    uint64_t total_bytes_ = 0;
};

#ifndef DENDRON_USE_TELOS
std::string bytes_to_hex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(bytes.size() * 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        out[2 * i + 0] = kHex[(bytes[i] >> 4u) & 0x0Fu];
        out[2 * i + 1] = kHex[bytes[i] & 0x0Fu];
    }
    return out;
}

inline int decode_b64_char(unsigned char ch) noexcept {
    if (ch >= 'A' && ch <= 'Z') return static_cast<int>(ch - 'A');
    if (ch >= 'a' && ch <= 'z') return static_cast<int>(ch - 'a') + 26;
    if (ch >= '0' && ch <= '9') return static_cast<int>(ch - '0') + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}
#endif

}  // namespace

std::array<uint8_t, 32> sha256_bytes(std::span<const uint8_t> data) noexcept {
#ifdef DENDRON_USE_TELOS
    std::array<uint8_t, 32> out{};
    telos_slice_u8 in_s{data.data(), static_cast<int64_t>(data.size())};
    telos_mut_slice_u8 out_s{out.data(), 32};
    (void)dendron_sha256(in_s, out_s);
    return out;
#else
    Sha256State st;
    st.update(data);
    return st.finalize();
#endif
}

std::string sha256_hex(std::span<const uint8_t> data) {
#ifdef DENDRON_USE_TELOS
    std::string out(64, '\0');
    telos_slice_u8 in_s{data.data(), static_cast<int64_t>(data.size())};
    telos_mut_slice_u8 out_s{reinterpret_cast<uint8_t*>(out.data()), 64};
    (void)dendron_sha256_hex(in_s, out_s);
    return out;
#else
    const auto digest = sha256_bytes(data);
    return bytes_to_hex(digest);
#endif
}

std::string sha256_hex(std::string_view data) {
    return sha256_hex(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(data.data()), data.size()));
}

std::string hmac_sha256_hex(std::span<const uint8_t> key, std::span<const uint8_t> data) {
#ifdef DENDRON_USE_TELOS
    std::string out(64, '\0');
    telos_slice_u8 key_s{key.data(), static_cast<int64_t>(key.size())};
    telos_slice_u8 data_s{data.data(), static_cast<int64_t>(data.size())};
    telos_mut_slice_u8 out_s{reinterpret_cast<uint8_t*>(out.data()), 64};
    (void)dendron_hmac_sha256_hex(key_s, data_s, out_s);
    return out;
#else
    std::array<uint8_t, 64> key_block{};
    if (key.size() > key_block.size()) {
        const auto hashed_key = sha256_bytes(key);
        std::memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
    } else if (!key.empty()) {
        std::memcpy(key_block.data(), key.data(), key.size());
    }

    std::array<uint8_t, 64> ipad{};
    std::array<uint8_t, 64> opad{};
    for (size_t i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36u);
        opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5Cu);
    }

    Sha256State inner;
    inner.update(ipad);
    inner.update(data);
    const auto inner_digest = inner.finalize();

    Sha256State outer;
    outer.update(opad);
    outer.update(inner_digest);
    const auto mac = outer.finalize();

    secure_zero(key_block.data(), key_block.size());
    secure_zero(ipad.data(), ipad.size());
    secure_zero(opad.data(), opad.size());

    return bytes_to_hex(mac);
#endif
}

bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
#ifdef DENDRON_USE_TELOS
    telos_slice_u8 sa{a.data(), static_cast<int64_t>(a.size())};
    telos_slice_u8 sb{b.data(), static_cast<int64_t>(b.size())};
    return dendron_constant_time_equal(sa, sb) != 0;
#else
    if (a.size() != b.size()) {
        return false;
    }
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
    }
    return diff == 0;
#endif
}

bool constant_time_hex_equal(std::string_view a, std::string_view b) noexcept {
    return constant_time_equal(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(a.data()), a.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(b.data()), b.size()));
}

std::string base64_encode(std::span<const uint8_t> data) {
#ifdef DENDRON_USE_TELOS
    if (data.empty()) {
        return {};
    }
    const size_t out_len = ((data.size() + 2u) / 3u) * 4u;
    std::string out(out_len, '\0');
    telos_slice_u8 in_s{data.data(), static_cast<int64_t>(data.size())};
    telos_mut_slice_u8 out_s{reinterpret_cast<uint8_t*>(out.data()), static_cast<int64_t>(out_len)};
    const int64_t written = dendron_base64_encode(in_s, out_s);
    if (written < 0) {
        return {};
    }
    out.resize(static_cast<size_t>(written));
    return out;
#else
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (data.empty()) {
        return {};
    }

    std::string out;
    out.reserve(((data.size() + 2u) / 3u) * 4u);

    size_t i = 0;
    while (i + 3u <= data.size()) {
        const uint32_t triple = (static_cast<uint32_t>(data[i]) << 16u) |
                                (static_cast<uint32_t>(data[i + 1]) << 8u) |
                                static_cast<uint32_t>(data[i + 2]);
        out.push_back(kAlphabet[(triple >> 18u) & 0x3Fu]);
        out.push_back(kAlphabet[(triple >> 12u) & 0x3Fu]);
        out.push_back(kAlphabet[(triple >> 6u) & 0x3Fu]);
        out.push_back(kAlphabet[triple & 0x3Fu]);
        i += 3u;
    }

    const size_t rem = data.size() - i;
    if (rem == 1u) {
        const uint32_t v = static_cast<uint32_t>(data[i]) << 16u;
        out.push_back(kAlphabet[(v >> 18u) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 12u) & 0x3Fu]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2u) {
        const uint32_t v = (static_cast<uint32_t>(data[i]) << 16u) |
                           (static_cast<uint32_t>(data[i + 1]) << 8u);
        out.push_back(kAlphabet[(v >> 18u) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 12u) & 0x3Fu]);
        out.push_back(kAlphabet[(v >> 6u) & 0x3Fu]);
        out.push_back('=');
    }

    return out;
#endif
}

std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded) {
#ifdef DENDRON_USE_TELOS
    if (encoded.empty()) {
        return std::vector<uint8_t>{};
    }
    if ((encoded.size() % 4u) != 0u) {
        return std::nullopt;
    }
    std::vector<uint8_t> out((encoded.size() / 4u) * 3u);
    telos_slice_u8 in_s{reinterpret_cast<const uint8_t*>(encoded.data()), static_cast<int64_t>(encoded.size())};
    telos_mut_slice_u8 out_s{out.data(), static_cast<int64_t>(out.size())};
    const int64_t decoded = dendron_base64_decode(in_s, out_s);
    if (decoded < 0) {
        return std::nullopt;
    }
    out.resize(static_cast<size_t>(decoded));
    return out;
#else
    if (encoded.empty()) {
        return std::vector<uint8_t>{};
    }
    if ((encoded.size() % 4u) != 0u) {
        return std::nullopt;
    }

    std::vector<uint8_t> out;
    out.reserve((encoded.size() / 4u) * 3u);

    for (size_t i = 0; i < encoded.size(); i += 4u) {
        const bool is_last = (i + 4u == encoded.size());
        const unsigned char c0 = static_cast<unsigned char>(encoded[i]);
        const unsigned char c1 = static_cast<unsigned char>(encoded[i + 1]);
        const unsigned char c2 = static_cast<unsigned char>(encoded[i + 2]);
        const unsigned char c3 = static_cast<unsigned char>(encoded[i + 3]);

        const int v0 = decode_b64_char(c0);
        const int v1 = decode_b64_char(c1);
        if (v0 < 0 || v1 < 0) {
            return std::nullopt;
        }

        if (c2 == '=') {
            if (!is_last || c3 != '=') {
                return std::nullopt;
            }
            if ((v1 & 0x0F) != 0) {
                return std::nullopt;
            }
            out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
        } else if (c3 == '=') {
            if (!is_last) {
                return std::nullopt;
            }
            const int v2 = decode_b64_char(c2);
            if (v2 < 0 || (v2 & 0x03) != 0) {
                return std::nullopt;
            }
            out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
            out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
        } else {
            const int v2 = decode_b64_char(c2);
            const int v3 = decode_b64_char(c3);
            if (v2 < 0 || v3 < 0) {
                return std::nullopt;
            }
            out.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
            out.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
            out.push_back(static_cast<uint8_t>(((v2 & 0x03) << 6) | v3));
        }
    }

    return out;
#endif
}

std::string Sha256IntegritySealer::seal(std::span<const uint8_t> preimage) const {
    return sha256_hex(preimage);
}

bool Sha256IntegritySealer::verify(std::span<const uint8_t> preimage,
                                   std::string_view key_id,
                                   std::string_view signature_hex) const {
    if (!key_id.empty()) {
        return false;
    }
    return constant_time_hex_equal(sha256_hex(preimage), signature_hex);
}

HmacSha256Sealer::HmacSha256Sealer(std::string key_id, std::string secret_key)
    : key_id_(std::move(key_id)),
      secret_key_(std::move(secret_key)),
      valid_(!key_id_.empty() && !secret_key_.empty()) {}

HmacSha256Sealer::~HmacSha256Sealer() {
    if (!secret_key_.empty()) {
        secure_zero(secret_key_.data(), secret_key_.size());
    }
}

HmacSha256Sealer::HmacSha256Sealer(HmacSha256Sealer&& other) noexcept
    : key_id_(std::move(other.key_id_)),
      secret_key_(std::move(other.secret_key_)),
      valid_(other.valid_) {
    other.valid_ = false;
}

HmacSha256Sealer& HmacSha256Sealer::operator=(HmacSha256Sealer&& other) noexcept {
    if (this != &other) {
        if (!secret_key_.empty()) {
            secure_zero(secret_key_.data(), secret_key_.size());
        }
        key_id_ = std::move(other.key_id_);
        secret_key_ = std::move(other.secret_key_);
        valid_ = other.valid_;
        other.valid_ = false;
    }
    return *this;
}

std::string HmacSha256Sealer::seal(std::span<const uint8_t> preimage) const {
    if (!valid_) {
        return {};
    }
    return hmac_sha256_hex(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_key_.data()),
                                 secret_key_.size()),
        preimage);
}

bool HmacSha256Sealer::verify(std::span<const uint8_t> preimage,
                              std::string_view key_id,
                              std::string_view signature_hex) const {
    if (!valid_ || key_id != key_id_ || signature_hex.empty()) {
        return false;
    }
    const std::string expected = hmac_sha256_hex(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_key_.data()),
                                 secret_key_.size()),
        preimage);
    return constant_time_hex_equal(expected, signature_hex);
}

}  // namespace dendron::synth
