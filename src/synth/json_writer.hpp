#pragma once

#include "dendron/synth.hpp"

#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace dendron::synth::detail {

// Minimal Deterministic RFC 8259 JSON Writer (Zero External Dependencies)
class JsonWriter {
public:
    explicit JsonWriter(size_t reserve_bytes = 2048) { out_.reserve(reserve_bytes); }

    void raw(std::string_view sv) { out_.append(sv); }
    void ch(char c) { out_.push_back(c); }

    void str(std::string_view sv) {
        out_.push_back('"');
        for (unsigned char c : sv) {
            switch (c) {
                case '"':  out_.append("\\\""); break;
                case '\\': out_.append("\\\\"); break;
                case '\b': out_.append("\\b"); break;
                case '\f': out_.append("\\f"); break;
                case '\n': out_.append("\\n"); break;
                case '\r': out_.append("\\r"); break;
                case '\t': out_.append("\\t"); break;
                default:
                    if (c < 0x20u) {
                        char esc[7];
                        std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
                        out_.append(esc, 6);
                    } else {
                        out_.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out_.push_back('"');
    }

    void key(std::string_view k) {
        str(k);
        out_.push_back(':');
    }

    void boolean(bool v) { out_.append(v ? "true" : "false"); }

    void i64(int64_t v) {
        char buf[32];
        const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) {
            out_.append(buf, static_cast<size_t>(ptr - buf));
        }
    }

    void u64(uint64_t v) {
        char buf[32];
        const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) {
            out_.append(buf, static_cast<size_t>(ptr - buf));
        }
    }

    void f64(double v) {
        if (!std::isfinite(v)) {
            out_.append("null");
            return;
        }
        if (v == 0.0) {
            v = 0.0;  // normalize -0.0
        }
        char buf[64];
        const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec != std::errc{}) {
            out_.append("0.0");
            return;
        }
        const std::string_view sv(buf, static_cast<size_t>(ptr - buf));
        out_.append(sv);
        if (sv.find_first_of(".eE") == std::string_view::npos) {
            out_.append(".0");
        }
    }

    void value(const Value& v) {
        switch (v.type_id()) {
            case kTypeVoid:
                out_.append("null");
                break;
            case kTypeBool:
                boolean(v.as_bool());
                break;
            case kTypeInt64:
                i64(v.as_i64());
                break;
            case kTypeFloat64:
                f64(v.as_f64());
                break;
            case kTypeString:
                str(v.as_string_view());
                break;
            case kTypeBytes: {
                const BytesView bv = v.as_bytes_view();
                str(base64_encode(std::span<const uint8_t>(bv.data, bv.size)));
                break;
            }
            case kTypeList: {
                ch('[');
                if (const auto& list = v.as_list()) {
                    for (size_t i = 0; i < list->size(); ++i) {
                        if (i > 0) ch(',');
                        value((*list)[i]);
                    }
                }
                ch(']');
                break;
            }
            case kTypeMap: {
                ch('{');
                if (const auto& map = v.as_map()) {
                    for (size_t i = 0; i < map->size(); ++i) {
                        if (i > 0) ch(',');
                        key((*map)[i].first);
                        value((*map)[i].second);
                    }
                }
                ch('}');
                break;
            }
            default:
                out_.append("null");
                break;
        }
    }

    std::string finish() && { return std::move(out_); }

private:
    std::string out_;
};

}  // namespace dendron::synth::detail
