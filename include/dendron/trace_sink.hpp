#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <string>
#include <string_view>

namespace dendron::trace {

class TraceSink {
public:
    static TraceSink& instance() noexcept {
        static TraceSink sink;
        return sink;
    }

    // Zero-overhead fast path: single atomic load when disabled (0 allocations, 0 locks).
    bool enabled() noexcept {
        const uint8_t st = state_.load(std::memory_order_acquire);
        if (st != kUninitialized) [[likely]] {
            return st == kEnabled;
        }
        return init_from_env();
    }

    // Re-reads SPECULAR_TRACE_FILE from environment (primarily for tests).
    void reload_from_env() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        close_locked();
        step_.store(0, std::memory_order_relaxed);
        configure_from_env_locked();
    }

    void flush() noexcept {
        if (!enabled()) {
            return;
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (file_ != nullptr) {
            std::fflush(file_);
        }
    }

    void close() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        close_locked();
    }

    // Emits a single NDJSON line when enabled:
    // {"step":<u64>,"protocol":"...","actor":"...","action":"...","state":{...}}\n
    // When disabled, returns immediately with 0 allocations and 0 locks.
    void emit(std::string_view protocol,
              std::string_view actor,
              std::string_view action,
              std::string_view state_json) noexcept {
        if (!enabled()) [[likely]] {
            return;
        }
        emit_slow(protocol, actor, action, state_json);
    }

    static std::string escape_json_string(std::string_view s) {
        std::string out;
        out.reserve(s.size() + 4);
        for (unsigned char ch : s) {
            switch (ch) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (ch < 0x20u) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(ch));
                    }
                    break;
            }
        }
        return out;
    }

private:
    static constexpr uint8_t kUninitialized = 0;
    static constexpr uint8_t kDisabled = 1;
    static constexpr uint8_t kEnabled = 2;

    TraceSink() noexcept = default;

    ~TraceSink() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        close_locked();
    }

    TraceSink(const TraceSink&) = delete;
    TraceSink& operator=(const TraceSink&) = delete;

    bool init_from_env() noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        const uint8_t st = state_.load(std::memory_order_relaxed);
        if (st != kUninitialized) {
            return st == kEnabled;
        }
        return configure_from_env_locked();
    }

    bool configure_from_env_locked() noexcept {
        const char* env_path = std::getenv("SPECULAR_TRACE_FILE");
        if (env_path != nullptr && env_path[0] != '\0') {
            path_ = env_path;
            state_.store(kEnabled, std::memory_order_release);
            return true;
        }
        path_.clear();
        state_.store(kDisabled, std::memory_order_release);
        return false;
    }

    void close_locked() noexcept {
        if (file_ != nullptr) {
            std::fflush(file_);
            std::fclose(file_);
            file_ = nullptr;
        }
    }

    void emit_slow(std::string_view protocol,
                   std::string_view actor,
                   std::string_view action,
                   std::string_view state_json) noexcept {
        std::lock_guard<std::mutex> lk(mu_);
        if (state_.load(std::memory_order_relaxed) != kEnabled || path_.empty()) {
            return;
        }
        if (file_ == nullptr) {
            file_ = std::fopen(path_.c_str(), "ab");
            if (file_ == nullptr) {
                return;
            }
        }

        const uint64_t seq = step_.fetch_add(1, std::memory_order_relaxed) + 1;
        std::string line;
        line.reserve(96 + protocol.size() + actor.size() + action.size() + state_json.size());
        line += "{\"step\":";
        line += std::to_string(seq);
        line += ",\"protocol\":\"";
        line += escape_json_string(protocol);
        line += "\",\"actor\":\"";
        line += escape_json_string(actor);
        line += "\",\"action\":\"";
        line += escape_json_string(action);
        line += "\",\"state\":";
        if (state_json.empty()) {
            line += "{}";
        } else {
            line.append(state_json.data(), state_json.size());
        }
        line += "}\n";

        (void)std::fwrite(line.data(), 1, line.size(), file_);
        (void)std::fflush(file_);
    }

    std::atomic<uint8_t> state_{kUninitialized};
    std::atomic<uint64_t> step_{0};
    std::mutex mu_;
    std::string path_;
    std::FILE* file_ = nullptr;
};

inline bool enabled() noexcept {
    return TraceSink::instance().enabled();
}

inline void reload_from_env() noexcept {
    TraceSink::instance().reload_from_env();
}

inline void emit(std::string_view protocol,
                 std::string_view actor,
                 std::string_view action,
                 std::string_view state_json) noexcept {
    TraceSink::instance().emit(protocol, actor, action, state_json);
}

inline void flush() noexcept {
    TraceSink::instance().flush();
}

inline void close() noexcept {
    TraceSink::instance().close();
}

}  // namespace dendron::trace
