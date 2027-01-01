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
        // Intentional leaky Meyers singleton: static teardown order can never destroy
        // `mu_` or `path_` while another destructor or thread is emitting trace events.
        static TraceSink* sink = new TraceSink();
        return *sink;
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
        write_errors_.store(0, std::memory_order_release);
        configure_from_env_locked();
    }

    uint64_t write_errors() const noexcept {
        return write_errors_.load(std::memory_order_acquire);
    }

    void flush() noexcept {
        if (!enabled()) {
            return;
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (file_ != nullptr) {
            if (std::fflush(file_) != 0) {
                write_errors_.fetch_add(1, std::memory_order_release);
                close_locked();
                state_.store(kDisabled, std::memory_order_release);
            }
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
    ~TraceSink() noexcept = default;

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
                write_errors_.fetch_add(1, std::memory_order_release);
                state_.store(kDisabled, std::memory_order_release);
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
            for (char ch : state_json) {
                if (ch == '\n' || ch == '\r') {
                    line.push_back(' ');
                } else {
                    line.push_back(ch);
                }
            }
        }
        line += "}\n";

        const size_t written = std::fwrite(line.data(), 1, line.size(), file_);
        const int flush_rc = (written == line.size()) ? std::fflush(file_) : EOF;
        if (written != line.size() || flush_rc != 0) {
            write_errors_.fetch_add(1, std::memory_order_release);
            close_locked();
            state_.store(kDisabled, std::memory_order_release);
        }
    }

    std::atomic<uint8_t> state_{kUninitialized};
    std::atomic<uint64_t> step_{0};
    std::atomic<uint64_t> write_errors_{0};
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

inline uint64_t write_errors() noexcept {
    return TraceSink::instance().write_errors();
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
