#include "native_abi.hpp"

#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace dendron::native_detail {

namespace {

inline Diagnostic make_err(ErrorCode code, std::string msg, NodeId node = kInvalidNode) {
    Diagnostic d;
    d.severity = Severity::Error;
    d.code = code;
    d.message = std::move(msg);
    d.node_id = node;
    return d;
}

#ifndef DENDRON_USE_TELOS
// Self-contained RFC-6234 SHA-256 fallback when DENDRON_USE_TELOS=OFF (zero extra deps).
inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

void sha256_raw(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    static constexpr uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    auto compress = [&](const uint8_t blk[64]) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(blk[i * 4]) << 24) |
                   (static_cast<uint32_t>(blk[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(blk[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(blk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    size_t pos = 0;
    while (pos + 64 <= len) {
        compress(data + pos);
        pos += 64;
    }
    uint8_t tail[128]{};
    const size_t rem = len - pos;
    if (rem > 0) std::memcpy(tail, data + pos, rem);
    tail[rem] = 0x80u;
    const size_t total_blks = (rem >= 56) ? 128 : 64;
    const uint64_t bits = static_cast<uint64_t>(len) * 8u;
    for (int i = 0; i < 8; ++i) {
        tail[total_blks - 1 - i] = static_cast<uint8_t>((bits >> (i * 8)) & 0xFFu);
    }
    compress(tail);
    if (total_blks == 128) compress(tail + 64);
    for (int i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
}
#endif

std::string sha256_hex(std::string_view input) {
    uint8_t digest[32]{};
#ifdef DENDRON_USE_TELOS
    dendron_sha256(
        telos_slice_u8{reinterpret_cast<const uint8_t*>(input.data()), static_cast<int64_t>(input.size())},
        telos_mut_slice_u8{digest, 32});
#else
    sha256_raw(reinterpret_cast<const uint8_t*>(input.data()), input.size(), digest);
#endif
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(64);
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2] = kHex[(digest[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
    }
    return out;
}

bool ensure_dir_0700(const std::string& path, std::string& err) {
    if (path.empty()) {
        err = "Empty cache directory path";
        return false;
    }
    // Create parent components iteratively.
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if ((path[i] == '/' && i > 0) || i + 1 == path.size()) {
            struct stat st{};
            if (::stat(cur.c_str(), &st) == 0) {
                if (!S_ISDIR(st.st_mode)) {
                    err = "Cache path component is not a directory: " + cur;
                    return false;
                }
            } else if (::mkdir(cur.c_str(), 0700) != 0 && errno != EEXIST) {
                err = "Failed to create cache directory '" + cur + "': " + std::strerror(errno);
                return false;
            }
        }
    }
    return true;
}

std::string resolve_telos_binary(const std::string& configured) {
    if (!configured.empty()) return configured;
    if (const char* env = std::getenv("DENDRON_TELOS_BIN")) {
        if (env[0] != '\0') return std::string(env);
    }
#ifdef DENDRON_DEFAULT_TELOS_BIN
    if (::access(DENDRON_DEFAULT_TELOS_BIN, X_OK) == 0) {
        return std::string(DENDRON_DEFAULT_TELOS_BIN);
    }
#endif
    return "telos";
}

std::string resolve_cache_dir(const std::string& configured) {
    if (!configured.empty()) return configured;
    if (const char* xdg = std::getenv("XDG_CACHE_HOME")) {
        if (xdg[0] != '\0') return std::string(xdg) + "/dendron_native";
    }
    return "/tmp/dendron_native_cache_" + std::to_string(static_cast<unsigned long>(::getuid()));
}

struct SubprocessResult {
    bool ok = false;
    int exit_code = -1;
    int term_signal = 0;
    bool timed_out = false;
    bool stdout_truncated = false;
    std::string stdout_data;
    std::string stderr_data;
};

struct ScopedTempFile {
    std::string path;

    ScopedTempFile() = default;
    ScopedTempFile(const ScopedTempFile&) = delete;
    ScopedTempFile& operator=(const ScopedTempFile&) = delete;
    ScopedTempFile(ScopedTempFile&&) = delete;
    ScopedTempFile& operator=(ScopedTempFile&&) = delete;

    ~ScopedTempFile() {
        if (!path.empty()) {
            ::unlink(path.c_str());
        }
    }
};

pid_t waitpid_eintr(pid_t pid, int* status, int options) noexcept {
    for (;;) {
        const pid_t r = ::waitpid(pid, status, options);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

bool write_temp_telos_file(std::string_view content, ScopedTempFile& out, std::string& err) {
    std::string tmpl = "/tmp/dendron_telos_XXXXXX.telos";
    const int fd = ::mkostemps(tmpl.data(), 6, O_CLOEXEC);
    if (fd < 0) {
        err = std::string("mkostemps() failed: ") + std::strerror(errno);
        return false;
    }
    out.path = std::move(tmpl);
    const char* ptr = content.data();
    size_t remaining = content.size();
    while (remaining > 0) {
        const ssize_t written = ::write(fd, ptr, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            err = std::string("write() failed on temp Telos file: ") + std::strerror(errno);
            ::close(fd);
            return false;
        }
        ptr += written;
        remaining -= static_cast<size_t>(written);
    }
    if (::close(fd) != 0) {
        err = std::string("close() failed on temp Telos file: ") + std::strerror(errno);
        return false;
    }
    return true;
}

SubprocessResult run_telos_subprocess(const std::string& telos_bin,
                                      const std::vector<std::string>& args,
                                      uint32_t timeout_ms,
                                      size_t max_output_bytes,
                                      bool merge_stderr_into_stdout = false) {
    SubprocessResult res;
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) {
        const std::string msg = std::string("pipe2() failed: ") + std::strerror(errno);
        res.stderr_data = msg;
        if (merge_stderr_into_stdout) res.stdout_data = msg;
        return res;
    }
    if (!merge_stderr_into_stdout && ::pipe2(err_pipe, O_CLOEXEC) != 0) {
        const std::string msg = std::string("pipe2() failed: ") + std::strerror(errno);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        res.stderr_data = msg;
        return res;
    }

    // Build argv and executable pointer strictly BEFORE fork() so the child is 100% async-signal-safe.
    std::vector<std::string> full_args;
    full_args.reserve(args.size() + 1);
    full_args.push_back(telos_bin);
    for (const auto& s : args) full_args.push_back(s);

    std::vector<char*> argv;
    argv.reserve(full_args.size() + 1);
    for (auto& s : full_args) argv.push_back(s.data());
    argv.push_back(nullptr);

    const char* const bin_cstr = telos_bin.c_str();
    char* const* const argv_ptr = argv.data();

    const pid_t pid = ::fork();
    if (pid < 0) {
        const std::string msg = std::string("fork() failed: ") + std::strerror(errno);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        if (!merge_stderr_into_stdout) {
            ::close(err_pipe[0]);
            ::close(err_pipe[1]);
        }
        res.stderr_data = msg;
        if (merge_stderr_into_stdout) res.stdout_data = msg;
        return res;
    }
    if (pid == 0) {
        auto redirect_fd = [](int src_fd, int target_fd) noexcept {
            if (src_fd == target_fd) {
                const int flags = ::fcntl(target_fd, F_GETFD);
                if (flags >= 0) {
                    ::fcntl(target_fd, F_SETFD, flags & ~FD_CLOEXEC);
                }
            } else {
                while (::dup2(src_fd, target_fd) < 0 && errno == EINTR) {}
            }
        };

        if (merge_stderr_into_stdout) {
            redirect_fd(out_pipe[1], STDOUT_FILENO);
            redirect_fd(STDOUT_FILENO, STDERR_FILENO);
            if (out_pipe[0] != STDOUT_FILENO && out_pipe[0] != STDERR_FILENO) ::close(out_pipe[0]);
            if (out_pipe[1] != STDOUT_FILENO && out_pipe[1] != STDERR_FILENO) ::close(out_pipe[1]);
        } else {
            int err_w = err_pipe[1];
            if (err_w == STDOUT_FILENO) {
                const int moved = ::fcntl(err_w, F_DUPFD_CLOEXEC, 3);
                if (moved >= 0) err_w = moved;
            }
            redirect_fd(out_pipe[1], STDOUT_FILENO);
            redirect_fd(err_w, STDERR_FILENO);
            if (out_pipe[0] != STDOUT_FILENO && out_pipe[0] != STDERR_FILENO) ::close(out_pipe[0]);
            if (out_pipe[1] != STDOUT_FILENO && out_pipe[1] != STDERR_FILENO) ::close(out_pipe[1]);
            if (err_pipe[0] != STDOUT_FILENO && err_pipe[0] != STDERR_FILENO) ::close(err_pipe[0]);
            if (err_w != STDOUT_FILENO && err_w != STDERR_FILENO) ::close(err_w);
        }

        ::execvp(bin_cstr, argv_ptr);
        static constexpr char kExecErr[] = "execvp failed for telos binary\n";
        const ssize_t ignored = ::write(STDERR_FILENO, kExecErr, sizeof(kExecErr) - 1);
        (void)ignored;
        ::_exit(127);
    }

    ::close(out_pipe[1]);
    int out_fd = out_pipe[0];
    int err_fd = -1;
    if (!merge_stderr_into_stdout) {
        ::close(err_pipe[1]);
        err_fd = err_pipe[0];
    }

    auto set_nonblock = [](int fd) {
        if (fd < 0) return;
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    };
    set_nonblock(out_fd);
    set_nonblock(err_fd);

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    int status = 0;
    bool reaped = false;
    char buf[4096];
    constexpr size_t kMaxStderrBytes = 65536u;

    auto drain_fd = [&](int& fd, std::string& dst, size_t limit, bool* truncated) {
        for (;;) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) {
                const size_t avail = static_cast<size_t>(n);
                if (dst.size() < limit) {
                    const size_t take = std::min(avail, limit - dst.size());
                    dst.append(buf, take);
                    if (take < avail && truncated) {
                        *truncated = true;
                    }
                } else if (truncated) {
                    *truncated = true;
                }
            } else if (n == 0) {
                ::close(fd);
                fd = -1;
                break;
            } else {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                ::close(fd);
                fd = -1;
                break;
            }
        }
    };

    while (out_fd >= 0 || err_fd >= 0 || !reaped) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            res.timed_out = true;
            if (!reaped) {
                ::kill(pid, SIGKILL);
                if (waitpid_eintr(pid, &status, 0) == pid) {
                    reaped = true;
                }
            }
            break;
        }
        const int wait_ms = static_cast<int>(
            std::min<int64_t>(50, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));

        struct pollfd pfds[2]{};
        nfds_t nfds = 0;
        int out_idx = -1;
        int err_idx = -1;
        if (out_fd >= 0) {
            out_idx = static_cast<int>(nfds);
            pfds[nfds].fd = out_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (err_fd >= 0) {
            err_idx = static_cast<int>(nfds);
            pfds[nfds].fd = err_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }

        if (nfds > 0) {
            const int pr = ::poll(pfds, nfds, std::max(1, wait_ms));
            if (pr > 0) {
                if (out_idx >= 0) {
                    if (pfds[out_idx].revents & POLLNVAL) {
                        out_fd = -1;
                    } else if (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                        drain_fd(out_fd, res.stdout_data, max_output_bytes, &res.stdout_truncated);
                    }
                }
                if (err_idx >= 0) {
                    if (pfds[err_idx].revents & POLLNVAL) {
                        err_fd = -1;
                    } else if (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR)) {
                        drain_fd(err_fd, res.stderr_data, kMaxStderrBytes, nullptr);
                    }
                }
            }
        }
        if (!reaped) {
            const pid_t wr = waitpid_eintr(pid, &status, WNOHANG);
            if (wr == pid) {
                reaped = true;
                if (out_fd < 0 && err_fd < 0) break;
            } else if (out_fd < 0 && err_fd < 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    if (out_fd >= 0) ::close(out_fd);
    if (err_fd >= 0) ::close(err_fd);
    if (!reaped) {
        if (waitpid_eintr(pid, &status, 0) == pid) {
            reaped = true;
        }
    }
    if (reaped && !res.timed_out) {
        if (WIFEXITED(status)) {
            res.exit_code = WEXITSTATUS(status);
            res.ok = (res.exit_code == 0);
        } else if (WIFSIGNALED(status)) {
            res.term_signal = WTERMSIG(status);
        }
    }
    return res;
}

SubprocessResult run_telos_build(const std::string& telos_bin,
                                 const std::string& in_telos_path,
                                 const std::string& out_so_path,
                                 const std::string& opt_level,
                                 const std::string& cpu,
                                 uint32_t timeout_ms) {
    const std::string opt_flag = "-" + (opt_level.empty() ? std::string("O3") : opt_level);
    const std::string cpu_val = cpu.empty() ? std::string("generic") : cpu;
    const std::vector<std::string> args = {
        "build",
        "--input", in_telos_path,
        "--emit-shared", out_so_path,
        opt_flag,
        "--cpu", cpu_val,
    };
    return run_telos_subprocess(telos_bin, args, timeout_ms, 32768u, true);
}

} // namespace

LoadedSharedLib::~LoadedSharedLib() {
    if (dl_handle != nullptr) {
        ::dlclose(dl_handle);
        dl_handle = nullptr;
    }
}

struct AsyncNativeHandleImpl {
    std::shared_ptr<const BytecodeProgram> fallback_prog;

    // Lock-free atomic pointer published AFTER native_owner_ is stored (release/acquire).
    std::atomic<const NativeProgram*> active_native{nullptr};
    std::shared_ptr<const NativeProgram> native_owner;

    mutable std::mutex mu;
    mutable std::condition_variable cv;
    bool finished = false;
    std::string fallback_reason;
};

struct NativeCompilerImpl {
    NativeCompilerOptions opts;
    std::string resolved_telos_bin;
    std::string resolved_cache_dir;

    static constexpr size_t kMaxHotLibs = 256;

    std::mutex cache_mu;
    std::unordered_map<std::string, std::weak_ptr<LoadedSharedLib>> loaded_libs;
    std::unordered_map<std::string, std::shared_ptr<LoadedSharedLib>> hot_libs;
    std::deque<std::string> hot_order;

    struct PendingTask {
        std::weak_ptr<AsyncNativeHandleImpl> handle;
        std::function<void()> fn;
    };

    // Background worker pool for compile_async()
    std::mutex queue_mu;
    std::condition_variable queue_cv;
    std::deque<PendingTask> queue;
    bool stop_workers = false;
    std::vector<std::thread> workers;
    std::atomic<uint64_t> tmp_seq{0};

    explicit NativeCompilerImpl(NativeCompilerOptions o)
        : opts(std::move(o)),
          resolved_telos_bin(resolve_telos_binary(opts.telos_binary)),
          resolved_cache_dir(resolve_cache_dir(opts.cache_dir)) {
        const uint32_t nw = opts.async_workers;
        for (uint32_t i = 0; i < nw; ++i) {
            workers.emplace_back([this]() { worker_loop(); });
        }
    }

    ~NativeCompilerImpl() {
        std::deque<PendingTask> cancelled;
        {
            std::lock_guard<std::mutex> lk(queue_mu);
            stop_workers = true;
            cancelled.swap(queue);
        }
        queue_cv.notify_all();
        for (auto& pt : cancelled) {
            if (auto h = pt.handle.lock()) {
                std::lock_guard<std::mutex> hlk(h->mu);
                if (!h->finished) {
                    h->fallback_reason = "NativeCompiler shutting down";
                    h->finished = true;
                    h->cv.notify_all();
                }
            }
        }
        for (auto& t : workers) {
            if (t.joinable()) t.join();
        }
    }

    void worker_loop() {
        for (;;) {
            PendingTask task;
            {
                std::unique_lock<std::mutex> lk(queue_mu);
                queue_cv.wait(lk, [&]() { return stop_workers || !queue.empty(); });
                if (stop_workers) return;
                task = std::move(queue.front());
                queue.pop_front();
            }
            if (!task.handle.expired() && task.fn) {
                task.fn();
            }
        }
    }

    void enqueue(std::weak_ptr<AsyncNativeHandleImpl> handle, std::function<void()> task) {
        if (workers.empty()) {
            if (!handle.expired() && task) task();
            return;
        }
        {
            std::lock_guard<std::mutex> lk(queue_mu);
            if (stop_workers) {
                if (auto h = handle.lock()) {
                    std::lock_guard<std::mutex> hlk(h->mu);
                    h->fallback_reason = "NativeCompiler stopped";
                    h->finished = true;
                    h->cv.notify_all();
                }
                return;
            }
            queue.push_back(PendingTask{std::move(handle), std::move(task)});
        }
        queue_cv.notify_one();
    }

    std::shared_ptr<LoadedSharedLib> lookup_mem_cache(const std::string& cache_key) {
        std::lock_guard<std::mutex> lk(cache_mu);
        if (auto hit = hot_libs.find(cache_key); hit != hot_libs.end()) {
            return hit->second;
        }
        if (auto it = loaded_libs.find(cache_key); it != loaded_libs.end()) {
            if (auto existing = it->second.lock()) {
                return existing;
            }
        }
        return nullptr;
    }

    void insert_mem_cache_locked(const std::string& cache_key,
                                 const std::shared_ptr<LoadedSharedLib>& lib) {
        loaded_libs[cache_key] = lib;
        if (hot_libs.find(cache_key) == hot_libs.end()) {
            while (hot_order.size() >= kMaxHotLibs) {
                hot_libs.erase(hot_order.front());
                hot_order.pop_front();
            }
            hot_order.push_back(cache_key);
        }
        hot_libs[cache_key] = lib;
    }

    Result<std::shared_ptr<LoadedSharedLib>> load_or_compile_so(
        const std::string& cache_key, const std::string& telos_ir) {
        // 1. In-process deduplication cache hit
        if (auto existing = lookup_mem_cache(cache_key)) {
            return Result<std::shared_ptr<LoadedSharedLib>>::success(std::move(existing));
        }

        std::string dir_err;
        if (!ensure_dir_0700(resolved_cache_dir, dir_err)) {
            return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                make_err(ErrorCode::DomainValidationFailed, std::move(dir_err)));
        }

        const std::string so_path = resolved_cache_dir + "/" + cache_key + ".so";

        // 2. Disk cache miss -> invoke telos build --emit-shared into temp file + atomic rename
        if (::access(so_path.c_str(), R_OK) != 0) {
            const uint64_t seq = tmp_seq.fetch_add(1, std::memory_order_relaxed);
            const std::string tag = cache_key + "." + std::to_string(static_cast<long>(::getpid())) +
                                    "." + std::to_string(seq);
            const std::string tmp_telos = resolved_cache_dir + "/.tmp." + tag + ".telos";
            const std::string tmp_so = resolved_cache_dir + "/.tmp." + tag + ".so";

            {
                std::ofstream ofs(tmp_telos, std::ios::binary | std::ios::trunc);
                if (!ofs) {
                    return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                        make_err(ErrorCode::DomainValidationFailed,
                                 "Failed to write temporary Telos IR file: " + tmp_telos));
                }
                ofs.write(telos_ir.data(), static_cast<std::streamsize>(telos_ir.size()));
                if (!ofs.good()) {
                    ::unlink(tmp_telos.c_str());
                    return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                        make_err(ErrorCode::DomainValidationFailed,
                                 "Failed flushing temporary Telos IR file: " + tmp_telos));
                }
            }

            const SubprocessResult sr = run_telos_build(
                resolved_telos_bin, tmp_telos, tmp_so, opts.opt_level, opts.cpu, opts.compile_timeout_ms);
            ::unlink(tmp_telos.c_str());

            if (!sr.ok) {
                ::unlink(tmp_so.c_str());
                std::string msg;
                if (sr.timed_out) {
                    msg = "telos build timed out after " + std::to_string(opts.compile_timeout_ms) + " ms";
                } else if (sr.term_signal != 0) {
                    msg = "telos build terminated by signal " + std::to_string(sr.term_signal) + ": " + sr.stdout_data;
                } else {
                    msg = "telos build failed (exit " + std::to_string(sr.exit_code) + "): " + sr.stdout_data;
                }
                return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                    make_err(ErrorCode::DomainValidationFailed, std::move(msg)));
            }

            if (::rename(tmp_so.c_str(), so_path.c_str()) != 0) {
                const int err = errno;
                ::unlink(tmp_so.c_str());
                if (::access(so_path.c_str(), R_OK) != 0) {
                    return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                        make_err(ErrorCode::DomainValidationFailed,
                                 "Failed atomic rename to '" + so_path + "': " + std::strerror(err)));
                }
            }
        }

        // 3. dlopen + ABI version check + symbol lookup (serialized under cache_mu to dedup races)
        std::lock_guard<std::mutex> lk(cache_mu);
        if (auto it = loaded_libs.find(cache_key); it != loaded_libs.end()) {
            if (auto existing = it->second.lock()) {
                return Result<std::shared_ptr<LoadedSharedLib>>::success(std::move(existing));
            }
        }

        void* handle = ::dlopen(so_path.c_str(), RTLD_LOCAL | RTLD_NOW);
        if (!handle) {
            const char* dlerr = ::dlerror();
            return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                make_err(ErrorCode::DomainValidationFailed,
                         std::string("dlopen('") + so_path + "') failed: " + (dlerr ? dlerr : "unknown")));
        }

        auto lib = std::make_shared<LoadedSharedLib>();
        lib->dl_handle = handle;
        lib->so_path = so_path;

        auto abi_fn = reinterpret_cast<DendronNativeAbiVersionFn>(::dlsym(handle, "dendron_native_abi_version"));
        auto entry_fn = reinterpret_cast<DendronNativeEntryFn>(::dlsym(handle, "dendron_native_entry"));
        if (!abi_fn || !entry_fn) {
            return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                make_err(ErrorCode::DomainValidationFailed,
                         "Compiled .so missing dendron_native_abi_version or dendron_native_entry symbol"));
        }
        const uint32_t ver = abi_fn();
        if (ver != kDendronNativeAbiVersion) {
            return Result<std::shared_ptr<LoadedSharedLib>>::failure(
                make_err(ErrorCode::SchemaFingerprintMismatch,
                         "Native .so ABI version mismatch: expected " +
                             std::to_string(kDendronNativeAbiVersion) + ", got " + std::to_string(ver)));
        }
        lib->entry_fn = entry_fn;
        insert_mem_cache_locked(cache_key, lib);
        return Result<std::shared_ptr<LoadedSharedLib>>::success(std::move(lib));
    }

    Result<std::shared_ptr<const NativeProgram>> make_fallback_or_fail(
        std::shared_ptr<const AstModule> mod,
        NodeId root,
        const Schema& schema,
        const ExecutionEngine& engine,
        std::string reason,
        std::string cache_key,
        std::string generated_ir) {
        if (!opts.allow_vm_fallback) {
            return Result<std::shared_ptr<const NativeProgram>>::failure(
                make_err(ErrorCode::DomainValidationFailed, std::move(reason), root));
        }
        auto bc = compile_bytecode(std::move(mod), root, schema, engine);
        if (!bc.ok()) {
            return Result<std::shared_ptr<const NativeProgram>>::failure(bc.diagnostics());
        }
        auto impl = std::make_shared<NativeProgramImpl>();
        impl->backend = NativeBackend::BytecodeFallback;
        impl->cache_key = std::move(cache_key);
        impl->fallback_reason = std::move(reason);
        impl->generated_telos_ir = std::move(generated_ir);
        impl->fallback_prog = std::move(bc.value());
        return Result<std::shared_ptr<const NativeProgram>>::success(
            std::make_shared<NativeProgram>(std::move(impl)));
    }

    Result<std::shared_ptr<const NativeProgram>> compile_sync(
        std::shared_ptr<const AstModule> mod,
        NodeId root,
        const Schema& schema,
        const ExecutionEngine& engine,
        const DialectTelosLowerer* dialect_lowerer) {
        if (!mod) {
            return Result<std::shared_ptr<const NativeProgram>>::failure(
                make_err(ErrorCode::InvalidNodeId, "Null AstModule"));
        }

        auto lowered = lower_ast_to_telos(*mod, root, schema, engine, dialect_lowerer);
        if (!lowered.ok()) {
            const std::string reason = lowered.diagnostics().empty()
                                           ? "AST lowering failed"
                                           : lowered.diagnostics()[0].message;
            return make_fallback_or_fail(std::move(mod), root, schema, engine, reason, {}, {});
        }

        LoweredProgramData& ld = lowered.value();

        // Build deterministic SHA-256 content key.
        std::string key_material;
        key_material.reserve(ld.telos_ir.size() + 128);
        key_material += "abi=" + std::to_string(kDendronNativeAbiVersion);
        key_material.push_back('\0');
        key_material += opts.opt_level;
        key_material.push_back('\0');
        key_material += opts.cpu;
        key_material.push_back('\0');
        key_material += std::to_string(schema.fingerprint());
        key_material.push_back('\0');
        key_material += ld.telos_ir;
        const std::string cache_key = sha256_hex(key_material);

        auto lib_res = load_or_compile_so(cache_key, ld.telos_ir);
        if (!lib_res.ok()) {
            const std::string reason = lib_res.diagnostics().empty()
                                           ? "Native .so compile/load failed"
                                           : lib_res.diagnostics()[0].message;
            return make_fallback_or_fail(
                std::move(mod), root, schema, engine, reason, cache_key, std::move(ld.telos_ir));
        }

        auto impl = std::make_shared<NativeProgramImpl>();
        impl->backend = NativeBackend::NativeSo;
        impl->cache_key = cache_key;
        impl->generated_telos_ir = std::move(ld.telos_ir);
        impl->module = std::move(mod);
        impl->engine = &engine;
        impl->root_category = ld.root_category;
        impl->constants = std::move(ld.constants);
        impl->host_expr_calls = std::move(ld.host_expr_calls);
        impl->host_stmt_calls = std::move(ld.host_stmt_calls);
        impl->shared_lib = std::move(lib_res.value());
        return Result<std::shared_ptr<const NativeProgram>>::success(
            std::make_shared<NativeProgram>(std::move(impl)));
    }
};

} // namespace dendron::native_detail

namespace dendron {

AsyncNativeHandle::AsyncNativeHandle(std::shared_ptr<native_detail::AsyncNativeHandleImpl> impl) noexcept
    : impl_(std::move(impl)) {}

AsyncNativeHandle::~AsyncNativeHandle() = default;

ExecResult AsyncNativeHandle::run(EvalFrame& frame,
                                  HostContext& host,
                                  ExecLimits limits,
                                  const AsyncScheduler* scheduler) const noexcept {
    if (!impl_) [[unlikely]] {
        ExecResult res;
        res.signal = ExecSignal::Error;
        res.error = ErrorCode::InvalidNodeId;
        return res;
    }
    if (const NativeProgram* np = impl_->active_native.load(std::memory_order_acquire)) [[likely]] {
        return np->run(frame, host, limits, scheduler);
    }
    return BytecodeVM::run(*impl_->fallback_prog, frame, host, limits, scheduler);
}

bool AsyncNativeHandle::is_native_ready() const noexcept {
    return impl_ && impl_->active_native.load(std::memory_order_acquire) != nullptr;
}

bool AsyncNativeHandle::wait_for_native(std::chrono::milliseconds timeout) const {
    if (!impl_) return false;
    std::unique_lock<std::mutex> lk(impl_->mu);
    impl_->cv.wait_for(lk, timeout, [&]() { return impl_->finished; });
    return impl_->active_native.load(std::memory_order_acquire) != nullptr;
}

NativeBackend AsyncNativeHandle::active_backend() const noexcept {
    return is_native_ready() ? NativeBackend::NativeSo : NativeBackend::BytecodeFallback;
}

std::string AsyncNativeHandle::fallback_reason() const {
    if (!impl_) return "null handle";
    std::lock_guard<std::mutex> lk(impl_->mu);
    return impl_->fallback_reason;
}

NativeCompiler::NativeCompiler(NativeCompilerOptions opts)
    : impl_(std::make_unique<native_detail::NativeCompilerImpl>(std::move(opts))) {}

NativeCompiler::~NativeCompiler() = default;

const NativeCompilerOptions& NativeCompiler::options() const noexcept {
    return impl_->opts;
}

Result<std::shared_ptr<const NativeProgram>> NativeCompiler::compile(
    std::shared_ptr<const AstModule> mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine,
    const DialectTelosLowerer* dialect_lowerer) {
    return impl_->compile_sync(std::move(mod), root, schema, engine, dialect_lowerer);
}

Result<std::shared_ptr<AsyncNativeHandle>> NativeCompiler::compile_async(
    std::shared_ptr<const AstModule> mod,
    NodeId root,
    const Schema& schema,
    const ExecutionEngine& engine,
    const DialectTelosLowerer* dialect_lowerer) {
    if (!mod) {
        return Result<std::shared_ptr<AsyncNativeHandle>>::failure(
            native_detail::make_err(ErrorCode::InvalidNodeId, "Null AstModule"));
    }

    auto bc = compile_bytecode(mod, root, schema, engine);
    if (!bc.ok()) {
        return Result<std::shared_ptr<AsyncNativeHandle>>::failure(bc.diagnostics());
    }

    auto himpl = std::make_shared<native_detail::AsyncNativeHandleImpl>();
    himpl->fallback_prog = std::move(bc.value());

    // Lower synchronously (microseconds!) so we don't retain a raw pointer to Schema or DialectTelosLowerer
    // across threads, then compile/dlopen the .so asynchronously on the worker pool!
    auto lowered = native_detail::lower_ast_to_telos(*mod, root, schema, engine, dialect_lowerer);
    if (!lowered.ok()) {
        himpl->finished = true;
        himpl->fallback_reason = lowered.diagnostics().empty()
                                     ? "AST lowering failed"
                                     : lowered.diagnostics()[0].message;
        return Result<std::shared_ptr<AsyncNativeHandle>>::success(
            std::make_shared<AsyncNativeHandle>(std::move(himpl)));
    }

    auto ld = std::make_shared<native_detail::LoweredProgramData>(std::move(lowered.value()));
    std::string key_material;
    key_material.reserve(ld->telos_ir.size() + 128);
    key_material += "abi=" + std::to_string(native_detail::kDendronNativeAbiVersion);
    key_material.push_back('\0');
    key_material += impl_->opts.opt_level;
    key_material.push_back('\0');
    key_material += impl_->opts.cpu;
    key_material.push_back('\0');
    key_material += std::to_string(schema.fingerprint());
    key_material.push_back('\0');
    key_material += ld->telos_ir;
    std::string cache_key = native_detail::sha256_hex(key_material);

    auto* comp = impl_.get();
    const ExecutionEngine* eng_ptr = &engine;

    // Fast path: if the compiled .so is already hot in memory, attach synchronously (<1 us).
    if (auto hot = comp->lookup_mem_cache(cache_key)) {
        auto pimpl = std::make_shared<native_detail::NativeProgramImpl>();
        pimpl->backend = NativeBackend::NativeSo;
        pimpl->cache_key = std::move(cache_key);
        pimpl->generated_telos_ir = std::move(ld->telos_ir);
        pimpl->module = std::move(mod);
        pimpl->engine = eng_ptr;
        pimpl->root_category = ld->root_category;
        pimpl->constants = std::move(ld->constants);
        pimpl->host_expr_calls = std::move(ld->host_expr_calls);
        pimpl->host_stmt_calls = std::move(ld->host_stmt_calls);
        pimpl->shared_lib = std::move(hot);
        himpl->native_owner = std::make_shared<NativeProgram>(std::move(pimpl));
        himpl->active_native.store(himpl->native_owner.get(), std::memory_order_release);
        himpl->finished = true;
        return Result<std::shared_ptr<AsyncNativeHandle>>::success(
            std::make_shared<AsyncNativeHandle>(std::move(himpl)));
    }

    std::weak_ptr<native_detail::AsyncNativeHandleImpl> weak_himpl = himpl;
    comp->enqueue(weak_himpl, [comp, weak_himpl, mod = std::move(mod), eng_ptr, ld = std::move(ld),
                               cache_key = std::move(cache_key)]() mutable {
        if (weak_himpl.expired()) return;
        auto lib_res = comp->load_or_compile_so(cache_key, ld->telos_ir);
        auto h = weak_himpl.lock();
        if (!h) return;
        std::lock_guard<std::mutex> lk(h->mu);
        if (lib_res.ok()) {
            auto pimpl = std::make_shared<native_detail::NativeProgramImpl>();
            pimpl->backend = NativeBackend::NativeSo;
            pimpl->cache_key = std::move(cache_key);
            pimpl->generated_telos_ir = std::move(ld->telos_ir);
            pimpl->module = std::move(mod);
            pimpl->engine = eng_ptr;
            pimpl->root_category = ld->root_category;
            pimpl->constants = std::move(ld->constants);
            pimpl->host_expr_calls = std::move(ld->host_expr_calls);
            pimpl->host_stmt_calls = std::move(ld->host_stmt_calls);
            pimpl->shared_lib = std::move(lib_res.value());
            h->native_owner = std::make_shared<NativeProgram>(std::move(pimpl));
            h->active_native.store(h->native_owner.get(), std::memory_order_release);
        } else {
            h->fallback_reason = lib_res.diagnostics().empty()
                                     ? "Native .so compile/load failed"
                                     : lib_res.diagnostics()[0].message;
        }
        h->finished = true;
        h->cv.notify_all();
    });

    return Result<std::shared_ptr<AsyncNativeHandle>>::success(
        std::make_shared<AsyncNativeHandle>(std::move(himpl)));
}

TelosCliResult NativeCompiler::verify_telos_ir(std::string_view telos_ir) const {
    return dendron::verify_telos_ir(telos_ir, impl_->resolved_telos_bin, impl_->opts.compile_timeout_ms);
}

TelosCliResult NativeCompiler::explain_telos_ir(std::string_view telos_ir, bool with_mutations) const {
    return dendron::explain_telos_ir(
        telos_ir, impl_->resolved_telos_bin, impl_->opts.compile_timeout_ms, with_mutations);
}

TelosCliResult verify_telos_ir(
    std::string_view telos_ir,
    const std::string& telos_binary,
    uint32_t timeout_ms) {
    TelosCliResult res;
    native_detail::ScopedTempFile tmp;
    if (!native_detail::write_temp_telos_file(telos_ir, tmp, res.error)) {
        return res;
    }

    const std::string bin = native_detail::resolve_telos_binary(telos_binary);
    const std::vector<std::string> args = {
        "verify",
        "--input", tmp.path,
        "--json",
    };
    constexpr size_t kMaxVerifyBytes = 4u * 1024u * 1024u;
    auto sr = native_detail::run_telos_subprocess(bin, args, timeout_ms, kMaxVerifyBytes, false);
    res.ok = sr.ok && !sr.stdout_truncated;
    res.timed_out = sr.timed_out;
    res.exit_code = sr.exit_code;
    res.output = std::move(sr.stdout_data);
    if (sr.stdout_truncated) {
        res.error = "telos verify stdout exceeded 4 MiB limit";
    } else if (!sr.ok) {
        if (sr.timed_out) {
            res.error = "telos verify timed out after " + std::to_string(timeout_ms) + " ms";
        } else if (sr.term_signal != 0) {
            res.error = "telos verify terminated by signal " + std::to_string(sr.term_signal);
            if (!sr.stderr_data.empty()) {
                res.error += ": " + sr.stderr_data;
            }
        } else if (!sr.stderr_data.empty()) {
            res.error = std::move(sr.stderr_data);
        } else {
            res.error = "telos verify failed (exit " + std::to_string(sr.exit_code) + ")";
        }
    }
    return res;
}

TelosCliResult explain_telos_ir(
    std::string_view telos_ir,
    const std::string& telos_binary,
    uint32_t timeout_ms,
    bool with_mutations) {
    TelosCliResult res;
    native_detail::ScopedTempFile tmp;
    if (!native_detail::write_temp_telos_file(telos_ir, tmp, res.error)) {
        return res;
    }

    const std::string bin = native_detail::resolve_telos_binary(telos_binary);
    std::vector<std::string> args = {
        "explain",
        "--input", tmp.path,
        "--json",
        "--max-examples", "0",
        "--max-rejected", "0",
    };
    if (with_mutations) {
        args.emplace_back("--with-mutations");
    }
    constexpr size_t kMaxExplainBytes = 4u * 1024u * 1024u;
    auto sr = native_detail::run_telos_subprocess(bin, args, timeout_ms, kMaxExplainBytes, false);
    res.ok = sr.ok && !sr.stdout_truncated;
    res.timed_out = sr.timed_out;
    res.exit_code = sr.exit_code;
    res.output = std::move(sr.stdout_data);
    if (sr.stdout_truncated) {
        res.error = "telos explain stdout exceeded 4 MiB limit";
    } else if (!sr.ok) {
        if (sr.timed_out) {
            res.error = "telos explain timed out after " + std::to_string(timeout_ms) + " ms";
        } else if (sr.term_signal != 0) {
            res.error = "telos explain terminated by signal " + std::to_string(sr.term_signal);
            if (!sr.stderr_data.empty()) {
                res.error += ": " + sr.stderr_data;
            }
        } else if (!sr.stderr_data.empty()) {
            res.error = std::move(sr.stderr_data);
        } else {
            res.error = "telos explain failed (exit " + std::to_string(sr.exit_code) + ")";
        }
    }
    return res;
}

} // namespace dendron
