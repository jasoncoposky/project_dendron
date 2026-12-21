#include "dendron/synth.hpp"
#include "json.hpp"
#include "node.hpp"
#include "test_main.hpp"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef DENDRON_SYNTH_BIN
#error "DENDRON_SYNTH_BIN must be defined by CMake"
#endif

namespace {

using lite3cpp::Buffer;
using lite3cpp::BufferView;
using lite3cpp::HashedKey;
using lite3cpp::Type;

struct TempDir {
    std::filesystem::path path;

    TempDir() {
        static int counter = 0;
        ++counter;
        path = std::filesystem::path("/tmp") /
               ("dendron_synth_cli_test_" + std::to_string(static_cast<long>(::getpid())) + "_" +
                std::to_string(counter));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }

    std::string write_text(std::string_view name, std::string_view content) const {
        const std::filesystem::path p = path / std::string(name);
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.close();
        return p.string();
    }

    std::string file_path(std::string_view name) const {
        return (path / std::string(name)).string();
    }
};

struct CliRunResult {
    int exit_code = -1;
    std::string stdout_str;
    std::string stderr_str;
};

CliRunResult run_cli(const std::vector<std::string>& args,
                     const std::vector<std::pair<std::string, std::string>>& env_overrides = {},
                     std::string_view stdin_data = {}) {
    CliRunResult res;

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
        return res;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        return res;
    }

    if (pid == 0) {
        ::dup2(in_pipe[0], STDIN_FILENO);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);

        ::close(in_pipe[0]);
        ::close(in_pipe[1]);
        ::close(out_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);

        ::unsetenv("DENDRON_SYNTH_HMAC_KEY");
        for (const auto& [k, v] : env_overrides) {
            if (v.empty()) {
                ::unsetenv(k.c_str());
            } else {
                ::setenv(k.c_str(), v.c_str(), 1);
            }
        }

        std::vector<char*> argv;
        argv.reserve(args.size() + 2);
        std::string bin_path(DENDRON_SYNTH_BIN);
        argv.push_back(bin_path.data());
        std::vector<std::string> owned = args;
        for (std::string& a : owned) {
            argv.push_back(a.data());
        }
        argv.push_back(nullptr);

        ::execv(bin_path.c_str(), argv.data());
        ::_exit(127);
    }

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);

    // Set non-blocking for poll loop
    auto set_nonblock = [](int fd) {
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    };
    set_nonblock(in_pipe[1]);
    set_nonblock(out_pipe[0]);
    set_nonblock(err_pipe[0]);

    size_t in_pos = 0;
    if (stdin_data.empty()) {
        ::close(in_pipe[1]);
        in_pipe[1] = -1;
    }

    char buf[4096];
    while (in_pipe[1] >= 0 || out_pipe[0] >= 0 || err_pipe[0] >= 0) {
        struct pollfd fds[3];
        nfds_t nfds = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (in_pipe[1] >= 0) {
            idx_in = static_cast<int>(nfds);
            fds[nfds++] = {in_pipe[1], POLLOUT, 0};
        }
        if (out_pipe[0] >= 0) {
            idx_out = static_cast<int>(nfds);
            fds[nfds++] = {out_pipe[0], POLLIN, 0};
        }
        if (err_pipe[0] >= 0) {
            idx_err = static_cast<int>(nfds);
            fds[nfds++] = {err_pipe[0], POLLIN, 0};
        }

        const int pr = ::poll(fds, nfds, 10000);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            break;
        }

        if (idx_in >= 0 && (fds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (fds[idx_in].revents & (POLLERR | POLLHUP)) {
                ::close(in_pipe[1]);
                in_pipe[1] = -1;
            } else {
                const ssize_t n =
                    ::write(in_pipe[1], stdin_data.data() + in_pos, stdin_data.size() - in_pos);
                if (n > 0) {
                    in_pos += static_cast<size_t>(n);
                    if (in_pos >= stdin_data.size()) {
                        ::close(in_pipe[1]);
                        in_pipe[1] = -1;
                    }
                } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
                    ::close(in_pipe[1]);
                    in_pipe[1] = -1;
                }
            }
        }

        if (idx_out >= 0 && (fds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
            const ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
            if (n > 0) {
                res.stdout_str.append(buf, static_cast<size_t>(n));
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                ::close(out_pipe[0]);
                out_pipe[0] = -1;
            }
        }

        if (idx_err >= 0 && (fds[idx_err].revents & (POLLIN | POLLHUP | POLLERR))) {
            const ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
            if (n > 0) {
                res.stderr_str.append(buf, static_cast<size_t>(n));
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                ::close(err_pipe[0]);
                err_pipe[0] = -1;
            }
        }
    }

    if (in_pipe[1] >= 0) ::close(in_pipe[1]);
    if (out_pipe[0] >= 0) ::close(out_pipe[0]);
    if (err_pipe[0] >= 0) ::close(err_pipe[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
    }
    return res;
}

class McpSession {
public:
    McpSession(const std::vector<std::string>& extra_args,
               const std::vector<std::pair<std::string, std::string>>& env_overrides = {}) {
        int in_pipe[2] = {-1, -1};
        int out_pipe[2] = {-1, -1};
        int err_pipe[2] = {-1, -1};
        if (::pipe(in_pipe) != 0 || ::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
            return;
        }

        pid_ = ::fork();
        if (pid_ < 0) {
            ::close(in_pipe[0]);
            ::close(in_pipe[1]);
            ::close(out_pipe[0]);
            ::close(out_pipe[1]);
            ::close(err_pipe[0]);
            ::close(err_pipe[1]);
            return;
        }

        if (pid_ == 0) {
            ::dup2(in_pipe[0], STDIN_FILENO);
            ::dup2(out_pipe[1], STDOUT_FILENO);
            ::dup2(err_pipe[1], STDERR_FILENO);

            ::close(in_pipe[0]);
            ::close(in_pipe[1]);
            ::close(out_pipe[0]);
            ::close(out_pipe[1]);
            ::close(err_pipe[0]);
            ::close(err_pipe[1]);

            ::unsetenv("DENDRON_SYNTH_HMAC_KEY");
            for (const auto& [k, v] : env_overrides) {
                if (v.empty()) {
                    ::unsetenv(k.c_str());
                } else {
                    ::setenv(k.c_str(), v.c_str(), 1);
                }
            }

            std::vector<std::string> owned;
            owned.reserve(extra_args.size() + 2);
            owned.emplace_back(DENDRON_SYNTH_BIN);
            owned.emplace_back("--stdio");
            for (const std::string& a : extra_args) {
                owned.push_back(a);
            }
            std::vector<char*> argv;
            argv.reserve(owned.size() + 1);
            for (std::string& a : owned) {
                argv.push_back(a.data());
            }
            argv.push_back(nullptr);

            ::execv(owned[0].c_str(), argv.data());
            ::_exit(127);
        }

        ::close(in_pipe[0]);
        ::close(out_pipe[1]);
        ::close(err_pipe[1]);
        in_fd_ = in_pipe[1];
        out_fd_ = out_pipe[0];
        err_fd_ = err_pipe[0];
    }

    ~McpSession() { close_and_wait(); }

    bool valid() const noexcept { return pid_ > 0 && in_fd_ >= 0 && out_fd_ >= 0; }

    bool send_line(std::string_view line) {
        if (in_fd_ < 0) return false;
        std::string frame;
        frame.reserve(line.size() + 1);
        frame.append(line);
        frame.push_back('\n');
        size_t pos = 0;
        while (pos < frame.size()) {
            const ssize_t n = ::write(in_fd_, frame.data() + pos, frame.size() - pos);
            if (n > 0) {
                pos += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                return false;
            }
        }
        return true;
    }

    bool read_line(std::string& out_line, int timeout_ms = 5000) {
        out_line.clear();
        while (true) {
            const size_t nl = out_buf_.find('\n');
            if (nl != std::string::npos) {
                out_line = out_buf_.substr(0, nl);
                if (!out_line.empty() && out_line.back() == '\r') {
                    out_line.pop_back();
                }
                out_buf_.erase(0, nl + 1);
                return true;
            }
            if (out_fd_ < 0) return false;
            struct pollfd pfd {
                out_fd_, POLLIN, 0
            };
            const int pr = ::poll(&pfd, 1, timeout_ms);
            if (pr <= 0) {
                return false;
            }
            char tmp[4096];
            const ssize_t n = ::read(out_fd_, tmp, sizeof(tmp));
            if (n > 0) {
                out_buf_.append(tmp, static_cast<size_t>(n));
            } else if (n == 0) {
                return false;
            } else if (errno != EINTR) {
                return false;
            }
        }
    }

    bool has_pending_stdout(int timeout_ms = 80) {
        if (!out_buf_.empty()) return true;
        if (out_fd_ < 0) return false;
        struct pollfd pfd {
            out_fd_, POLLIN, 0
        };
        const int pr = ::poll(&pfd, 1, timeout_ms);
        return pr > 0 && (pfd.revents & POLLIN);
    }

    int close_and_wait() {
        if (in_fd_ >= 0) {
            ::close(in_fd_);
            in_fd_ = -1;
        }
        if (out_fd_ >= 0) {
            ::close(out_fd_);
            out_fd_ = -1;
        }
        if (err_fd_ >= 0) {
            char tmp[1024];
            struct pollfd pfd {
                err_fd_, POLLIN, 0
            };
            while (::poll(&pfd, 1, 50) > 0 && (pfd.revents & POLLIN)) {
                const ssize_t n = ::read(err_fd_, tmp, sizeof(tmp));
                if (n <= 0) break;
                stderr_str_.append(tmp, static_cast<size_t>(n));
            }
            ::close(err_fd_);
            err_fd_ = -1;
        }
        if (pid_ > 0) {
            int status = 0;
            while (::waitpid(pid_, &status, 0) < 0 && errno == EINTR) {
            }
            pid_ = -1;
            if (WIFEXITED(status)) {
                exit_code_ = WEXITSTATUS(status);
            }
        }
        return exit_code_;
    }

private:
    pid_t pid_ = -1;
    int in_fd_ = -1;
    int out_fd_ = -1;
    int err_fd_ = -1;
    int exit_code_ = -1;
    std::string out_buf_;
    std::string stderr_str_;
};

bool parse_json_obj(std::string_view json, Buffer& out) {
    try {
        out = lite3cpp::lite3_json::from_json_string(json);
        if (out.size() < lite3cpp::config::node_size) {
            return false;
        }
        const auto* packed = reinterpret_cast<const lite3cpp::PackedNodeLayout*>(out.data());
        return lite3cpp::NodeView(packed).type() == Type::Object;
    } catch (...) {
        return false;
    }
}

constexpr const char* kBrokenPredicateJson = R"({
    "roots": [{
        "op": "core.cmp.equals",
        "children": {
            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "status"}},
            "rhs": {"op": "core.literal.str", "attrs": {"value": "paid"}}
        }
    }]
})";

constexpr const char* kValidPredicateJson = R"({
    "roots": [{
        "op": "core.cmp.eq",
        "children": {
            "lhs": {"op": "lite3.lens.get", "attrs": {"path": "status"}},
            "rhs": {"op": "core.literal.str", "attrs": {"value": "paid"}}
        }
    }]
})";

constexpr const char* kValidActiveTypeJson = R"({
    "name": "cli.Order",
    "version": "1",
    "fields": [
        {"name": "version_num", "type": "i64", "required": true, "min_i64": 1},
        {"name": "total", "type": "i64", "required": true, "min_i64": 0},
        {"name": "status", "type": "str", "required": true, "enum": ["open", "paid"]}
    ],
    "invariants": {
        "total_non_negative": {
            "version": 1,
            "roots": [{
                "op": "core.cmp.gte",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "total"}},
                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 0}}
                }
            }]
        }
    },
    "properties": {
        "is_large": {
            "version": 1,
            "roots": [{
                "op": "core.cmp.gte",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "total"}},
                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 1000}}
                }
            }]
        }
    },
    "transition_guards": {
        "monotonic_version": {
            "version": 1,
            "roots": [{
                "op": "core.cmp.gte",
                "children": {
                    "lhs": {"op": "lite3.active.new_get", "attrs": {"path": "version_num"}},
                    "rhs": {"op": "lite3.active.old_get", "attrs": {"path": "version_num"}}
                }
            }]
        }
    },
    "methods": [{
        "name": "mark_paid",
        "precondition": {
            "version": 1,
            "roots": [{
                "op": "core.cmp.eq",
                "children": {
                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "status"}},
                    "rhs": {"op": "core.literal.str", "attrs": {"value": "open"}}
                }
            }]
        },
        "body": {
            "version": 1,
            "roots": [{
                "op": "core.control.seq",
                "children": [
                    {"op": "lite3.lens.copy_all"},
                    {
                        "op": "lite3.lens.set",
                        "attrs": {"key": "status"},
                        "children": {"value": {"op": "core.literal.str", "attrs": {"value": "paid"}}}
                    },
                    {
                        "op": "lite3.lens.set",
                        "attrs": {"key": "version_num"},
                        "children": {
                            "value": {
                                "op": "core.arith.add",
                                "children": {
                                    "lhs": {"op": "lite3.lens.get", "attrs": {"path": "version_num"}},
                                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 1}}
                                }
                            }
                        }
                    }
                ]
            }]
        }
    }]
})";

}  // namespace

TEST(cli_profiles) {
    const CliRunResult r = run_cli({"profiles"});
    ASSERT_EQ(r.exit_code, 0);

    Buffer doc;
    ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
    const BufferView v = doc.view();
    ASSERT_TRUE(v.try_get_bool(0, HashedKey("z3_enabled")).has_value());

    const auto profiles_ofs = v.try_get_arr(0, HashedKey("profiles"));
    ASSERT_TRUE(profiles_ofs.has_value());
    const uint32_t count = v.arr_size(*profiles_ofs);
    ASSERT_EQ(count, 3u);

    bool found_pred = false;
    bool found_lens = false;
    bool found_at = false;
    for (uint32_t i = 0; i < count; ++i) {
        const auto obj = v.arr_try_get_obj(*profiles_ofs, i);
        ASSERT_TRUE(obj.has_value());
        const auto name = v.try_get_str(*obj, HashedKey("name"));
        ASSERT_TRUE(name.has_value());
        ASSERT_TRUE(v.try_get_str(*obj, HashedKey("description")).has_value());
        ASSERT_TRUE(v.try_get_str(*obj, HashedKey("artifact_kind")).has_value());
        ASSERT_TRUE(v.try_get_str(*obj, HashedKey("trust_tier")).has_value());
        ASSERT_TRUE(v.try_get_bool(*obj, HashedKey("auto_approve_verified")).has_value());
        ASSERT_TRUE(v.try_get_bool(*obj, HashedKey("require_exact_proof")).has_value());
        const auto fp = v.try_get_str(*obj, HashedKey("schema_fingerprint"));
        ASSERT_TRUE(fp.has_value());
        ASSERT_EQ(fp->size(), 18u);  // "0x" + 16 hex chars

        if (*name == "dendron.predicate.v1") found_pred = true;
        if (*name == "dendron.lens.v1") found_lens = true;
        if (*name == "dendron.active_type.v1") found_at = true;
    }
    ASSERT_TRUE(found_pred);
    ASSERT_TRUE(found_lens);
    ASSERT_TRUE(found_at);
}

TEST(cli_schema_json_and_manifest) {
    // 1. Draft-2020-12 JSON Schema (--strict)
    {
        const CliRunResult r =
            run_cli({"schema", "--profile", "dendron.lens.v1", "--strict"});
        ASSERT_EQ(r.exit_code, 0);

        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        const auto schema_uri = v.try_get_str(0, HashedKey("$schema"));
        ASSERT_TRUE(schema_uri.has_value());
        ASSERT_NE(schema_uri->find("2020-12"), std::string_view::npos);
        ASSERT_TRUE(v.try_get_obj(0, HashedKey("$defs")).has_value());
        ASSERT_TRUE(v.try_get_obj(0, HashedKey("properties")).has_value());
    }

    // 2. --no-strict --max-depth 2
    {
        const CliRunResult r = run_cli(
            {"schema", "--profile", "dendron.predicate.v1", "--no-strict", "--max-depth", "2"});
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
    }

    // 3. Compact manifest
    {
        const CliRunResult r =
            run_cli({"schema", "--profile", "dendron.lens.v1", "--format", "manifest"});
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_TRUE(v.try_get_arr(0, HashedKey("ops")).has_value());
        ASSERT_TRUE(v.try_get_str(0, HashedKey("schema_fingerprint")).has_value());
    }

    // 4. Unknown profile -> exit 1
    {
        const CliRunResult r = run_cli({"schema", "--profile", "does.not.exist"});
        ASSERT_EQ(r.exit_code, 1);
    }
}

TEST(cli_fail_closed_without_sealer) {
    TempDir tmp;
    const std::string pred_path = tmp.write_text("pred.json", kValidPredicateJson);
    const std::string dummy_bundle = tmp.write_text("dummy.l3b", "not-a-bundle");
    const std::string input_path = tmp.write_text("in.json", R"({"status":"paid"})");

    // verify without key or --allow-unkeyed -> exit 1
    {
        const CliRunResult r = run_cli(
            {"verify", "--profile", "dendron.predicate.v1", "--author", "agent-1", "--input",
             pred_path});
        ASSERT_EQ(r.exit_code, 1);
        ASSERT_FALSE(r.stderr_str.empty());
    }
    // inspect without key or --allow-unkeyed -> exit 1
    {
        const CliRunResult r = run_cli({"inspect", "--bundle", dummy_bundle});
        ASSERT_EQ(r.exit_code, 1);
    }
    // approve without key or --allow-unkeyed -> exit 1
    {
        const CliRunResult r =
            run_cli({"approve", "--bundle", dummy_bundle, "--approver", "rev-1"});
        ASSERT_EQ(r.exit_code, 1);
    }
    // revoke without key or --allow-unkeyed -> exit 1
    {
        const CliRunResult r = run_cli(
            {"revoke", "--bundle", dummy_bundle, "--revoker", "sec-1", "--reason", "test"});
        ASSERT_EQ(r.exit_code, 1);
    }
    // dry-run without key or --allow-unkeyed -> exit 1
    {
        const CliRunResult r =
            run_cli({"dry-run", "--bundle", dummy_bundle, "--input", input_path});
        ASSERT_EQ(r.exit_code, 1);
    }
}

TEST(cli_verify_repair_and_keyed_predicate_roundtrip) {
    TempDir tmp;
    const std::string broken_path = tmp.write_text("broken.json", kBrokenPredicateJson);
    const std::string valid_path = tmp.write_text("valid.json", kValidPredicateJson);
    const std::string tests_path = tmp.write_text("tests.json", R"([
        {"name": "match_paid", "input": {"status": "paid"}, "expected": true, "expected_ok": true},
        {"name": "nomatch_open", "input": {"status": "open"}, "expected": false, "expected_ok": true}
    ])");
    const std::string bundle_path = tmp.file_path("pred.l3b");
    const std::string key_file_path = tmp.write_text("hmac.key", "super-secret-cli-key-123\r\n");

    const std::vector<std::pair<std::string, std::string>> key_env = {
        {"DENDRON_SYNTH_HMAC_KEY", "super-secret-cli-key-123"},
    };
    const std::vector<std::pair<std::string, std::string>> wrong_key_env = {
        {"DENDRON_SYNTH_HMAC_KEY", "wrong-secret-key"},
    };

    // 1. Broken AST -> exit 2 with ranked candidate "core.cmp.eq"
    {
        const CliRunResult r = run_cli(
            {"verify", "--profile", "dendron.predicate.v1", "--author", "agent-1", "--input",
             broken_path},
            key_env);
        ASSERT_EQ(r.exit_code, 2);

        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(true), false);
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
        const auto cand_sha = v.try_get_str(0, HashedKey("candidate_sha256"));
        ASSERT_TRUE(cand_sha.has_value());
        ASSERT_EQ(cand_sha->size(), 64u);

        const auto diags = v.try_get_arr(0, HashedKey("diagnostics"));
        ASSERT_TRUE(diags.has_value());
        ASSERT_GT(v.arr_size(*diags), 0u);
        const auto d0 = v.arr_try_get_obj(*diags, 0);
        ASSERT_TRUE(d0.has_value());
        const auto cands = v.try_get_arr(*d0, HashedKey("candidates"));
        ASSERT_TRUE(cands.has_value());
        ASSERT_GT(v.arr_size(*cands), 0u);
        const auto top = v.arr_try_get_str(*cands, 0);
        ASSERT_TRUE(top.has_value());
        ASSERT_EQ(*top, "core.cmp.eq");
    }

    // 2. Repaired AST with --tests and --key-file (stripping \r\n cleanly) -> exit 0, APPROVED, writes .l3b
    std::string bundle_id;
    {
        const CliRunResult r = run_cli(
            {"--key-file", key_file_path, "verify", "--profile", "dendron.predicate.v1",
             "--author", "agent-1", "--input", valid_path, "--tests", tests_path, "--out",
             bundle_path});
        ASSERT_EQ(r.exit_code, 0);

        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("status")).value_or(""), "APPROVED");
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
        const auto bid = v.try_get_str(0, HashedKey("bundle_id"));
        ASSERT_TRUE(bid.has_value());
        ASSERT_EQ(bid->size(), 64u);
        bundle_id = std::string(*bid);
        const auto b64 = v.try_get_str(0, HashedKey("bundle_base64"));
        ASSERT_TRUE(b64.has_value());
        ASSERT_FALSE(b64->empty());

        const auto dry_run = v.try_get_arr(0, HashedKey("dry_run"));
        ASSERT_TRUE(dry_run.has_value());
        ASSERT_EQ(v.arr_size(*dry_run), 2u);

        const auto cert = v.try_get_obj(0, HashedKey("certificate"));
        ASSERT_TRUE(cert.has_value());
        ASSERT_EQ(v.try_get_bool(*cert, HashedKey("validated")).value_or(false), true);
        ASSERT_EQ(v.try_get_bool(*cert, HashedKey("dry_run_passed")).value_or(false), true);
        ASSERT_EQ(v.try_get_i64(*cert, HashedKey("dry_run_count")).value_or(0), 2);
        ASSERT_TRUE(std::filesystem::exists(bundle_path));
    }

    // 3. inspect with env key (verifies --key-file stripped \r\n identically to env var!)
    {
        const CliRunResult r = run_cli({"inspect", "--bundle", bundle_path}, key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("bundle_id")).value_or(""), bundle_id);
        ASSERT_EQ(v.try_get_str(0, HashedKey("profile")).value_or(""), "dendron.predicate.v1");
        ASSERT_TRUE(v.try_get_obj(0, HashedKey("payload")).has_value());
        const auto life = v.try_get_obj(0, HashedKey("lifecycle"));
        ASSERT_TRUE(life.has_value());
        ASSERT_EQ(v.try_get_str(*life, HashedKey("status")).value_or(""), "APPROVED");
    }

    // 4. inspect with wrong key -> exit 2
    {
        const CliRunResult r = run_cli({"inspect", "--bundle", bundle_path}, wrong_key_env);
        ASSERT_EQ(r.exit_code, 2);
    }

    // 5. dry-run matching and non-matching records
    {
        const std::string rec_paid = tmp.write_text("paid.json", R"({"status":"paid"})");
        const CliRunResult r =
            run_cli({"dry-run", "--bundle", bundle_path, "--input", rec_paid}, key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("actual_json")).value_or(""), "true");
    }
    {
        const std::string rec_open = tmp.write_text("open.json", R"({"status":"open"})");
        const CliRunResult r =
            run_cli({"dry-run", "--bundle", bundle_path, "--input", rec_open}, key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("actual_json")).value_or(""), "false");
    }
}

TEST(cli_active_type_governance_roundtrip) {
    TempDir tmp;
    const std::string at_path = tmp.write_text("order_at.json", kValidActiveTypeJson);
    const std::string ver_bundle = tmp.file_path("order_ver.l3b");
    const std::string app_bundle = tmp.file_path("order_app.l3b");
    const std::string rev_bundle = tmp.file_path("order_rev.l3b");
    const std::string rec_open =
        tmp.write_text("rec_open.json", R"({"version_num":1,"total":1500,"status":"open"})");
    const std::string rec_paid =
        tmp.write_text("rec_paid.json", R"({"version_num":2,"total":1500,"status":"paid"})");

    const std::vector<std::pair<std::string, std::string>> key_env = {
        {"DENDRON_SYNTH_HMAC_KEY", "active-type-governance-secret"},
    };

    // 1. Verify -> VERIFIED (StateMutating never auto-approves)
    {
        const CliRunResult r = run_cli(
            {"verify", "--profile", "dendron.active_type.v1", "--author", "synth-author",
             "--input", at_path, "--out", ver_bundle},
            key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("status")).value_or(""), "VERIFIED");
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
    }

    // 2. dry-run works on VERIFIED bundle (validate, property, transition, method)
    {
        const CliRunResult r = run_cli(
            {"dry-run", "--bundle", ver_bundle, "--input", rec_open, "--op", "validate"}, key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_str(0, HashedKey("actual_json")).value_or(""), "true");
    }
    {
        const CliRunResult r = run_cli(
            {"dry-run", "--bundle", ver_bundle, "--input", rec_open, "--op", "property",
             "--target", "is_large"},
            key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_str(0, HashedKey("actual_json")).value_or(""), "true");
    }
    {
        const CliRunResult r = run_cli(
            {"dry-run", "--bundle", ver_bundle, "--input", rec_open, "--new-state", rec_paid,
             "--op", "transition"},
            key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_str(0, HashedKey("actual_json")).value_or(""), "true");
    }
    {
        const CliRunResult r = run_cli(
            {"dry-run", "--bundle", ver_bundle, "--input", rec_open, "--op", "method", "--target",
             "mark_paid"},
            key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const auto actual = doc.view().try_get_str(0, HashedKey("actual_json"));
        ASSERT_TRUE(actual.has_value());
        ASSERT_NE(actual->find("\"paid\""), std::string_view::npos);
    }

    // 3. Self-approval rejected -> exit 2
    {
        const CliRunResult r = run_cli(
            {"approve", "--bundle", ver_bundle, "--approver", "synth-author"}, key_env);
        ASSERT_EQ(r.exit_code, 2);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("ok")).value_or(true), false);
    }

    // 4. Distinct approver succeeds -> exit 0, APPROVED
    {
        const CliRunResult r = run_cli(
            {"approve", "--bundle", ver_bundle, "--approver", "human-reviewer", "--out",
             app_bundle},
            key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("status")).value_or(""), "APPROVED");
        ASSERT_EQ(v.try_get_str(0, HashedKey("approver_id")).value_or(""), "human-reviewer");
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
    }

    // 5. Revoke -> exit 0, REVOKED
    {
        const CliRunResult r = run_cli(
            {"revoke", "--bundle", app_bundle, "--revoker", "security-ops", "--reason",
             "deprecated-v1", "--out", rev_bundle},
            key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(v.try_get_str(0, HashedKey("status")).value_or(""), "REVOKED");
        ASSERT_EQ(v.try_get_str(0, HashedKey("revoked_by")).value_or(""), "security-ops");
        ASSERT_EQ(v.try_get_str(0, HashedKey("revoke_reason")).value_or(""), "deprecated-v1");
        ASSERT_EQ(v.try_get_bool(0, HashedKey("keyed")).value_or(false), true);
    }

    // 6. dry-run on REVOKED bundle -> exit 2 rejected
    {
        const CliRunResult r = run_cli(
            {"dry-run", "--bundle", rev_bundle, "--input", rec_open, "--op", "validate"}, key_env);
        ASSERT_EQ(r.exit_code, 2);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("ok")).value_or(true), false);
    }

    // 7. inspect on REVOKED bundle still succeeds and shows status REVOKED
    {
        const CliRunResult r = run_cli({"inspect", "--bundle", rev_bundle}, key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const auto life = doc.view().try_get_obj(0, HashedKey("lifecycle"));
        ASSERT_TRUE(life.has_value());
        ASSERT_EQ(doc.view().try_get_str(*life, HashedKey("status")).value_or(""), "REVOKED");
        ASSERT_EQ(doc.view().try_get_str(*life, HashedKey("revoked_by")).value_or(""),
                  "security-ops");
        ASSERT_EQ(doc.view().try_get_str(*life, HashedKey("revoke_reason")).value_or(""),
                  "deprecated-v1");
    }
}

TEST(mcp_stdio_unkeyed_session) {
    McpSession sess({"--allow-unkeyed"});
    ASSERT_TRUE(sess.valid());

    std::string line;

    // 1. initialize
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const BufferView v = doc.view();
        ASSERT_EQ(v.try_get_str(0, HashedKey("jsonrpc")).value_or(""), "2.0");
        ASSERT_EQ(v.try_get_i64(0, HashedKey("id")).value_or(-1), 1);
        const auto res = v.try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(v.try_get_str(*res, HashedKey("protocolVersion")).value_or(""), "2024-11-05");
        const auto info = v.try_get_obj(*res, HashedKey("serverInfo"));
        ASSERT_TRUE(info.has_value());
        ASSERT_EQ(v.try_get_str(*info, HashedKey("name")).value_or(""), "dendron-synth");
        const auto caps = v.try_get_obj(*res, HashedKey("capabilities"));
        ASSERT_TRUE(caps.has_value());
        ASSERT_TRUE(v.try_get_obj(*caps, HashedKey("tools")).has_value());
        ASSERT_TRUE(v.try_get_obj(*caps, HashedKey("resources")).has_value());
    }

    // 2. notifications/initialized -> NO spurious output
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","method":"notifications/initialized"})"));
    ASSERT_FALSE(sess.has_pending_stdout(100));

    // 3. ping
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","id":2,"method":"ping"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().try_get_i64(0, HashedKey("id")).value_or(-1), 2);
        ASSERT_TRUE(doc.view().try_get_obj(0, HashedKey("result")).has_value());
    }

    // 4. resources/list
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","id":3,"method":"resources/list"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        const auto arr = doc.view().try_get_arr(*res, HashedKey("resources"));
        ASSERT_TRUE(arr.has_value());
        // 1 profiles + 3*(schema + manifest) = 7 resources
        ASSERT_EQ(doc.view().arr_size(*arr), 7u);
    }

    // 5. resources/templates/list
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","id":4,"method":"resources/templates/list"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        const auto arr = doc.view().try_get_arr(*res, HashedKey("resourceTemplates"));
        ASSERT_TRUE(arr.has_value());
        ASSERT_EQ(doc.view().arr_size(*arr), 2u);
    }

    // 6. resources/read (dendron://schema/dendron.predicate.v1)
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"dendron://schema/dendron.predicate.v1"}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        const auto contents = doc.view().try_get_arr(*res, HashedKey("contents"));
        ASSERT_TRUE(contents.has_value());
        ASSERT_EQ(doc.view().arr_size(*contents), 1u);
        const auto c0 = doc.view().arr_try_get_obj(*contents, 0);
        ASSERT_TRUE(c0.has_value());
        ASSERT_EQ(doc.view().try_get_str(*c0, HashedKey("mimeType")).value_or(""),
                  "application/json");
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());
        Buffer schema_doc;
        ASSERT_TRUE(parse_json_obj(*text, schema_doc));
        ASSERT_TRUE(schema_doc.view().try_get_str(0, HashedKey("$schema")).has_value());
    }

    // 6b. resources/read (dendron://profiles and dendron://manifest/dendron.lens.v1)
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":51,"method":"resources/read","params":{"uri":"dendron://profiles"}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        const auto contents = doc.view().try_get_arr(*res, HashedKey("contents"));
        ASSERT_TRUE(contents.has_value());
        const auto c0 = doc.view().arr_try_get_obj(*contents, 0);
        ASSERT_TRUE(c0.has_value());
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());
        Buffer pdoc;
        ASSERT_TRUE(parse_json_obj(*text, pdoc));
        ASSERT_TRUE(pdoc.view().try_get_arr(0, HashedKey("profiles")).has_value());
    }
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":52,"method":"resources/read","params":{"uri":"dendron://manifest/dendron.lens.v1"}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        const auto contents = doc.view().try_get_arr(*res, HashedKey("contents"));
        ASSERT_TRUE(contents.has_value());
        const auto c0 = doc.view().arr_try_get_obj(*contents, 0);
        ASSERT_TRUE(c0.has_value());
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());
        Buffer mdoc;
        ASSERT_TRUE(parse_json_obj(*text, mdoc));
        ASSERT_TRUE(mdoc.view().try_get_arr(0, HashedKey("ops")).has_value());
    }

    // 7. tools/list
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","id":6,"method":"tools/list"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        const auto tools = doc.view().try_get_arr(*res, HashedKey("tools"));
        ASSERT_TRUE(tools.has_value());
        ASSERT_EQ(doc.view().arr_size(*tools), 7u);
    }

    // 7b. tools/call -> dendron_get_schema (json-schema & manifest)
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":61,"method":"tools/call","params":{"name":"dendron_get_schema","arguments":{"profile":"dendron.lens.v1","strict":true,"max_depth":1}}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
    }
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":62,"method":"tools/call","params":{"name":"dendron_get_schema","arguments":{"profile":"dendron.lens.v1","format":"manifest"}}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
    }

    // 8. tools/call -> dendron_verify_and_package (unkeyed -> keyed: false)
    std::string bundle_b64;
    ASSERT_TRUE(sess.send_line(
        R"({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"dendron_verify_and_package","arguments":{"profile":"dendron.predicate.v1","author_id":"mcp-agent","payload":{"roots":[{"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"status"}},"rhs":{"op":"core.literal.str","attrs":{"value":"paid"}}}}]}}}})"
    ));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
        const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
        ASSERT_TRUE(content.has_value());
        const auto c0 = doc.view().arr_try_get_obj(*content, 0);
        ASSERT_TRUE(c0.has_value());
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());

        Buffer inner;
        ASSERT_TRUE(parse_json_obj(*text, inner));
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("keyed")).value_or(true), false);
        ASSERT_EQ(inner.view().try_get_str(0, HashedKey("status")).value_or(""), "APPROVED");
        const auto b64 = inner.view().try_get_str(0, HashedKey("bundle_base64"));
        ASSERT_TRUE(b64.has_value());
        ASSERT_FALSE(b64->empty());
        bundle_b64 = std::string(*b64);
    }

    // 9. tools/call -> dendron_dry_run_bundle
    ASSERT_TRUE(sess.send_line(
        std::string(R"({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"dendron_dry_run_bundle","arguments":{"bundle_base64":")") +
        bundle_b64 + R"(","input":{"status":"paid"}}}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
        const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
        ASSERT_TRUE(content.has_value());
        const auto c0 = doc.view().arr_try_get_obj(*content, 0);
        ASSERT_TRUE(c0.has_value());
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());

        Buffer inner;
        ASSERT_TRUE(parse_json_obj(*text, inner));
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("keyed")).value_or(true), false);
        ASSERT_EQ(inner.view().try_get_str(0, HashedKey("actual_json")).value_or(""), "true");
    }

    // 10. tools/call -> dendron_inspect_bundle
    ASSERT_TRUE(sess.send_line(
        std::string(R"({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"dendron_inspect_bundle","arguments":{"bundle_base64":")") +
        bundle_b64 + R"("}}})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
        const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
        ASSERT_TRUE(content.has_value());
        const auto c0 = doc.view().arr_try_get_obj(*content, 0);
        ASSERT_TRUE(c0.has_value());
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());

        Buffer inner;
        ASSERT_TRUE(parse_json_obj(*text, inner));
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("keyed")).value_or(true), false);
        ASSERT_EQ(inner.view().try_get_str(0, HashedKey("profile")).value_or(""),
                  "dendron.predicate.v1");
    }

    // 11. Unknown method -> -32601
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","id":10,"method":"unknown/method"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto err = doc.view().try_get_obj(0, HashedKey("error"));
        ASSERT_TRUE(err.has_value());
        ASSERT_EQ(doc.view().try_get_i64(*err, HashedKey("code")).value_or(0), -32601);
    }

    // 12. Parse error -> -32700
    ASSERT_TRUE(sess.send_line("{not valid json"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        const auto err = doc.view().try_get_obj(0, HashedKey("error"));
        ASSERT_TRUE(err.has_value());
        ASSERT_EQ(doc.view().try_get_i64(*err, HashedKey("code")).value_or(0), -32700);
    }

    // 12b. Strict JSON-RPC 2.0 envelope validation -> -32600
    // Missing "jsonrpc"
    ASSERT_TRUE(sess.send_line(R"({"id":120,"method":"ping"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().try_get_i64(0, HashedKey("id")).value_or(-1), 120);
        const auto err = doc.view().try_get_obj(0, HashedKey("error"));
        ASSERT_TRUE(err.has_value());
        ASSERT_EQ(doc.view().try_get_i64(*err, HashedKey("code")).value_or(0), -32600);
    }
    // Wrong "jsonrpc": "1.0"
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"1.0","id":121,"method":"ping"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().try_get_i64(0, HashedKey("id")).value_or(-1), 121);
        const auto err = doc.view().try_get_obj(0, HashedKey("error"));
        ASSERT_TRUE(err.has_value());
        ASSERT_EQ(doc.view().try_get_i64(*err, HashedKey("code")).value_or(0), -32600);
    }
    // Empty object {} (missing both jsonrpc and method, no id -> id: null, -32600)
    ASSERT_TRUE(sess.send_line("{}"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().get_type_noexcept(0, HashedKey("id")), Type::Null);
        const auto err = doc.view().try_get_obj(0, HashedKey("error"));
        ASSERT_TRUE(err.has_value());
        ASSERT_EQ(doc.view().try_get_i64(*err, HashedKey("code")).value_or(0), -32600);
    }
    // Valid jsonrpc "2.0" but missing method and no id -> -32600
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().get_type_noexcept(0, HashedKey("id")), Type::Null);
        const auto err = doc.view().try_get_obj(0, HashedKey("error"));
        ASSERT_TRUE(err.has_value());
        ASSERT_EQ(doc.view().try_get_i64(*err, HashedKey("code")).value_or(0), -32600);
    }

    // 12c. Deeply nested (20-level) inline AST payload over MCP dendron_verify_and_package
    {
        // Build 20 nested core.logic.not nodes around a satisfiable core.cmp.eq leaf (40+ JSON levels)
        std::string nested =
            R"({"op":"core.cmp.eq","children":{"lhs":{"op":"lite3.lens.get","attrs":{"path":"status"}},"rhs":{"op":"core.literal.str","attrs":{"value":"paid"}}}})";
        for (int depth = 0; depth < 20; ++depth) {
            nested = R"({"op":"core.logic.not","children":{"operand":)" + nested + R"(}})";
        }
        const std::string deep_req =
            std::string(R"({"jsonrpc":"2.0","id":122,"method":"tools/call","params":{"name":"dendron_verify_and_package","arguments":{"profile":"dendron.predicate.v1","author_id":"deep-agent","payload":{"roots":[)") +
            nested + R"(]}}}})";
        ASSERT_TRUE(sess.send_line(deep_req));
        ASSERT_TRUE(sess.read_line(line));
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().try_get_i64(0, HashedKey("id")).value_or(-1), 122);
        const auto res = doc.view().try_get_obj(0, HashedKey("result"));
        ASSERT_TRUE(res.has_value());
        ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
        const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
        ASSERT_TRUE(content.has_value());
        const auto c0 = doc.view().arr_try_get_obj(*content, 0);
        ASSERT_TRUE(c0.has_value());
        const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
        ASSERT_TRUE(text.has_value());
        Buffer inner;
        ASSERT_TRUE(parse_json_obj(*text, inner));
        ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(inner.view().try_get_str(0, HashedKey("status")).value_or(""), "APPROVED");
    }

    // 13. Oversized line (> 1 MiB) rejected cleanly without killing server
    {
        std::string huge(1048576 + 128, 'a');
        ASSERT_TRUE(sess.send_line(huge));
        ASSERT_TRUE(sess.read_line(line));
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_TRUE(doc.view().try_get_obj(0, HashedKey("error")).has_value());
    }
    // Subsequent ping still works!
    ASSERT_TRUE(sess.send_line(R"({"jsonrpc":"2.0","id":11,"method":"ping"})"));
    ASSERT_TRUE(sess.read_line(line));
    {
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(line, doc));
        ASSERT_EQ(doc.view().try_get_i64(0, HashedKey("id")).value_or(-1), 11);
        ASSERT_TRUE(doc.view().try_get_obj(0, HashedKey("result")).has_value());
    }

    ASSERT_EQ(sess.close_and_wait(), 0);
}

TEST(mcp_stdio_keyed_governance_and_fail_closed) {
    // Part A: Keyed session with DENDRON_SYNTH_HMAC_KEY -> verify -> approve -> revoke
    {
        McpSession sess({}, {{"DENDRON_SYNTH_HMAC_KEY", "mcp-keyed-secret-xyz"}});
        ASSERT_TRUE(sess.valid());

        std::string line;
        std::string ver_b64;

        // Compact single-line ActiveType JSON inside tools/call
        std::string at_compact;
        for (const char* p = kValidActiveTypeJson; *p; ++p) {
            if (*p != '\n' && *p != '\r') at_compact.push_back(*p);
        }

        const std::string verify_req =
            std::string(R"({"jsonrpc":"2.0","id":"v1","method":"tools/call","params":{"name":"dendron_verify_and_package","arguments":{"profile":"dendron.active_type.v1","author_id":"mcp-bot","payload":)") +
            at_compact + R"(}}})";
        ASSERT_TRUE(sess.send_line(verify_req));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            ASSERT_EQ(doc.view().try_get_str(0, HashedKey("id")).value_or(""), "v1");
            const auto res = doc.view().try_get_obj(0, HashedKey("result"));
            ASSERT_TRUE(res.has_value());
            ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
            const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
            ASSERT_TRUE(content.has_value());
            const auto c0 = doc.view().arr_try_get_obj(*content, 0);
            ASSERT_TRUE(c0.has_value());
            const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
            ASSERT_TRUE(text.has_value());

            Buffer inner;
            ASSERT_TRUE(parse_json_obj(*text, inner));
            ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
            ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("keyed")).value_or(false), true);
            ASSERT_EQ(inner.view().try_get_str(0, HashedKey("status")).value_or(""), "VERIFIED");
            ver_b64 = std::string(inner.view().try_get_str(0, HashedKey("bundle_base64")).value_or(""));
            ASSERT_FALSE(ver_b64.empty());
        }

        // Self-approval rejected
        ASSERT_TRUE(sess.send_line(
            std::string(R"({"jsonrpc":"2.0","id":"a1","method":"tools/call","params":{"name":"dendron_approve_bundle","arguments":{"bundle_base64":")") +
            ver_b64 + R"(","approver_id":"mcp-bot"}}})"));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            const auto res = doc.view().try_get_obj(0, HashedKey("result"));
            ASSERT_TRUE(res.has_value());
            ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(false), true);
        }

        // Distinct approver succeeds
        std::string app_b64;
        ASSERT_TRUE(sess.send_line(
            std::string(R"({"jsonrpc":"2.0","id":"a2","method":"tools/call","params":{"name":"dendron_approve_bundle","arguments":{"bundle_base64":")") +
            ver_b64 + R"(","approver_id":"mcp-reviewer"}}})"));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            const auto res = doc.view().try_get_obj(0, HashedKey("result"));
            ASSERT_TRUE(res.has_value());
            ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
            const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
            ASSERT_TRUE(content.has_value());
            const auto c0 = doc.view().arr_try_get_obj(*content, 0);
            ASSERT_TRUE(c0.has_value());
            const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
            ASSERT_TRUE(text.has_value());

            Buffer inner;
            ASSERT_TRUE(parse_json_obj(*text, inner));
            ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
            ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("keyed")).value_or(false), true);
            ASSERT_EQ(inner.view().try_get_str(0, HashedKey("status")).value_or(""), "APPROVED");
            app_b64 = std::string(inner.view().try_get_str(0, HashedKey("bundle_base64")).value_or(""));
            ASSERT_FALSE(app_b64.empty());
        }

        // Revoke over MCP
        std::string rev_b64;
        ASSERT_TRUE(sess.send_line(
            std::string(R"({"jsonrpc":"2.0","id":"r1","method":"tools/call","params":{"name":"dendron_revoke_bundle","arguments":{"bundle_base64":")") +
            app_b64 + R"(","revoker_id":"mcp-sec","reason":"rotated"}}})"));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            const auto res = doc.view().try_get_obj(0, HashedKey("result"));
            ASSERT_TRUE(res.has_value());
            ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
            const auto content = doc.view().try_get_arr(*res, HashedKey("content"));
            ASSERT_TRUE(content.has_value());
            const auto c0 = doc.view().arr_try_get_obj(*content, 0);
            ASSERT_TRUE(c0.has_value());
            const auto text = doc.view().try_get_str(*c0, HashedKey("text"));
            ASSERT_TRUE(text.has_value());

            Buffer inner;
            ASSERT_TRUE(parse_json_obj(*text, inner));
            ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
            ASSERT_EQ(inner.view().try_get_bool(0, HashedKey("keyed")).value_or(false), true);
            ASSERT_EQ(inner.view().try_get_str(0, HashedKey("status")).value_or(""), "REVOKED");
            rev_b64 = std::string(inner.view().try_get_str(0, HashedKey("bundle_base64")).value_or(""));
            ASSERT_FALSE(rev_b64.empty());
        }

        // Dry-run on revoked bundle fails
        ASSERT_TRUE(sess.send_line(
            std::string(R"({"jsonrpc":"2.0","id":"d1","method":"tools/call","params":{"name":"dendron_dry_run_bundle","arguments":{"bundle_base64":")") +
            rev_b64 + R"(","input":{"version_num":1,"total":100,"status":"open"},"op":"validate"}}})"));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            const auto res = doc.view().try_get_obj(0, HashedKey("result"));
            ASSERT_TRUE(res.has_value());
            ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(false), true);
        }

        ASSERT_EQ(sess.close_and_wait(), 0);
    }

    // Part B: Unconfigured --stdio fails closed on sealing tools, allows profiles/schema
    {
        McpSession sess({});
        ASSERT_TRUE(sess.valid());
        std::string line;

        // dendron_list_profiles works without sealer
        ASSERT_TRUE(sess.send_line(
            R"({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dendron_list_profiles","arguments":{}}})"));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            const auto res = doc.view().try_get_obj(0, HashedKey("result"));
            ASSERT_TRUE(res.has_value());
            ASSERT_EQ(doc.view().try_get_bool(*res, HashedKey("isError")).value_or(true), false);
        }

        // dendron_verify_and_package fails closed with JSON-RPC error
        ASSERT_TRUE(sess.send_line(
            R"({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dendron_verify_and_package","arguments":{"profile":"dendron.predicate.v1","author_id":"a","payload":{"roots":[{"op":"core.literal.bool","attrs":{"value":true}}]}}}})"));
        ASSERT_TRUE(sess.read_line(line));
        {
            Buffer doc;
            ASSERT_TRUE(parse_json_obj(line, doc));
            const auto err = doc.view().try_get_obj(0, HashedKey("error"));
            ASSERT_TRUE(err.has_value());
            ASSERT_FALSE(doc.view().try_get_str(*err, HashedKey("message")).value_or("").empty());
        }

        ASSERT_EQ(sess.close_and_wait(), 0);
    }
}

TEST(cli_invariants_stdin_keyid_and_unkeyed_isolation) {
    TempDir tmp;

    // Check whether Z3 is enabled on this build
    const CliRunResult prof_res = run_cli({"profiles"});
    ASSERT_EQ(prof_res.exit_code, 0);
    Buffer prof_doc;
    ASSERT_TRUE(parse_json_obj(prof_res.stdout_str, prof_doc));
    const bool z3_enabled = prof_doc.view().try_get_bool(0, HashedKey("z3_enabled")).value_or(false);

    // 1. Verify via stdin (`--input -`), custom `--key-id`, `--parent`, `--z3-timeout-ms`,
    //    and `--invariants` with both inline JSON object AST and JSON string AST!
    const std::string lens_drop_ssn = R"({
        "roots": [{
            "op": "core.control.seq",
            "children": [
                {"op": "lite3.lens.copy_all"},
                {"op": "lite3.lens.drop", "attrs": {"key": "ssn"}}
            ]
        }]
    })";
    const std::string lens_leak_ssn = R"({
        "roots": [{
            "op": "lite3.lens.copy_all"
        }]
    })";
    const std::string inv_path = tmp.write_text("invariants.json", R"([
        {
            "name": "no_ssn_inline",
            "property": {
                "roots": [{
                    "op": "core.logic.not",
                    "children": {
                        "operand": {"op": "lite3.lens.has", "attrs": {"path": "ssn"}}
                    }
                }]
            }
        },
        {
            "name": "no_ssn_string",
            "precondition": "{\"roots\":[{\"op\":\"core.literal.bool\",\"attrs\":{\"value\":true}}]}",
            "property": "{\"roots\":[{\"op\":\"core.logic.not\",\"children\":{\"operand\":{\"op\":\"lite3.lens.has\",\"attrs\":{\"path\":\"ssn\"}}}}]}"
        }
    ])");

    const std::string lens_bundle = tmp.file_path("lens.l3b");
    const std::vector<std::pair<std::string, std::string>> key_env = {
        {"DENDRON_SYNTH_HMAC_KEY", "lens-hmac-secret"},
    };

    // Safe lens passes with custom key-id & parent
    {
        const CliRunResult r = run_cli(
            {"--key-id", "prod-key-42", "verify", "--profile", "dendron.lens.v1", "--author",
             "lens-bot", "--input", "-", "--invariants", inv_path, "--parent", "parent-001",
             "--z3-timeout-ms", "3000", "--out", lens_bundle},
            key_env,
            lens_drop_ssn);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("keyed")).value_or(false), true);
        if (z3_enabled) {
            const auto cert = doc.view().try_get_obj(0, HashedKey("certificate"));
            ASSERT_TRUE(cert.has_value());
            ASSERT_EQ(doc.view().try_get_str(*cert, HashedKey("z3_status")).value_or(""), "Proven");
        }
    }

    // Inspect verifies custom key_id and parent_bundle_id
    {
        const CliRunResult r =
            run_cli({"--key-id", "prod-key-42", "inspect", "--bundle", lens_bundle}, key_env);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        const auto seal = doc.view().try_get_obj(0, HashedKey("seal"));
        ASSERT_TRUE(seal.has_value());
        ASSERT_EQ(doc.view().try_get_str(*seal, HashedKey("key_id")).value_or(""), "prod-key-42");
        const auto prov = doc.view().try_get_obj(0, HashedKey("provenance"));
        ASSERT_TRUE(prov.has_value());
        ASSERT_EQ(doc.view().try_get_str(*prov, HashedKey("parent_bundle_id")).value_or(""),
                  "parent-001");
    }

    // Leaky lens fails Z3 invariant check when Z3 is enabled
    if (z3_enabled) {
        const CliRunResult r = run_cli(
            {"verify", "--profile", "dendron.lens.v1", "--author", "lens-bot", "--input", "-",
             "--invariants", inv_path},
            key_env,
            lens_leak_ssn);
        ASSERT_EQ(r.exit_code, 2);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("ok")).value_or(true), false);
        const auto cert = doc.view().try_get_obj(0, HashedKey("certificate"));
        ASSERT_TRUE(cert.has_value());
        ASSERT_EQ(doc.view().try_get_str(*cert, HashedKey("z3_status")).value_or(""),
                  "Counterexample");
    }

    // 2. Unkeyed CLI verify sets keyed: false, and keyed inspect MUST reject unkeyed bundle!
    const std::string unkeyed_bundle = tmp.file_path("unkeyed.l3b");
    {
        const CliRunResult r = run_cli(
            {"--allow-unkeyed", "verify", "--profile", "dendron.predicate.v1", "--author",
             "local-dev", "--input", "-", "--out", unkeyed_bundle},
            {},
            kValidPredicateJson);
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("keyed")).value_or(true), false);
    }
    {
        // Keyed inspect rejects unkeyed bundle fail-closed!
        const CliRunResult r = run_cli({"inspect", "--bundle", unkeyed_bundle}, key_env);
        ASSERT_EQ(r.exit_code, 2);
    }
    {
        // --allow-unkeyed inspect succeeds and reports keyed: false
        const CliRunResult r =
            run_cli({"--allow-unkeyed", "inspect", "--bundle", unkeyed_bundle});
        ASSERT_EQ(r.exit_code, 0);
        Buffer doc;
        ASSERT_TRUE(parse_json_obj(r.stdout_str, doc));
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("ok")).value_or(false), true);
        ASSERT_EQ(doc.view().try_get_bool(0, HashedKey("keyed")).value_or(true), false);
    }
}

