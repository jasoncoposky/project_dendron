#include "dendron/modelcheck_tla.hpp"
#include "dendron/trace_sink.hpp"
#include "dendron/dialects.hpp"
#include "test_main.hpp"

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace dendron;
using namespace dendron::modelcheck;

namespace {

struct TempDirGuard {
    std::filesystem::path path;

    TempDirGuard() {
        std::string tmpl = "/tmp/dendron_mc_XXXXXX";
        char* dir = ::mkdtemp(tmpl.data());
        if (dir != nullptr) {
            path = dir;
        }
    }

    ~TempDirGuard() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }

    TempDirGuard(const TempDirGuard&) = delete;
    TempDirGuard& operator=(const TempDirGuard&) = delete;
};

struct SpecularEnvGuard {
    bool had_prev = false;
    std::string prev;

    SpecularEnvGuard() {
        if (const char* v = std::getenv("SPECULAR_TRACE_FILE")) {
            had_prev = true;
            prev = v;
        }
    }

    void set(const std::string& path) const {
        ::setenv("SPECULAR_TRACE_FILE", path.c_str(), 1);
        dendron::trace::reload_from_env();
    }

    void unset() const {
        ::unsetenv("SPECULAR_TRACE_FILE");
        dendron::trace::reload_from_env();
    }

    ~SpecularEnvGuard() {
        if (had_prev) {
            ::setenv("SPECULAR_TRACE_FILE", prev.c_str(), 1);
        } else {
            ::unsetenv("SPECULAR_TRACE_FILE");
        }
        dendron::trace::reload_from_env();
    }

    SpecularEnvGuard(const SpecularEnvGuard&) = delete;
    SpecularEnvGuard& operator=(const SpecularEnvGuard&) = delete;
};

bool write_text_file(const std::filesystem::path& p, std::string_view content) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    std::FILE* f = std::fopen(p.c_str(), "wb");
    if (f == nullptr) {
        return false;
    }
    const size_t n = std::fwrite(content.data(), 1, content.size(), f);
    std::fclose(f);
    return n == content.size();
}

std::string read_text_file(const std::filesystem::path& p) {
    std::FILE* f = std::fopen(p.c_str(), "rb");
    if (f == nullptr) {
        return {};
    }
    std::string out;
    char buf[4096];
    while (true) {
        const size_t n = std::fread(buf, 1, sizeof(buf), f);
        if (n > 0) {
            out.append(buf, n);
        }
        if (n < sizeof(buf)) {
            break;
        }
    }
    std::fclose(f);
    return out;
}

struct CmdResult {
    int exit_code = -1;
    std::string output;
};

std::string shell_quote(std::string_view s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

CmdResult run_cmd(const std::string& cmd) {
    CmdResult res;
    std::string full = cmd + " 2>&1";
    std::FILE* pipe = ::popen(full.c_str(), "r");
    if (pipe == nullptr) {
        return res;
    }
    char buf[4096];
    while (true) {
        const size_t n = std::fread(buf, 1, sizeof(buf), pipe);
        if (n > 0) {
            res.output.append(buf, n);
        }
        if (n < sizeof(buf)) {
            break;
        }
    }
    const int status = ::pclose(pipe);
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else {
        res.exit_code = -1;
    }
    return res;
}

// Extracts an integer field `"key": 123` from formatted JSON output.
bool extract_json_int(std::string_view json, std::string_view key, int64_t& out) {
    const std::string needle = "\"" + std::string(key) + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string_view::npos) {
        return false;
    }
    size_t i = pos + needle.size();
    while (i < json.size() && (json[i] == ' ' || json[i] == '\t')) {
        ++i;
    }
    bool neg = false;
    if (i < json.size() && json[i] == '-') {
        neg = true;
        ++i;
    }
    if (i >= json.size() || json[i] < '0' || json[i] > '9') {
        return false;
    }
    int64_t val = 0;
    while (i < json.size() && json[i] >= '0' && json[i] <= '9') {
        val = val * 10 + (json[i] - '0');
        ++i;
    }
    out = neg ? -val : val;
    return true;
}

// Unescapes a JSON string field `"key": "..."` (used to extract `tlc_stdout` from report JSON).
bool extract_json_string(std::string_view json, std::string_view key, std::string& out) {
    const std::string needle = "\"" + std::string(key) + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string_view::npos) {
        return false;
    }
    size_t i = pos + needle.size();
    while (i < json.size() && (json[i] == ' ' || json[i] == '\t')) {
        ++i;
    }
    if (i >= json.size() || json[i] != '"') {
        return false;
    }
    ++i;
    out.clear();
    while (i < json.size()) {
        char c = json[i++];
        if (c == '"') {
            return true;
        }
        if (c == '\\' && i < json.size()) {
            char esc = json[i++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                default:   out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

AstModule build_fenced_writer_ast(const std::string& module_name, bool buggy_commit) {
    const Schema& s = protocol_schema();
    const OpId op_spec = *s.find_op("dendron.protocol.spec");
    const OpId op_var = *s.find_op("dendron.protocol.var");
    const OpId op_act = *s.find_op("dendron.protocol.action");
    const OpId op_inv = *s.find_op("dendron.protocol.invariant");

    AstBuilder b;
    b.set_schema_fingerprint(s.fingerprint());

    const NodeId v_epoch = b.node(op_var, NodeCategory::Stmt)
                               .attr("name", Value::from_string("epoch"))
                               .attr("init_expr", Value::from_string("0"))
                               .build();
    const NodeId v_holder = b.node(op_var, NodeCategory::Stmt)
                                .attr("name", Value::from_string("holder"))
                                .attr("init_expr", Value::from_string("0"))
                                .build();
    const NodeId v_writer_epoch = b.node(op_var, NodeCategory::Stmt)
                                      .attr("name", Value::from_string("writer_epoch"))
                                      .attr("init_expr", Value::from_string("0"))
                                      .build();
    const NodeId v_writes = b.node(op_var, NodeCategory::Stmt)
                                .attr("name", Value::from_string("writes"))
                                .attr("init_expr", Value::from_string("0"))
                                .build();
    const NodeId v_stale = b.node(op_var, NodeCategory::Stmt)
                               .attr("name", Value::from_string("stale_committed"))
                               .attr("init_expr", Value::from_string("FALSE"))
                               .build();

    const NodeId a_acquire = b.node(op_act, NodeCategory::Stmt)
                                 .attr("name", Value::from_string("Acquire"))
                                 .attr("guard", Value::from_string("holder = 0 /\\ epoch < MaxEpoch"))
                                 .attr("effect", Value::from_string(
                                                     "epoch' = epoch + 1 /\\ holder' = 1 /\\ writer_epoch' = epoch + 1"))
                                 .build();

    const NodeId a_revoke = b.node(op_act, NodeCategory::Stmt)
                                .attr("name", Value::from_string("Revoke"))
                                .attr("guard", Value::from_string("holder = 1 /\\ epoch < MaxEpoch"))
                                .attr("effect", Value::from_string("holder' = 0 /\\ epoch' = epoch + 1"))
                                .build();

    const std::string commit_guard = buggy_commit
                                         ? "writer_epoch > 0 /\\ writes < 2"
                                         : "writer_epoch > 0 /\\ holder = 1 /\\ writer_epoch = epoch /\\ writes < 2";

    const NodeId a_commit = b.node(op_act, NodeCategory::Stmt)
                                .attr("name", Value::from_string("CommitWrite"))
                                .attr("guard", Value::from_string(commit_guard))
                                .attr("effect", Value::from_string(
                                                    "writes' = writes + 1 /\\ stale_committed' = (stale_committed \\/ (writer_epoch # epoch) \\/ (holder # 1))"))
                                .build();

    const NodeId inv = b.node(op_inv, NodeCategory::Stmt)
                           .attr("name", Value::from_string("NoStaleWrite"))
                           .attr("expr", Value::from_string("~stale_committed"))
                           .build();

    const NodeId root = b.node(op_spec, NodeCategory::Stmt)
                            .attr("name", Value::from_string(module_name))
                            .attr("constants", Value::from_string("MaxEpoch"))
                            .attr("const_assignments", Value::from_string("MaxEpoch = 4"))
                            .attr("check_deadlock", Value::from_bool(false))
                            .child(v_epoch)
                            .child(v_holder)
                            .child(v_writer_epoch)
                            .child(v_writes)
                            .child(v_stale)
                            .child(a_acquire)
                            .child(a_revoke)
                            .child(a_commit)
                            .child(inv)
                            .build();

    b.add_root(root);
    return b.build_mutable();
}

const char* kBuggyFencedWriterTelos = R"TELOS((module "fenced_writer"
  (ir_version 7)

  ; INTENTIONALLY BUGGY: omits holder & epoch fencing check!
  (fn "fn:fw_validate_commit"
    (name "fw_validate_commit")
    (export_c true)
    (vis public)
    (params (cur_holder i64) (cur_epoch i64) (writer_epoch i64))
    (ret i32)
    (effects pure)
    (body
      (if (gt (var writer_epoch) (i64 0))
        (then (ret (i32 1)))
        (else (ret (i32 0))))))
)
)TELOS";

const char* kFixedFencedWriterTelos = R"TELOS((module "fenced_writer"
  (ir_version 7)

  ; FIXED & Z3-VERIFIED: requires active holder == 1 and exact matching epoch!
  (fn "fn:fw_validate_commit"
    (name "fw_validate_commit")
    (export_c true)
    (vis public)
    (params (cur_holder i64) (cur_epoch i64) (writer_epoch i64))
    (ret i32)
    (effects pure)
    (ensures (or (neq (var result) (i32 1))
                 (and (eq (var cur_holder) (i64 1))
                      (and (eq (var cur_epoch) (var writer_epoch))
                           (gt (var writer_epoch) (i64 0))))))
    (body
      (if (and (eq (var cur_holder) (i64 1))
               (and (eq (var cur_epoch) (var writer_epoch))
                    (gt (var writer_epoch) (i64 0))))
        (then (ret (i32 1)))
        (else (ret (i32 0))))))
)
)TELOS";

const char* kReplayWorkspaceJson = R"JSON({
  "build": {
    "artifact_kind": "lib",
    "cpu": "generic",
    "lto": false,
    "opt_level": "O0"
  },
  "default_format": "sexpr",
  "modules": [
    {
      "name": "fenced_writer",
      "path": "modules/fenced_writer.telos"
    },
    {
      "name": "replay_fenced_writer",
      "path": "modules/replay_fenced_writer.telos"
    }
  ],
  "schema_version": 1,
  "workspace_name": "specular_replay_test"
}
)JSON";

}  // namespace

TEST(protocol_schema_fingerprint_and_validation) {
    // 1. Fingerprint stability
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    register_protocol_dialect(reg);
    auto frozen = reg.freeze();
    ASSERT_TRUE(frozen.ok());
    ASSERT_EQ(protocol_schema().fingerprint(), frozen.value()->fingerprint());
    ASSERT_NE(protocol_schema().fingerprint(), uint64_t{0});

    const Schema& s = protocol_schema();
    ASSERT_TRUE(s.find_op("dendron.protocol.spec").has_value());
    ASSERT_TRUE(s.find_op("dendron.protocol.var").has_value());
    ASSERT_TRUE(s.find_op("dendron.protocol.action").has_value());
    ASSERT_TRUE(s.find_op("dendron.protocol.invariant").has_value());
    ASSERT_TRUE(s.find_op("dendron.protocol.liveness").has_value());

    // 2. Valid AST passes
    AstModule valid_mod = build_fenced_writer_ast("FencedWriter", false);
    auto ok_res = validate_protocol_ast(valid_mod);
    ASSERT_TRUE(ok_res.ok());

    const OpId op_spec = *s.find_op("dendron.protocol.spec");
    const OpId op_var = *s.find_op("dendron.protocol.var");
    const OpId op_act = *s.find_op("dendron.protocol.action");
    const OpId op_inv = *s.find_op("dendron.protocol.invariant");

    // 3. Invalid: missing vars
    {
        AstBuilder b;
        NodeId a = b.node(op_act, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Step"))
                       .attr("effect", Value::from_string("TRUE"))
                       .build();
        NodeId i = b.node(op_inv, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Safe"))
                       .attr("expr", Value::from_string("TRUE"))
                       .build();
        NodeId r = b.node(op_spec, NodeCategory::Stmt)
                       .attr("name", Value::from_string("NoVars"))
                       .child(a)
                       .child(i)
                       .build();
        b.add_root(r);
        AstModule m = b.build_mutable();
        ASSERT_FALSE(validate_protocol_ast(m).ok());
    }

    // 4. Invalid: missing actions
    {
        AstBuilder b;
        NodeId v = b.node(op_var, NodeCategory::Stmt)
                       .attr("name", Value::from_string("x"))
                       .attr("init_expr", Value::from_string("0"))
                       .build();
        NodeId i = b.node(op_inv, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Safe"))
                       .attr("expr", Value::from_string("x = 0"))
                       .build();
        NodeId r = b.node(op_spec, NodeCategory::Stmt)
                       .attr("name", Value::from_string("NoActs"))
                       .child(v)
                       .child(i)
                       .build();
        b.add_root(r);
        AstModule m = b.build_mutable();
        ASSERT_FALSE(validate_protocol_ast(m).ok());
    }

    // 5. Invalid: missing invariants
    {
        AstBuilder b;
        NodeId v = b.node(op_var, NodeCategory::Stmt)
                       .attr("name", Value::from_string("x"))
                       .attr("init_expr", Value::from_string("0"))
                       .build();
        NodeId a = b.node(op_act, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Inc"))
                       .attr("effect", Value::from_string("x' = x + 1"))
                       .build();
        NodeId r = b.node(op_spec, NodeCategory::Stmt)
                       .attr("name", Value::from_string("NoInvs"))
                       .child(v)
                       .child(a)
                       .build();
        b.add_root(r);
        AstModule m = b.build_mutable();
        ASSERT_FALSE(validate_protocol_ast(m).ok());
    }

    // 6. Invalid: duplicate var names
    {
        AstBuilder b;
        NodeId v1 = b.node(op_var, NodeCategory::Stmt)
                        .attr("name", Value::from_string("x"))
                        .attr("init_expr", Value::from_string("0"))
                        .build();
        NodeId v2 = b.node(op_var, NodeCategory::Stmt)
                        .attr("name", Value::from_string("x"))
                        .attr("init_expr", Value::from_string("1"))
                        .build();
        NodeId a = b.node(op_act, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Inc"))
                       .attr("effect", Value::from_string("x' = x"))
                       .build();
        NodeId i = b.node(op_inv, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Safe"))
                       .attr("expr", Value::from_string("x >= 0"))
                       .build();
        NodeId r = b.node(op_spec, NodeCategory::Stmt)
                       .attr("name", Value::from_string("DupVar"))
                       .child(v1)
                       .child(v2)
                       .child(a)
                       .child(i)
                       .build();
        b.add_root(r);
        AstModule m = b.build_mutable();
        ASSERT_FALSE(validate_protocol_ast(m).ok());
    }

    // 7. Invalid: bad TLA+ identifier in spec name
    {
        AstModule bad = build_fenced_writer_ast("123-NotValid", false);
        ASSERT_FALSE(validate_protocol_ast(bad).ok());
    }

    // 8. Invalid: undeclared var in action unchanged
    {
        AstBuilder b;
        NodeId v = b.node(op_var, NodeCategory::Stmt)
                       .attr("name", Value::from_string("x"))
                       .attr("init_expr", Value::from_string("0"))
                       .build();
        NodeId a = b.node(op_act, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Inc"))
                       .attr("effect", Value::from_string("x' = x"))
                       .attr("unchanged", Value::from_string("ghost_var"))
                       .build();
        NodeId i = b.node(op_inv, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Safe"))
                       .attr("expr", Value::from_string("x = 0"))
                       .build();
        NodeId r = b.node(op_spec, NodeCategory::Stmt)
                       .attr("name", Value::from_string("BadUnchanged"))
                       .child(v)
                       .child(a)
                       .child(i)
                       .build();
        b.add_root(r);
        AstModule m = b.build_mutable();
        ASSERT_FALSE(validate_protocol_ast(m).ok());
    }
}

TEST(tla_emission_and_counterexample_parser_unit) {
    AstModule mod = build_fenced_writer_ast("FencedWriter", false);
    auto emitted = emit_tla_bundle(mod);
    ASSERT_TRUE(emitted.ok());
    const EmittedTlaBundle& b = emitted.value();

    ASSERT_EQ(b.module_name, "FencedWriter");
    ASSERT_EQ(b.var_names.size(), size_t{5});
    ASSERT_EQ(b.action_names.size(), size_t{3});

    ASSERT_NE(b.tla_source.find("---- MODULE FencedWriter ----"), std::string::npos);
    ASSERT_NE(b.tla_source.find("CONSTANTS MaxEpoch"), std::string::npos);
    ASSERT_NE(b.tla_source.find("UNCHANGED <<writes, stale_committed>>"), std::string::npos);
    ASSERT_NE(b.tla_source.find("UNCHANGED <<writer_epoch, writes, stale_committed>>"), std::string::npos);
    ASSERT_NE(b.tla_source.find("UNCHANGED <<epoch, holder, writer_epoch>>"), std::string::npos);
    ASSERT_NE(b.cfg_source.find("SPECIFICATION Spec"), std::string::npos);
    ASSERT_NE(b.cfg_source.find("MaxEpoch = 4"), std::string::npos);
    ASSERT_NE(b.cfg_source.find("NoStaleWrite"), std::string::npos);
    ASSERT_NE(b.trace_tla_source.find("---- MODULE FencedWriterTrace ----"), std::string::npos);
    ASSERT_NE(b.trace_tla_source.find("EXTENDS FencedWriter, FencedWriterTraceData"), std::string::npos);
    ASSERT_NE(b.trace_cfg_source.find("CHECK_DEADLOCK TRUE"), std::string::npos);

    // Single-variable counterexample without `/\`
    const std::string single_var_tlc =
        "Error: Invariant Bounded is violated.\n"
        "Error: The behavior up to this point is:\n"
        "State 1: <Initial predicate>\n"
        "x = 0\n\n"
        "State 2: <Step line 10, col 5 of module M>\n"
        "x = 5\n\n"
        "3 states generated, 2 distinct states found, 0 states left on queue.\n";

    auto parsed = parse_tlc_counterexample(single_var_tlc);
    ASSERT_TRUE(parsed.ok());
    ASSERT_EQ(parsed.value().violated_invariant, "Bounded");
    ASSERT_EQ(parsed.value().steps.size(), size_t{2});
    ASSERT_EQ(parsed.value().steps[0].state_num, 1u);
    ASSERT_EQ(parsed.value().steps[0].action_name, "Initial predicate");
    ASSERT_EQ(parsed.value().steps[0].vars.size(), size_t{1});
    ASSERT_EQ(parsed.value().steps[0].vars[0].first, "x");
    ASSERT_EQ(parsed.value().steps[0].vars[0].second, "0");
    ASSERT_EQ(parsed.value().steps[1].action_name, "Step");
    ASSERT_EQ(parsed.value().steps[1].vars[0].second, "5");

    // Non-counterexample output must fail cleanly
    ASSERT_FALSE(parse_tlc_counterexample("Model checking completed. No error has been found.\n").ok());

    // Replay lowerer fails closed on missing placeholder or unbalanced parens
    TelosReplayBinding bad_binding;
    bad_binding.module_name = "bad_mod";
    bad_binding.state_init_telos = "(let x i64 (i64 {{nonexistent}}))";
    bad_binding.action_rules.push_back({"Step", "(set x (i64 {{x}}))"});
    ASSERT_FALSE(emit_telos_replay_module(parsed.value(), bad_binding).ok());

    bad_binding.state_init_telos = "(let x i64 (i64 {{x}})";  // missing closing paren
    ASSERT_FALSE(emit_telos_replay_module(parsed.value(), bad_binding).ok());
}

TEST(real_tlc_model_check_pass) {
    TempDirGuard tmp;
    ASSERT_FALSE(tmp.path.empty());

    AstModule mod = build_fenced_writer_ast("FencedWriter", false);
    auto emitted = emit_tla_bundle(mod);
    ASSERT_TRUE(emitted.ok());

    const auto spec_path = tmp.path / "FencedWriter.tla";
    const auto cfg_path = tmp.path / "FencedWriter.cfg";
    const auto report_path = tmp.path / "report_pass.json";
    ASSERT_TRUE(write_text_file(spec_path, emitted.value().tla_source));
    ASSERT_TRUE(write_text_file(cfg_path, emitted.value().cfg_source));

    const std::string cmd =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode check"
        " --spec " + shell_quote(spec_path.string()) +
        " --cfg " + shell_quote(cfg_path.string()) +
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --workers 2"
        " --out-json " + shell_quote(report_path.string());

    CmdResult res = run_cmd(cmd);
    if (res.exit_code != 0) {
        std::fprintf(stderr, "TLC PASS run failed (exit=%d):\n%s\nReport:\n%s\n",
                     res.exit_code, res.output.c_str(), read_text_file(report_path).c_str());
    }
    ASSERT_EQ(res.exit_code, 0);

    const std::string report = read_text_file(report_path);
    std::string verdict;
    ASSERT_TRUE(extract_json_string(report, "verdict", verdict));
    ASSERT_EQ(verdict, "PASS");

    int64_t distinct_states = 0;
    int64_t states_generated = 0;
    ASSERT_TRUE(extract_json_int(report, "distinct_states", distinct_states));
    ASSERT_TRUE(extract_json_int(report, "states_generated", states_generated));
    ASSERT_GT(distinct_states, int64_t{5});
    ASSERT_GT(states_generated, int64_t{5});
    std::printf("[specular] TLC PASS: states_generated=%lld distinct_states=%lld\n",
                static_cast<long long>(states_generated),
                static_cast<long long>(distinct_states));
}

TEST(real_tlc_violation_to_telos_ast_replay) {
    TempDirGuard tmp;
    ASSERT_FALSE(tmp.path.empty());

    // 1. Emit buggy protocol & run real TLC
    AstModule buggy_mod = build_fenced_writer_ast("FencedWriterBuggy", true);
    auto emitted = emit_tla_bundle(buggy_mod);
    ASSERT_TRUE(emitted.ok());

    const auto spec_path = tmp.path / "FencedWriterBuggy.tla";
    const auto cfg_path = tmp.path / "FencedWriterBuggy.cfg";
    const auto report_path = tmp.path / "report_violation.json";
    ASSERT_TRUE(write_text_file(spec_path, emitted.value().tla_source));
    ASSERT_TRUE(write_text_file(cfg_path, emitted.value().cfg_source));

    const std::string check_cmd =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode check"
        " --spec " + shell_quote(spec_path.string()) +
        " --cfg " + shell_quote(cfg_path.string()) +
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --workers 2"
        " --out-json " + shell_quote(report_path.string());

    CmdResult check_res = run_cmd(check_cmd);
    ASSERT_EQ(check_res.exit_code, 2);

    const std::string report = read_text_file(report_path);
    std::string verdict;
    std::string violated_inv;
    std::string tlc_stdout;
    ASSERT_TRUE(extract_json_string(report, "verdict", verdict));
    ASSERT_EQ(verdict, "VIOLATION");
    ASSERT_TRUE(extract_json_string(report, "violated_invariant", violated_inv));
    ASSERT_EQ(violated_inv, "NoStaleWrite");
    ASSERT_TRUE(extract_json_string(report, "tlc_stdout", tlc_stdout));

    // 2. Parse TLC counterexample in C++ and lower into Telos IR v7 `.telos` module
    auto parsed_ce = parse_tlc_counterexample(tlc_stdout);
    ASSERT_TRUE(parsed_ce.ok());
    ASSERT_EQ(parsed_ce.value().violated_invariant, "NoStaleWrite");
    ASSERT_GT(parsed_ce.value().steps.size(), size_t{3});

    TelosReplayBinding binding;
    binding.module_name = "replay_fenced_writer";
    binding.target_module_import = "(import \"fenced_writer\" (as \"fw\"))";
    binding.state_init_telos =
        "(let cur_epoch i64 (i64 {{epoch}}))\n"
        "(let cur_holder i64 (i64 {{holder}}))\n"
        "(let cur_writer_epoch i64 (i64 {{writer_epoch}}))\n"
        "(let stale_committed i64 (i64 {{stale_committed:i64}}))";
    binding.action_rules.push_back({
        "Acquire",
        "(set cur_epoch (add (var cur_epoch) (i64 1)))\n"
        "(set cur_holder (i64 1))\n"
        "(set cur_writer_epoch (var cur_epoch))",
    });
    binding.action_rules.push_back({
        "Revoke",
        "(set cur_holder (i64 0))\n"
        "(set cur_epoch (add (var cur_epoch) (i64 1)))",
    });
    binding.action_rules.push_back({
        "CommitWrite",
        "(let allowed_{{step}} i32 (call \"fw::fn:fw_validate_commit\" (var cur_holder) (var cur_epoch) (var cur_writer_epoch)))\n"
        "(if (and (eq (var allowed_{{step}}) (i32 1))\n"
        "         (or (neq (var cur_holder) (i64 1))\n"
        "             (neq (var cur_writer_epoch) (var cur_epoch))))\n"
        "  (then (set stale_committed (i64 1))))",
    });
    binding.invariant_check_telos =
        "(if (neq (var stale_committed) (i64 0))\n"
        "  (then (ret (i32 {{step}}))))";

    auto telos_replay = emit_telos_replay_module(parsed_ce.value(), binding);
    if (!telos_replay.ok()) {
        for (const auto& d : telos_replay.diagnostics()) {
            std::fprintf(stderr, "emit_telos_replay_module diag: %s\n", d.message.c_str());
        }
    }
    ASSERT_TRUE(telos_replay.ok());

    // 3. Build a real Telos workspace & run `telos ws test` against BUGGY implementation -> MUST FAIL!
    const auto ws_dir = tmp.path / "telos_ws";
    ASSERT_TRUE(write_text_file(ws_dir / "telos.workspace.json", kReplayWorkspaceJson));
    ASSERT_TRUE(write_text_file(ws_dir / "modules" / "fenced_writer.telos", kBuggyFencedWriterTelos));
    ASSERT_TRUE(write_text_file(ws_dir / "modules" / "replay_fenced_writer.telos", telos_replay.value()));

    const std::string telos_bin = DENDRON_TELOS_BIN;
    ASSERT_FALSE(telos_bin.empty());

    const std::string ws_test_cmd =
        shell_quote(telos_bin) + " ws test --no-cache --dir " + shell_quote(ws_dir.string());
    const std::string ws_verify_cmd =
        shell_quote(telos_bin) + " ws verify --no-cache --dir " + shell_quote(ws_dir.string());

    CmdResult buggy_test = run_cmd(ws_test_cmd);
    if (buggy_test.exit_code == 0) {
        std::fprintf(stderr, "Expected buggy Telos replay test to FAIL, but it passed:\n%s\n",
                     buggy_test.output.c_str());
    }
    ASSERT_NE(buggy_test.exit_code, 0);

    // 4. Swap ONLY `fenced_writer.telos` to the FIXED Z3-verified version -> EXACT SAME replay test MUST PASS!
    ASSERT_TRUE(write_text_file(ws_dir / "modules" / "fenced_writer.telos", kFixedFencedWriterTelos));

    CmdResult fixed_test = run_cmd(ws_test_cmd);
    if (fixed_test.exit_code != 0) {
        std::fprintf(stderr, "Expected fixed Telos replay test to PASS, got exit=%d:\n%s\nGenerated replay:\n%s\n",
                     fixed_test.exit_code, fixed_test.output.c_str(), telos_replay.value().c_str());
    }
    ASSERT_EQ(fixed_test.exit_code, 0);

    CmdResult fixed_verify = run_cmd(ws_verify_cmd);
    if (fixed_verify.exit_code != 0) {
        std::fprintf(stderr, "Expected fixed Telos ws verify to PASS, got exit=%d:\n%s\n",
                     fixed_verify.exit_code, fixed_verify.output.c_str());
    }
    ASSERT_EQ(fixed_verify.exit_code, 0);

    // 5. Also test `specular_run.py --mode emit-telos-replay` CLI end-to-end
    const auto binding_json_path = tmp.path / "binding.json";
    const auto py_replay_path = ws_dir / "modules" / "replay_fenced_writer.telos";
    const std::string binding_json = R"JSON({
  "module_name": "replay_fenced_writer",
  "target_module_import": "(import \"fenced_writer\" (as \"fw\"))",
  "state_init_telos": "(let cur_epoch i64 (i64 {{epoch}}))\n(let cur_holder i64 (i64 {{holder}}))\n(let cur_writer_epoch i64 (i64 {{writer_epoch}}))\n(let stale_committed i64 (i64 {{stale_committed:i64}}))",
  "action_rules": [
    {
      "action_name": "Acquire",
      "telos_expr_template": "(set cur_epoch (add (var cur_epoch) (i64 1)))\n(set cur_holder (i64 1))\n(set cur_writer_epoch (var cur_epoch))"
    },
    {
      "action_name": "Revoke",
      "telos_expr_template": "(set cur_holder (i64 0))\n(set cur_epoch (add (var cur_epoch) (i64 1)))"
    },
    {
      "action_name": "CommitWrite",
      "telos_expr_template": "(let allowed_{{step}} i32 (call \"fw::fn:fw_validate_commit\" (var cur_holder) (var cur_epoch) (var cur_writer_epoch)))\n(if (and (eq (var allowed_{{step}}) (i32 1)) (or (neq (var cur_holder) (i64 1)) (neq (var cur_writer_epoch) (var cur_epoch)))) (then (set stale_committed (i64 1))))"
    }
  ],
  "invariant_check_telos": "(if (neq (var stale_committed) (i64 0)) (then (ret (i32 {{step}}))))"
}
)JSON";
    ASSERT_TRUE(write_text_file(binding_json_path, binding_json));

    const std::string emit_cmd =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode emit-telos-replay"
        " --report " + shell_quote(report_path.string()) +
        " --binding " + shell_quote(binding_json_path.string()) +
        " --out " + shell_quote(py_replay_path.string());
    CmdResult py_emit_res = run_cmd(emit_cmd);
    ASSERT_EQ(py_emit_res.exit_code, 0);

    CmdResult py_fixed_test = run_cmd(ws_test_cmd);
    ASSERT_EQ(py_fixed_test.exit_code, 0);

    std::printf("[specular] TLC VIOLATION -> Telos AST Replay: steps=%zu buggy_test_rc=%d fixed_test_rc=%d verify_rc=%d\n",
                parsed_ce.value().steps.size(),
                buggy_test.exit_code,
                fixed_test.exit_code,
                fixed_verify.exit_code);
}

TEST(real_loop_a_trace_validation_and_anti_vacuity) {
    TempDirGuard tmp;
    ASSERT_FALSE(tmp.path.empty());
    SpecularEnvGuard env_guard;

    // 1. Verify TraceSink disabled fast-path
    env_guard.unset();
    ASSERT_FALSE(dendron::trace::enabled());
    dendron::trace::emit("FencedWriter", "client1", "Acquire", "{\"epoch\":1}");

    // 2. Emit FencedWriter + FencedWriterTrace bundle
    AstModule mod = build_fenced_writer_ast("FencedWriter", false);
    auto emitted = emit_tla_bundle(mod);
    ASSERT_TRUE(emitted.ok());

    const auto spec_path = tmp.path / "FencedWriter.tla";
    const auto trace_spec_path = tmp.path / "FencedWriterTrace.tla";
    const auto trace_cfg_path = tmp.path / "FencedWriterTrace.cfg";
    ASSERT_TRUE(write_text_file(spec_path, emitted.value().tla_source));
    ASSERT_TRUE(write_text_file(trace_spec_path, emitted.value().trace_tla_source));
    ASSERT_TRUE(write_text_file(trace_cfg_path, emitted.value().trace_cfg_source));

    // 3. Emit a valid trace via TraceSink exercising ALL 3 actions: Acquire, CommitWrite, Revoke
    const auto valid_trace_path = tmp.path / "valid_trace.ndjson";
    env_guard.set(valid_trace_path.string());
    ASSERT_TRUE(dendron::trace::enabled());

    dendron::trace::emit(
        "FencedWriter", "writer_a", "Acquire",
        "{\"epoch\":1,\"holder\":1,\"writer_epoch\":1,\"writes\":0,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "writer_a", "CommitWrite",
        "{\"epoch\":1,\"holder\":1,\"writer_epoch\":1,\"writes\":1,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "coord", "Revoke",
        "{\"epoch\":2,\"holder\":0,\"writer_epoch\":1,\"writes\":1,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "writer_b", "Acquire",
        "{\"epoch\":3,\"holder\":1,\"writer_epoch\":3,\"writes\":1,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "writer_b", "CommitWrite",
        "{\"epoch\":3,\"holder\":1,\"writer_epoch\":3,\"writes\":2,\"stale_committed\":false}");
    dendron::trace::flush();
    dendron::trace::close();
    ASSERT_EQ(dendron::trace::write_errors(), uint64_t{0});

    const auto report_valid = tmp.path / "trace_valid_report.json";
    const std::string cmd_valid =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode validate-trace"
        " --spec " + shell_quote(spec_path.string()) +
        " --trace-spec " + shell_quote(trace_spec_path.string()) +
        " --trace-cfg " + shell_quote(trace_cfg_path.string()) +
        " --trace " + shell_quote(valid_trace_path.string()) +
        " --expected-actions Acquire,Revoke,CommitWrite"
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --out-json " + shell_quote(report_valid.string());

    CmdResult valid_res = run_cmd(cmd_valid);
    if (valid_res.exit_code != 0) {
        std::fprintf(stderr, "Loop A valid trace failed (exit=%d):\n%s\nReport:\n%s\n",
                     valid_res.exit_code, valid_res.output.c_str(), read_text_file(report_valid).c_str());
    }
    ASSERT_EQ(valid_res.exit_code, 0);
    std::string verdict_valid;
    ASSERT_TRUE(extract_json_string(read_text_file(report_valid), "verdict", verdict_valid));
    ASSERT_EQ(verdict_valid, "PASS");

    // 4. Anti-Vacuity Guard: trace missing `Revoke` MUST be rejected as VACUOUS_TRACE
    const auto vacuous_trace_path = tmp.path / "vacuous_trace.ndjson";
    env_guard.set(vacuous_trace_path.string());
    dendron::trace::emit(
        "FencedWriter", "writer_a", "Acquire",
        "{\"epoch\":1,\"holder\":1,\"writer_epoch\":1,\"writes\":0,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "writer_a", "CommitWrite",
        "{\"epoch\":1,\"holder\":1,\"writer_epoch\":1,\"writes\":1,\"stale_committed\":false}");
    dendron::trace::close();

    const auto report_vacuous = tmp.path / "trace_vacuous_report.json";
    const std::string cmd_vacuous =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode validate-trace"
        " --spec " + shell_quote(spec_path.string()) +
        " --trace-spec " + shell_quote(trace_spec_path.string()) +
        " --trace-cfg " + shell_quote(trace_cfg_path.string()) +
        " --trace " + shell_quote(vacuous_trace_path.string()) +
        " --expected-actions Acquire,Revoke,CommitWrite"
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --out-json " + shell_quote(report_vacuous.string());

    CmdResult vacuous_res = run_cmd(cmd_vacuous);
    ASSERT_EQ(vacuous_res.exit_code, 2);
    const std::string vacuous_json = read_text_file(report_vacuous);
    std::string verdict_vacuous;
    ASSERT_TRUE(extract_json_string(vacuous_json, "verdict", verdict_vacuous));
    ASSERT_EQ(verdict_vacuous, "VACUOUS_TRACE");
    ASSERT_NE(vacuous_json.find("\"Revoke\""), std::string::npos);

    // 5. Step-1 Init mismatch (step 1 claims epoch=99 directly from Init) -> TRACE_MISMATCH with mismatch_step == 1
    const auto init_bad_trace_path = tmp.path / "init_mismatch_trace.ndjson";
    env_guard.set(init_bad_trace_path.string());
    dendron::trace::emit(
        "FencedWriter", "writer_a", "Acquire",
        "{\"epoch\":99,\"holder\":1,\"writer_epoch\":99,\"writes\":0,\"stale_committed\":false}");
    dendron::trace::close();

    const auto report_init_bad = tmp.path / "trace_init_bad_report.json";
    const std::string cmd_init_bad =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode validate-trace"
        " --spec " + shell_quote(spec_path.string()) +
        " --trace-spec " + shell_quote(trace_spec_path.string()) +
        " --trace-cfg " + shell_quote(trace_cfg_path.string()) +
        " --trace " + shell_quote(init_bad_trace_path.string()) +
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --out-json " + shell_quote(report_init_bad.string());

    CmdResult init_bad_res = run_cmd(cmd_init_bad);
    ASSERT_EQ(init_bad_res.exit_code, 2);
    const std::string init_bad_json = read_text_file(report_init_bad);
    std::string verdict_init_bad;
    ASSERT_TRUE(extract_json_string(init_bad_json, "verdict", verdict_init_bad));
    ASSERT_EQ(verdict_init_bad, "TRACE_MISMATCH");
    int64_t init_mismatch_step = 0;
    ASSERT_TRUE(extract_json_int(init_bad_json, "mismatch_step", init_mismatch_step));
    ASSERT_EQ(init_mismatch_step, int64_t{1});

    // 6. Mid-trace tampered step (step 2 diverges: epoch illegally becomes 99) -> TRACE_MISMATCH with mismatch_step == 2
    const auto tampered_trace_path = tmp.path / "tampered_trace.ndjson";
    env_guard.set(tampered_trace_path.string());
    dendron::trace::emit(
        "FencedWriter", "writer_a", "Acquire",
        "{\"epoch\":1,\"holder\":1,\"writer_epoch\":1,\"writes\":0,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "writer_a", "CommitWrite",
        "{\"epoch\":99,\"holder\":1,\"writer_epoch\":1,\"writes\":1,\"stale_committed\":false}");
    dendron::trace::emit(
        "FencedWriter", "coord", "Revoke",
        "{\"epoch\":100,\"holder\":0,\"writer_epoch\":1,\"writes\":1,\"stale_committed\":false}");
    dendron::trace::close();

    const auto report_tampered = tmp.path / "trace_tampered_report.json";
    const std::string cmd_tampered =
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode validate-trace"
        " --spec " + shell_quote(spec_path.string()) +
        " --trace-spec " + shell_quote(trace_spec_path.string()) +
        " --trace-cfg " + shell_quote(trace_cfg_path.string()) +
        " --trace " + shell_quote(tampered_trace_path.string()) +
        " --expected-actions Acquire,Revoke,CommitWrite"
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --out-json " + shell_quote(report_tampered.string());

    CmdResult tampered_res = run_cmd(cmd_tampered);
    ASSERT_EQ(tampered_res.exit_code, 2);
    const std::string tampered_json = read_text_file(report_tampered);
    std::string verdict_tampered;
    ASSERT_TRUE(extract_json_string(tampered_json, "verdict", verdict_tampered));
    ASSERT_EQ(verdict_tampered, "TRACE_MISMATCH");
    int64_t tampered_mismatch_step = 0;
    ASSERT_TRUE(extract_json_int(tampered_json, "mismatch_step", tampered_mismatch_step));
    ASSERT_EQ(tampered_mismatch_step, int64_t{2});

    env_guard.unset();
    ASSERT_FALSE(dendron::trace::enabled());
    std::printf("[specular] Loop A Trace Validation: valid=PASS vacuous=VACUOUS_TRACE init_bad=step1 tampered=step2\n");
}

TEST(counterexample_parser_liveness_continuations_and_underscore) {
    // 1. Temporal/liveness counterexample with Back to state <N>, multi-line value containing '=',
    //    and leading-'_' variable name `_state_0`.
    const std::string liveness_tlc =
        "Error: Temporal properties were violated.\n"
        "Error: The following behavior constitutes a counter-example:\n"
        "State 1: <Initial predicate>\n"
        "/\\ _state_0 = [a |-> 1,\n"
        "               b = 2]\n"
        "/\\ count = 0\n\n"
        "State 2: <Inc line 12, col 5 of module Loop>\n"
        "/\\ _state_0 = [a |-> 2,\n"
        "               b = 3]\n"
        "/\\ count = 1\n"
        "Back to state 1: <Dec line 16, col 5 of module Loop>\n"
        "Finished in 00s at (2027-01-01 00:00:00)\n";

    auto parsed = parse_tlc_counterexample(liveness_tlc);
    ASSERT_TRUE(parsed.ok());
    ASSERT_EQ(parsed.value().violated_invariant, "TemporalProperty");
    ASSERT_EQ(parsed.value().loop_back_state, 1u);
    ASSERT_EQ(parsed.value().steps.size(), size_t{2});

    ASSERT_EQ(parsed.value().steps[0].state_num, 1u);
    ASSERT_EQ(parsed.value().steps[0].vars.size(), size_t{2});
    ASSERT_EQ(parsed.value().steps[0].vars[0].first, "_state_0");
    ASSERT_EQ(parsed.value().steps[0].vars[0].second, "[a |-> 1, b = 2]");
    ASSERT_EQ(parsed.value().steps[0].vars[1].first, "count");
    ASSERT_EQ(parsed.value().steps[0].vars[1].second, "0");

    // Verify `Back to state 1: ...` was NOT concatenated onto `count`!
    ASSERT_EQ(parsed.value().steps[1].state_num, 2u);
    ASSERT_EQ(parsed.value().steps[1].action_name, "Inc");
    ASSERT_EQ(parsed.value().steps[1].vars.size(), size_t{2});
    ASSERT_EQ(parsed.value().steps[1].vars[0].first, "_state_0");
    ASSERT_EQ(parsed.value().steps[1].vars[0].second, "[a |-> 2, b = 3]");
    ASSERT_EQ(parsed.value().steps[1].vars[1].first, "count");
    ASSERT_EQ(parsed.value().steps[1].vars[1].second, "1");

    // 2. Counterexample with only the temporal header + Stuttering (both State N: Stuttering and bare Stuttering)
    const std::string stutter_tlc =
        "Error: The following behavior constitutes a counter-example:\n"
        "State 1: <Initial predicate>\n"
        "_only_var = [k |-> 1,\n"
        "             v = 9]\n"
        "Stuttering\n"
        "State 2: Stuttering\n";

    auto parsed_stutter = parse_tlc_counterexample(stutter_tlc);
    ASSERT_TRUE(parsed_stutter.ok());
    ASSERT_EQ(parsed_stutter.value().violated_invariant, "TemporalProperty");
    ASSERT_EQ(parsed_stutter.value().loop_back_state, 0u);
    ASSERT_EQ(parsed_stutter.value().steps.size(), size_t{2});
    ASSERT_EQ(parsed_stutter.value().steps[0].vars.size(), size_t{1});
    ASSERT_EQ(parsed_stutter.value().steps[0].vars[0].first, "_only_var");
    ASSERT_EQ(parsed_stutter.value().steps[0].vars[0].second, "[k |-> 1, v = 9]");
    ASSERT_EQ(parsed_stutter.value().steps[1].action_name, "Stuttering");

    // 3. Verify Python `parse_tlc_output` produces identical lasso + continuation + leading-'_' results
    const std::string py_check =
        "python3 -B -c " +
        shell_quote(
            "import importlib.util, sys; "
            "spec = importlib.util.spec_from_file_location('sr', sys.argv[1]); "
            "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
            "txt = '''Error: The following behavior constitutes a counter-example:\n"
            "State 1: <Initial predicate>\n"
            "/\\\\ _state_0 = [a |-> 1,\n"
            "               b = 2]\n"
            "/\\\\ count = 0\n"
            "State 2: <Inc line 12 of module M>\n"
            "/\\\\ _state_0 = [a |-> 2,\n"
            "               b = 3]\n"
            "/\\\\ count = 1\n"
            "Back to state 1: <Dec line 16 of module M>\n'''; "
            "r = mod.parse_tlc_output(txt); "
            "assert r['has_violation'] is True, r; "
            "assert r['loop_back_state'] == 1, r; "
            "assert r['counterexample'][0]['vars'] == {'_state_0': '[a |-> 1, b = 2]', 'count': '0'}, r; "
            "assert r['counterexample'][1]['vars'] == {'_state_0': '[a |-> 2, b = 3]', 'count': '1'}, r; "
            "assert mod._json_to_tla({}) == '[x \\\\in {} |-> x]'; "
            "assert mod._json_to_tla({'$set': [1, 2]}) == '{1, 2}'; "
            "assert mod._json_to_tla({1, 2}) == '{1, 2}'; "
            "assert mod._tla_escape_string('a\\tb\\n\"c\\\\d') == '\"a\\\\tb\\\\n\\\\\"c\\\\\\\\d\"'\n"
            "try:\n"
            "    mod._tla_escape_string('bad\\x07bell')\n"
            "    raise AssertionError('expected control char rejection')\n"
            "except ValueError:\n"
            "    pass\n") +
        " " + shell_quote(DENDRON_SPECULAR_RUNNER);

    CmdResult py_res = run_cmd(py_check);
    if (py_res.exit_code != 0) {
        std::fprintf(stderr, "Python parser/encoder self-test failed:\n%s\n", py_res.output.c_str());
    }
    ASSERT_EQ(py_res.exit_code, 0);
}

TEST(auto_unchanged_comment_string_record_and_formula_safety) {
    const Schema& s = protocol_schema();
    const OpId op_spec = *s.find_op("dendron.protocol.spec");
    const OpId op_var = *s.find_op("dendron.protocol.var");
    const OpId op_act = *s.find_op("dendron.protocol.action");
    const OpId op_inv = *s.find_op("dendron.protocol.invariant");

    AstBuilder b;
    b.set_schema_fingerprint(s.fingerprint());

    // Include variable named `step` to verify TraceStepMatches(specularStep) has zero collision!
    const NodeId v_x = b.node(op_var, NodeCategory::Stmt)
                           .attr("name", Value::from_string("x"))
                           .attr("init_expr", Value::from_string("0"))
                           .build();
    const NodeId v_y = b.node(op_var, NodeCategory::Stmt)
                           .attr("name", Value::from_string("y"))
                           .attr("init_expr", Value::from_string("0"))
                           .build();
    const NodeId v_r = b.node(op_var, NodeCategory::Stmt)
                           .attr("name", Value::from_string("r"))
                           .attr("init_expr", Value::from_string("[x |-> 0]"))
                           .build();
    const NodeId v_step = b.node(op_var, NodeCategory::Stmt)
                              .attr("name", Value::from_string("step"))
                              .attr("init_expr", Value::from_string("0"))
                              .build();

    // Effect mentions:
    //  - `\* keep x' same` (line comment containing x')
    //  - `(* outer (* UNCHANGED y' *) still comment *)` (nested block comment containing UNCHANGED & y')
    //  - `"x' updated \"UNCHANGED\""` (string literal containing x' & UNCHANGED)
    //  - `r.x'` (record field .x' — must NOT falsely mark `x` primed!)
    //  - `step ' = step + 1` (optional space before prime — MUST mark `step` primed!)
    const std::string tricky_effect =
        "step ' = step + 1 /\\ r' = [r EXCEPT !.x = r.x' + 0] "
        "(* outer (* UNCHANGED y' *) comment *) "
        "/\\ \"x' updated \\\"UNCHANGED\\\"\" # \"\" "
        "\\* keep x' same";

    const NodeId a_tick = b.node(op_act, NodeCategory::Stmt)
                              .attr("name", Value::from_string("Tick"))
                              .attr("guard", Value::from_string("step < 3 \\* guard comment"))
                              .attr("effect", Value::from_string(tricky_effect))
                              .build();
    const NodeId inv = b.node(op_inv, NodeCategory::Stmt)
                           .attr("name", Value::from_string("Safe"))
                           .attr("expr", Value::from_string("x = 0 \\* inline comment"))
                           .build();
    const NodeId root = b.node(op_spec, NodeCategory::Stmt)
                            .attr("name", Value::from_string("CommentSafety"))
                            .child(v_x)
                            .child(v_y)
                            .child(v_r)
                            .child(v_step)
                            .child(a_tick)
                            .child(inv)
                            .build();
    b.add_root(root);

    AstModule mod = b.build_mutable();
    auto emitted = emit_tla_bundle(mod);
    if (!emitted.ok()) {
        for (const auto& d : emitted.diagnostics()) {
            std::fprintf(stderr, "CommentSafety diag: %s\n", d.message.c_str());
        }
    }
    ASSERT_TRUE(emitted.ok());

    const std::string& tla = emitted.value().tla_source;
    // Both `x` and `y` MUST be auto-emitted in UNCHANGED (`r` and `step` are primed).
    ASSERT_NE(tla.find("UNCHANGED <<x, y>>"), std::string::npos);

    // `format_tla_formula` with `\*` line comment must put closing `)` on its own line (never swallowed!).
    ASSERT_EQ(tla.find("\\* inline comment)"), std::string::npos);
    ASSERT_EQ(tla.find("\\* guard comment)"), std::string::npos);
    ASSERT_EQ(tla.find("\\* keep x' same)"), std::string::npos);
    ASSERT_NE(tla.find("\\* inline comment\n"), std::string::npos);
    ASSERT_NE(tla.find("\\* guard comment\n"), std::string::npos);

    // TraceStepMatches uses `specularStep` so user variable `step` does not collide.
    const std::string& trace_tla = emitted.value().trace_tla_source;
    ASSERT_NE(trace_tla.find("TraceStepMatches(specularStep) =="), std::string::npos);
    ASSERT_NE(trace_tla.find("step' = specularStep.state.step"), std::string::npos);
}

TEST(validation_const_assignments_reserved_symbols_and_dup_unchanged) {
    const Schema& s = protocol_schema();
    const OpId op_spec = *s.find_op("dendron.protocol.spec");
    const OpId op_var = *s.find_op("dendron.protocol.var");
    const OpId op_act = *s.find_op("dendron.protocol.action");
    const OpId op_inv = *s.find_op("dendron.protocol.invariant");

    auto make_minimal = [&](std::string_view spec_name,
                            std::string_view constants,
                            std::string_view const_assignments,
                            std::string_view var_name,
                            std::string_view act_name,
                            std::string_view unchanged) -> AstModule {
        AstBuilder b;
        b.set_schema_fingerprint(s.fingerprint());
        NodeId v = b.node(op_var, NodeCategory::Stmt)
                       .attr("name", Value::from_string(std::string(var_name)))
                       .attr("init_expr", Value::from_string("0"))
                       .build();
        NodeId a = b.node(op_act, NodeCategory::Stmt)
                       .attr("name", Value::from_string(std::string(act_name)))
                       .attr("effect", Value::from_string(std::string(var_name) + "' = " + std::string(var_name)))
                       .attr("unchanged", Value::from_string(std::string(unchanged)))
                       .build();
        NodeId i = b.node(op_inv, NodeCategory::Stmt)
                       .attr("name", Value::from_string("Safe"))
                       .attr("expr", Value::from_string("TRUE"))
                       .build();
        NodeId r = b.node(op_spec, NodeCategory::Stmt)
                       .attr("name", Value::from_string(std::string(spec_name)))
                       .attr("constants", Value::from_string(std::string(constants)))
                       .attr("const_assignments", Value::from_string(std::string(const_assignments)))
                       .child(v)
                       .child(a)
                       .child(i)
                       .build();
        b.add_root(r);
        return b.build_mutable();
    };

    // Valid `=` and `<-` constant assignments
    ASSERT_TRUE(validate_protocol_ast(
                    make_minimal("GoodConsts", "MaxEpoch, Procs", "MaxEpoch = 4; Procs <- {p1, p2}", "x", "Do", ""))
                    .ok());

    // `.cfg` newline injection rejected (`\n` and `\r`)
    ASSERT_FALSE(validate_protocol_ast(
                     make_minimal("InjectNL", "MaxEpoch", "MaxEpoch = 4\nCHECK_DEADLOCK FALSE", "x", "Do", ""))
                     .ok());
    ASSERT_FALSE(validate_protocol_ast(
                     make_minimal("InjectCR", "MaxEpoch", "MaxEpoch = 4\rCHECK_DEADLOCK FALSE", "x", "Do", ""))
                     .ok());

    // Undeclared constant rejected
    ASSERT_FALSE(validate_protocol_ast(
                     make_minimal("UndeclConst", "MaxEpoch", "Bogus = 1", "x", "Do", ""))
                     .ok());

    // Malformed constant assignment (empty RHS, `==`, missing op) rejected
    ASSERT_FALSE(validate_protocol_ast(
                     make_minimal("EmptyRhs", "MaxEpoch", "MaxEpoch =", "x", "Do", ""))
                     .ok());
    ASSERT_FALSE(validate_protocol_ast(
                     make_minimal("DoubleEq", "MaxEpoch", "MaxEpoch == 4", "x", "Do", ""))
                     .ok());
    ASSERT_FALSE(validate_protocol_ast(
                     make_minimal("NoOp", "MaxEpoch", "MaxEpoch 4", "x", "Do", ""))
                     .ok());

    // Reserved symbols rejected (emitted TLA+ symbols & TLA+ keywords)
    const char* reserved_names[] = {
        "specularStep", "specularPc", "Init", "Next", "Spec", "vars", "Trace",
        "TraceInit", "TraceStepMatches", "TraceNext", "TraceSpec",
        "Naturals", "Integers", "Sequences", "FiniteSets",
        "BOOLEAN", "STRING", "RECURSIVE", "LEMMA", "QED", "OMITTED",
    };
    for (const char* rn : reserved_names) {
        ASSERT_FALSE(validate_protocol_ast(make_minimal("ResTest", "", "", rn, "Do", "")).ok());
    }
    // User variable named `step` IS allowed (no collision with TraceStepMatches(specularStep))
    ASSERT_TRUE(validate_protocol_ast(make_minimal("StepAllowed", "", "", "step", "Do", "")).ok());

    // Duplicate entries in `action.unchanged` rejected
    ASSERT_FALSE(validate_protocol_ast(make_minimal("DupUnchanged", "", "", "x", "Do", "x, x")).ok());
}

TEST(trace_sink_escaping_sanitization_and_multithreaded_ndjson) {
    // 1. escape_json_string handles all control chars 0x00..0x1F, quotes, backslashes, and UTF-8
    {
        std::string all_ctrl;
        for (unsigned c = 0; c < 0x20u; ++c) {
            all_ctrl.push_back(static_cast<char>(c));
        }
        all_ctrl += "\"\\hello\xC3\xA9";  // UTF-8 'é'
        const std::string esc = dendron::trace::TraceSink::escape_json_string(all_ctrl);
        ASSERT_NE(esc.find("\\u0000"), std::string::npos);
        ASSERT_NE(esc.find("\\u0001"), std::string::npos);
        ASSERT_NE(esc.find("\\b"), std::string::npos);
        ASSERT_NE(esc.find("\\t"), std::string::npos);
        ASSERT_NE(esc.find("\\n"), std::string::npos);
        ASSERT_NE(esc.find("\\f"), std::string::npos);
        ASSERT_NE(esc.find("\\r"), std::string::npos);
        ASSERT_NE(esc.find("\\u001f"), std::string::npos);
        ASSERT_NE(esc.find("\\\"\\\\hello\xC3\xA9"), std::string::npos);
        for (unsigned char ch : esc) {
            ASSERT_TRUE(ch >= 0x20u);
        }
    }

    TempDirGuard tmp;
    ASSERT_FALSE(tmp.path.empty());
    SpecularEnvGuard env_guard;

    // 2. Write error tracking on unwritable path
    {
        const auto bad_path = tmp.path / "nonexistent_dir" / "trace.ndjson";
        env_guard.set(bad_path.string());
        ASSERT_TRUE(dendron::trace::enabled());
        dendron::trace::emit("Proto", "actor", "Act", "{\"x\":1}");
        ASSERT_GT(dendron::trace::write_errors(), uint64_t{0});
        ASSERT_FALSE(dendron::trace::enabled());
    }

    // 3. Raw `\n`/`\r` inside state_json sanitized so NDJSON framing is never broken
    {
        const auto nl_path = tmp.path / "sanitized.ndjson";
        env_guard.set(nl_path.string());
        dendron::trace::emit("Proto", "a", "Act", "{\"x\":1,\r\n\"y\":2}");
        dendron::trace::close();
        ASSERT_EQ(dendron::trace::write_errors(), uint64_t{0});
        const std::string content = read_text_file(nl_path);
        size_t nl_count = 0;
        for (char c : content) {
            if (c == '\n') ++nl_count;
            ASSERT_NE(c, '\r');
        }
        ASSERT_EQ(nl_count, size_t{1});
    }

    // 4. Multi-threaded concurrent emit(): exact NDJSON line count + monotonic steps
    {
        const auto mt_path = tmp.path / "concurrent.ndjson";
        env_guard.set(mt_path.string());

        constexpr int kThreads = 4;
        constexpr int kPerThread = 50;
        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([t]() {
                const std::string actor = "worker_" + std::to_string(t);
                for (int i = 0; i < kPerThread; ++i) {
                    dendron::trace::emit(
                        "ConcurrentProto", actor, "Tick",
                        "{\"tid\":" + std::to_string(t) + ",\"seq\":" + std::to_string(i) + "}");
                }
            });
        }
        for (auto& th : threads) {
            th.join();
        }
        dendron::trace::flush();
        dendron::trace::close();
        ASSERT_EQ(dendron::trace::write_errors(), uint64_t{0});

        const std::string content = read_text_file(mt_path);
        std::istringstream iss(content);
        std::string line;
        int64_t prev_step = 0;
        int count = 0;
        while (std::getline(iss, line)) {
            ASSERT_FALSE(line.empty());
            int64_t st = 0;
            ASSERT_TRUE(extract_json_int(line, "step", st));
            ASSERT_EQ(st, prev_step + 1);
            prev_step = st;
            ++count;
        }
        ASSERT_EQ(count, kThreads * kPerThread);
    }
}

TEST(telos_replay_parens_in_strings_comments_and_injection_rejection) {
    CounterexampleTrace ce;
    ce.violated_invariant = "SafeInv";
    ce.steps.push_back(TraceStateStep{1, "Initial predicate", {{"x", "0"}}});
    ce.steps.push_back(TraceStateStep{2, "Step", {{"x", "1"}}});

    // 1. Unbalanced parens inside string literals and `;` comments MUST pass balanced check!
    TelosReplayBinding ok_binding;
    ok_binding.module_name = "replay_ok";
    ok_binding.state_init_telos =
        "; comment with unbalanced ((( parens\n"
        "(let tag (ptr u8) (str \"((unbalanced in string\"))\n"
        "(let x i64 (i64 {{x}}))";
    ok_binding.action_rules.push_back({
        "Step",
        "; another comment )))\n(set x (i64 {{x}}))",
    });
    auto ok_res = emit_telos_replay_module(ce, ok_binding);
    ASSERT_TRUE(ok_res.ok());

    // 2. Reject `"` and `\n` in `module_name`
    {
        TelosReplayBinding bad = ok_binding;
        bad.module_name = "evil\" (fn \"x\")";
        ASSERT_FALSE(emit_telos_replay_module(ce, bad).ok());
        bad.module_name = "evil\nmod";
        ASSERT_FALSE(emit_telos_replay_module(ce, bad).ok());
    }

    // 3. Reject `"` and `\n` in `violated_invariant`
    {
        CounterexampleTrace bad_ce = ce;
        bad_ce.violated_invariant = "Inv\n(fn \"injected\")";
        ASSERT_FALSE(emit_telos_replay_module(bad_ce, ok_binding).ok());
        bad_ce.violated_invariant = "Inv\"Quote";
        ASSERT_FALSE(emit_telos_replay_module(bad_ce, ok_binding).ok());
    }

    // 4. Reject `"` and `\n` in `effects` and `target_module_import`
    {
        TelosReplayBinding bad = ok_binding;
        bad.effects = "pure)\n(fn";
        ASSERT_FALSE(emit_telos_replay_module(ce, bad).ok());
        bad = ok_binding;
        bad.target_module_import = "foo\"bar";
        ASSERT_FALSE(emit_telos_replay_module(ce, bad).ok());
        bad.target_module_import = "(import \"a\" (as \"a\"))\n(fn)";
        ASSERT_FALSE(emit_telos_replay_module(ce, bad).ok());
    }

    // 5. Python CLI `--mode emit-telos-replay` cleanly rejects bad binding types & injection
    TempDirGuard tmp;
    ASSERT_FALSE(tmp.path.empty());
    const auto rep_path = tmp.path / "rep.json";
    const auto bad_bind_path = tmp.path / "bad_bind.json";
    const auto out_path = tmp.path / "out.telos";
    ASSERT_TRUE(write_text_file(
        rep_path,
        "{\"violated_invariant\":\"Safe\",\"counterexample\":[{\"state_num\":1,\"action\":\"Initial predicate\",\"vars\":{\"x\":\"0\"}}]}"));
    ASSERT_TRUE(write_text_file(
        bad_bind_path,
        "{\"module_name\":\"m\",\"action_rules\":[{\"wrong_key\":123}]}"));

    CmdResult bad_bind_res = run_cmd(
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode emit-telos-replay --report " + shell_quote(rep_path.string()) +
        " --binding " + shell_quote(bad_bind_path.string()) +
        " --out " + shell_quote(out_path.string()));
    ASSERT_EQ(bad_bind_res.exit_code, 1);
    ASSERT_EQ(bad_bind_res.output.find("Traceback"), std::string::npos);

    ASSERT_TRUE(write_text_file(
        bad_bind_path,
        "{\"module_name\":\"bad\\\"name\",\"action_rules\":[]}"));
    CmdResult bad_mod_res = run_cmd(
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode emit-telos-replay --report " + shell_quote(rep_path.string()) +
        " --binding " + shell_quote(bad_bind_path.string()) +
        " --out " + shell_quote(out_path.string()));
    ASSERT_EQ(bad_mod_res.exit_code, 1);
    ASSERT_EQ(bad_mod_res.output.find("Traceback"), std::string::npos);
}

TEST(real_loop_a_set_valued_trace_and_timeout_cli) {
    TempDirGuard tmp;
    ASSERT_FALSE(tmp.path.empty());
    SpecularEnvGuard env_guard;

    // 1. Real Loop A validate-trace with TLA+ set-valued variable (`{"$set": [1, 2]}`) and empty dict `{}`
    const Schema& s = protocol_schema();
    const OpId op_spec = *s.find_op("dendron.protocol.spec");
    const OpId op_var = *s.find_op("dendron.protocol.var");
    const OpId op_act = *s.find_op("dendron.protocol.action");
    const OpId op_inv = *s.find_op("dendron.protocol.invariant");

    AstBuilder b;
    b.set_schema_fingerprint(s.fingerprint());
    NodeId v_members = b.node(op_var, NodeCategory::Stmt)
                           .attr("name", Value::from_string("members"))
                           .attr("init_expr", Value::from_string("{}"))
                           .build();
    NodeId v_meta = b.node(op_var, NodeCategory::Stmt)
                        .attr("name", Value::from_string("meta"))
                        .attr("init_expr", Value::from_string("[x \\in {} |-> x]"))
                        .build();
    NodeId a_add = b.node(op_act, NodeCategory::Stmt)
                       .attr("name", Value::from_string("AddPair"))
                       .attr("effect", Value::from_string("members' = members \\cup {1, 2}"))
                       .build();
    NodeId inv = b.node(op_inv, NodeCategory::Stmt)
                     .attr("name", Value::from_string("BoundedSet"))
                     .attr("expr", Value::from_string("Cardinality(members) <= 2"))
                     .build();
    NodeId root = b.node(op_spec, NodeCategory::Stmt)
                      .attr("name", Value::from_string("SetProto"))
                      .child(v_members)
                      .child(v_meta)
                      .child(a_add)
                      .child(inv)
                      .build();
    b.add_root(root);

    auto emitted = emit_tla_bundle(b.build_mutable());
    ASSERT_TRUE(emitted.ok());

    const auto spec_path = tmp.path / "SetProto.tla";
    const auto trace_spec_path = tmp.path / "SetProtoTrace.tla";
    const auto trace_cfg_path = tmp.path / "SetProtoTrace.cfg";
    ASSERT_TRUE(write_text_file(spec_path, emitted.value().tla_source));
    ASSERT_TRUE(write_text_file(trace_spec_path, emitted.value().trace_tla_source));
    ASSERT_TRUE(write_text_file(trace_cfg_path, emitted.value().trace_cfg_source));

    const auto set_trace_path = tmp.path / "set_trace.ndjson";
    env_guard.set(set_trace_path.string());
    dendron::trace::emit("SetProto", "node1", "AddPair", "{\"members\":{\"$set\":[1,2]},\"meta\":{}}");
    dendron::trace::close();

    const auto set_report_path = tmp.path / "set_report.json";
    CmdResult set_res = run_cmd(
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode validate-trace"
        " --spec " + shell_quote(spec_path.string()) +
        " --trace-spec " + shell_quote(trace_spec_path.string()) +
        " --trace-cfg " + shell_quote(trace_cfg_path.string()) +
        " --trace " + shell_quote(set_trace_path.string()) +
        " --expected-actions AddPair"
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --out-json " + shell_quote(set_report_path.string()));
    if (set_res.exit_code != 0) {
        std::fprintf(stderr, "SetProto Loop A failed (exit=%d):\n%s\nReport:\n%s\n",
                     set_res.exit_code, set_res.output.c_str(), read_text_file(set_report_path).c_str());
    }
    ASSERT_EQ(set_res.exit_code, 0);
    std::string set_verdict;
    ASSERT_TRUE(extract_json_string(read_text_file(set_report_path), "verdict", set_verdict));
    ASSERT_EQ(set_verdict, "PASS");

    // 2. Real `specular_run.py --mode check --timeout 1` on unbounded spec -> TIMEOUT (exit 1)
    const auto inf_spec = tmp.path / "InfLoop.tla";
    const auto inf_cfg = tmp.path / "InfLoop.cfg";
    const auto timeout_report = tmp.path / "timeout_report.json";
    ASSERT_TRUE(write_text_file(
        inf_spec,
        "---- MODULE InfLoop ----\n"
        "EXTENDS Integers\n"
        "VARIABLE x\n"
        "Init == x = 0\n"
        "Next == x' = x + 1\n"
        "Spec == Init /\\ [][Next]_x\n"
        "NonNeg == x >= 0\n"
        "====\n"));
    ASSERT_TRUE(write_text_file(
        inf_cfg,
        "SPECIFICATION Spec\n"
        "INVARIANTS\n"
        "    NonNeg\n"
        "CHECK_DEADLOCK FALSE\n"));

    CmdResult to_res = run_cmd(
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode check"
        " --spec " + shell_quote(inf_spec.string()) +
        " --cfg " + shell_quote(inf_cfg.string()) +
        " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
        " --timeout 1"
        " --out-json " + shell_quote(timeout_report.string()));
    ASSERT_EQ(to_res.exit_code, 1);
    std::string to_verdict;
    ASSERT_TRUE(extract_json_string(read_text_file(timeout_report), "verdict", to_verdict));
    ASSERT_EQ(to_verdict, "TIMEOUT");

    // 3. Invalid spec filename stem rejected cleanly in validate-trace
    {
        const auto bad_stem_spec = tmp.path / "123-bad.tla";
        const auto bad_stem_report = tmp.path / "bad_stem_report.json";
        ASSERT_TRUE(write_text_file(bad_stem_spec, "---- MODULE Bad ----\n====\n"));
        CmdResult bad_stem = run_cmd(
            "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
            " --mode validate-trace"
            " --spec " + shell_quote(bad_stem_spec.string()) +
            " --trace-spec " + shell_quote(trace_spec_path.string()) +
            " --trace-cfg " + shell_quote(trace_cfg_path.string()) +
            " --trace " + shell_quote(set_trace_path.string()) +
            " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
            " --out-json " + shell_quote(bad_stem_report.string()));
        ASSERT_EQ(bad_stem.exit_code, 1);
        std::string bad_stem_verdict;
        ASSERT_TRUE(extract_json_string(read_text_file(bad_stem_report), "verdict", bad_stem_verdict));
        ASSERT_EQ(bad_stem_verdict, "ERROR");
    }

    // 4. Missing `java` runtime cleanly yields verdict=ERROR (exit 1)
    {
        const auto nojava_report = tmp.path / "nojava_report.json";
        CmdResult nojava = run_cmd(
            "env PATH=/nonexistent /usr/bin/python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
            " --mode check"
            " --spec " + shell_quote(inf_spec.string()) +
            " --cfg " + shell_quote(inf_cfg.string()) +
            " --tla2tools " + shell_quote(DENDRON_TLA2TOOLS_JAR) +
            " --out-json " + shell_quote(nojava_report.string()));
        ASSERT_EQ(nojava.exit_code, 1);
        std::string nojava_verdict;
        ASSERT_TRUE(extract_json_string(read_text_file(nojava_report), "verdict", nojava_verdict));
        ASSERT_EQ(nojava_verdict, "ERROR");
    }

    // 5. Bad CLI args rejected cleanly
    CmdResult bad_timeout = run_cmd(
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode check --spec " + shell_quote(inf_spec.string()) +
        " --cfg " + shell_quote(inf_cfg.string()) +
        " --timeout 0");
    ASSERT_NE(bad_timeout.exit_code, 0);

    CmdResult missing_cfg = run_cmd(
        "python3 " + shell_quote(DENDRON_SPECULAR_RUNNER) +
        " --mode check --spec " + shell_quote(inf_spec.string()));
    ASSERT_NE(missing_cfg.exit_code, 0);
}
