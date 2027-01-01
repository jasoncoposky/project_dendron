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

    // 1. Verify TraceSink disabled fast-path
    ::unsetenv("SPECULAR_TRACE_FILE");
    dendron::trace::reload_from_env();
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
    ::setenv("SPECULAR_TRACE_FILE", valid_trace_path.c_str(), 1);
    dendron::trace::reload_from_env();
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
    ::setenv("SPECULAR_TRACE_FILE", vacuous_trace_path.c_str(), 1);
    dendron::trace::reload_from_env();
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

    // 5. Tampered trace (post-state diverges: epoch illegally becomes 99) -> MUST be rejected as TRACE_MISMATCH
    const auto tampered_trace_path = tmp.path / "tampered_trace.ndjson";
    ::setenv("SPECULAR_TRACE_FILE", tampered_trace_path.c_str(), 1);
    dendron::trace::reload_from_env();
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
    std::string verdict_tampered;
    ASSERT_TRUE(extract_json_string(read_text_file(report_tampered), "verdict", verdict_tampered));
    ASSERT_EQ(verdict_tampered, "TRACE_MISMATCH");

    // Clean up environment
    ::unsetenv("SPECULAR_TRACE_FILE");
    dendron::trace::reload_from_env();
    ASSERT_FALSE(dendron::trace::enabled());
    std::printf("[specular] Loop A Trace Validation: valid=PASS vacuous=VACUOUS_TRACE tampered=TRACE_MISMATCH\n");
}
