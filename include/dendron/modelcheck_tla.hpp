#pragma once

#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron::modelcheck {

// Registers the frozen dendron.protocol@1 dialect into `reg`.
// Ops:
//   - dendron.protocol.spec      (attrs: name*, constants, const_assignments, check_deadlock; variadic children)
//   - dendron.protocol.var       (attrs: name*, init_expr*)
//   - dendron.protocol.action    (attrs: name*, guard, effect*, unchanged, auto_unchanged)
//   - dendron.protocol.invariant (attrs: name*, expr*)
//   - dendron.protocol.liveness  (attrs: name*, expr*)
void register_protocol_dialect(SchemaRegistry& reg);

// Thread-safe frozen schema composing core.* dialects + dendron.protocol@1.
const Schema& protocol_schema();

// Runs Dendron's 3-tier Validator + protocol domain checks (valid identifiers,
// at least 1 var / 1 action / 1 invariant, no duplicate names, valid child ops).
Result<void> validate_protocol_ast(const AstModule& mod);

struct EmittedTlaBundle {
    std::string module_name;
    std::string tla_source;
    std::string cfg_source;
    std::string trace_tla_source;
    std::string trace_cfg_source;
    std::vector<std::string> action_names;
    std::vector<std::string> var_names;
};

// Deterministically emits <Name>.tla, <Name>.cfg, <Name>Trace.tla, and <Name>Trace.cfg
// by walking `dendron::NodeView` directly.
Result<EmittedTlaBundle> emit_tla_bundle(const AstModule& mod);

struct TraceStateStep {
    uint32_t state_num = 0;
    std::string action_name;
    std::vector<std::pair<std::string, std::string>> vars;
};

struct CounterexampleTrace {
    std::string violated_invariant;
    std::vector<TraceStateStep> steps;
    uint32_t loop_back_state = 0;  // Non-zero when TLC reports a temporal lasso (`Back to state <N>`).
};

// Parses TLC stdout/stderr counterexample trace:
//   Error: Invariant <Name> is violated.
//   Error: The behavior up to this point is:
//   Error: The following behavior constitutes a counter-example:
//   State 1: <Initial predicate>
//   State k: <ActionName ...>
//   /\ var = val   (and single-var `var = val` lines without `/\`)
//   Back to state <N>[: <Action>]  /  Stuttering
Result<CounterexampleTrace> parse_tlc_counterexample(std::string_view tlc_stdout);

struct TelosReplayActionRule {
    std::string action_name;
    std::string telos_expr_template;
};

struct TelosReplayBinding {
    std::string module_name;
    std::string target_module_import;
    std::string state_init_telos;
    std::vector<TelosReplayActionRule> action_rules;
    std::string invariant_check_telos;
    std::string effects = "pure";
};

// Lowers a parsed TLC CounterexampleTrace + TelosReplayBinding into a complete
// Telos IR v7 S-expression `.telos` `@test` module. Validates balanced parentheses
// and zero unreplaced `{{...}}` placeholders.
Result<std::string> emit_telos_replay_module(const CounterexampleTrace& ce,
                                             const TelosReplayBinding& binding);

}  // namespace dendron::modelcheck
