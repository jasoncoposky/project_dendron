#pragma once

#include "dendron/active_lite3.hpp"
#include "dendron/smt_z3.hpp"
#include "dendron/types.hpp"

#include <z3++.h>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace dendron {

enum class ActiveProofStatus : uint8_t {
    Proven = 0,
    Counterexample = 1,
    Unknown = 2,
    Error = 3,
};

struct ActiveCounterexample {
    std::map<std::string, std::string> assignments;
};

struct ActiveProofResult {
    ActiveProofStatus status = ActiveProofStatus::Error;
    std::optional<ActiveCounterexample> counterexample;
    std::string message;
    bool exact = true;

    [[nodiscard]] bool is_proven() const noexcept {
        return status == ActiveProofStatus::Proven;
    }
};

class ActiveTypeVerifier;

/// Symbolic variable & property environment exposed to user property callbacks.
class SymbolicActiveEnv {
public:
    SymbolicActiveEnv(const SymbolicActiveEnv&) = delete;
    SymbolicActiveEnv& operator=(const SymbolicActiveEnv&) = delete;

    [[nodiscard]] z3::context& z3_ctx() noexcept;

    /// Single-state field value (`self.<name>` in single-state proofs, `old.<name>` in transition proofs).
    [[nodiscard]] z3::expr field(std::string_view name);
    /// Single-state field presence (`self.has.<name>` in single-state proofs, `old.has.<name>` in transition proofs).
    [[nodiscard]] z3::expr has_field(std::string_view name);

    /// Pre-state field value (`old.<name>`).
    [[nodiscard]] z3::expr old_field(std::string_view name);
    /// Pre-state field presence (`old.has.<name>`).
    [[nodiscard]] z3::expr old_has(std::string_view name);

    /// Post-state field value (`new.<name>`).
    [[nodiscard]] z3::expr new_field(std::string_view name);
    /// Post-state field presence (`new.has.<name>`).
    [[nodiscard]] z3::expr new_has(std::string_view name);

    /// Request/principal context field (`ctx.<name>`).
    /// When `type == kTypeAny`, preserves an existing/inferred sort before falling back to `kTypeInt64`.
    [[nodiscard]] z3::expr ctx_field(std::string_view name, TypeId type = kTypeAny);

    /// Lowers a named computed property of the ActiveType on `self` (or `old` in transition proofs).
    [[nodiscard]] z3::expr eval_property(std::string_view prop_name);
    /// Lowers a named computed property of the ActiveType on `old` state.
    [[nodiscard]] z3::expr eval_old_property(std::string_view prop_name);
    /// Lowers a named computed property of the ActiveType on `new` state.
    [[nodiscard]] z3::expr eval_new_property(std::string_view prop_name);

private:
    struct Impl;
    explicit SymbolicActiveEnv(Impl* impl) noexcept : impl_(impl) {}

    Impl* impl_ = nullptr;
    friend class ActiveTypeVerifier;
};

/// Optional Z3-backed formal verifier for `ActiveType` specifications, methods, and migrations.
class ActiveTypeVerifier {
public:
    using PropertyFn = std::function<z3::expr(SymbolicActiveEnv&)>;

    explicit ActiveTypeVerifier(uint32_t timeout_ms = 5000) noexcept
        : timeout_ms_(timeout_ms) {}

    /// Checks whether shape axioms ∧ all invariants are satisfiable (Proven = SAT, Counterexample = UNSAT).
    [[nodiscard]] ActiveProofResult check_satisfiable(const ActiveType& type) const;

    /// Proves: shape_axioms(self) ∧ invariants(self) => prop_fn(env).
    [[nodiscard]] ActiveProofResult prove_invariant_implies(
        const ActiveType& type,
        const PropertyFn& prop_fn) const;

    /// Proves: shape(old) ∧ inv(old) ∧ shape(new) ∧ inv(new) ∧ guards(old, new, ctx) => prop_fn(env).
    [[nodiscard]] ActiveProofResult prove_transition_property(
        const ActiveType& type,
        const PropertyFn& prop_fn) const;

    /// Symbolically executes `method_name` and proves:
    /// shape(old) ∧ inv(old) ∧ pre(old, ctx) => shape(new) ∧ inv(new) ∧ guards(old, new, ctx).
    [[nodiscard]] ActiveProofResult prove_method_preserves_invariants(
        const ActiveType& type,
        std::string_view method_name) const;

    /// Symbolically executes `v2`'s migration lens from `v1.version()` and proves:
    /// shape_v1(old) ∧ inv_v1(old) => shape_v2(new) ∧ inv_v2(new).
    [[nodiscard]] ActiveProofResult prove_migration_soundness(
        const ActiveType& v1,
        const ActiveType& v2) const;

private:
    uint32_t timeout_ms_ = 5000;
};

}  // namespace dendron
