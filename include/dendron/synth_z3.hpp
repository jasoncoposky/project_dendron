#pragma once

#include "dendron/synth.hpp"

namespace dendron::synth {

/// Formal verifier hook for `ArtifactKind::ActiveTypeSpec` profiles (e.g. `dendron.active_type.v1`).
///
/// Runs:
/// 1. `"satisfiable"`: checks that ActiveType shape axioms and invariants are satisfiable.
/// 2. `"method_preservation:<method_name>"`: proves each declared method preserves shape,
///    invariants, and transition guards.
/// 3. `"migration_soundness:<from_ver>"`: for every declared migration, proves `v1` shape ∧
///    invariants imply `v2` shape ∧ invariants when `active_type_registry` contains `name@from_ver`;
///    otherwise fails closed with `ProofCheckStatus::Unknown` (never silently skipped).
/// 4. Caller-supplied `SafetyInvariantSpec` checks: decodes `precondition_ast_json` (optional,
///    default `true`) and `property_ast_json` (required) against `default_active_schema()` and
///    proves `precondition => property` via `ActiveTypeVerifier::prove_invariant_implies` (or
///    `prove_transition_property` when either AST references `lite3.active.old_*` or `new_*`).
FormalVerifierHook make_active_type_z3_hook();

/// Formal verifier hook for boolean predicate AST profiles (e.g. `dendron.predicate.v1`).
///
/// Lowers the predicate over symbolic `(in.*, ctx.*)` with `(value, present)` tracking, inlining
/// `lite3.active.prop` and assuming `target_active_type` shape axioms & invariants when
/// `target_active_type != nullptr`.
///
/// - When `check_satisfiable` is true, checks `"predicate_satisfiable"` (`SAT(pred == true)` ->
///   `Proven`; `UNSAT` -> `Counterexample` for a dead filter).
/// - For each caller-supplied `SafetyInvariantSpec`, proves:
///   `(pred(in, ctx) && precondition(in, ctx)) => property(in, ctx)`
///   (equivalently `UNSAT(pred && precondition && !property)`).
///   If an invariant explicitly references `core.control.var` `"$result"`, binds `"$result"` to
///   `pred(in, ctx)` and proves `precondition(in, ctx) => property(in, ctx)`.
/// - Any unmodeled operation fails closed to `ProofCheckStatus::Unknown`.
FormalVerifierHook make_predicate_z3_hook(bool check_satisfiable = true);

/// Formal verifier hook for Lite3 transformation lens AST profiles (e.g. `dendron.lens.v1`).
///
/// Symbolically executes `core.*`, `core.control.{seq,if,let}`, and
/// `lite3.lens.{get,has,ctx_get,set,set_if_missing,copy_field,copy_all,copy_all_except,drop,mask,rename}`
/// tracking `in.*`, `ctx.*`, and `out.*` (initially empty). When `target_active_type != nullptr`,
/// inlines `lite3.active.prop` and assumes `target_active_type` shape axioms & invariants on `in.*`.
///
/// - For each caller-supplied `SafetyInvariantSpec`, lowers `precondition` against `(in.*, ctx.*)`
///   and `property` against `(out.*, ctx.*)` (with `lite3.active.old_get`/`old_has` reading `in.*`),
///   and proves `precondition(in, ctx) => property(out, ctx)`.
/// - Any unmodeled operation (e.g. `core.control.for_each`, unsupported ops) fails closed to
///   `ProofCheckStatus::Unknown`.
FormalVerifierHook make_lens_z3_hook();

/// Attaches the built-in Z3 formal verifier hooks to `"dendron.predicate.v1"`,
/// `"dendron.lens.v1"`, and `"dendron.active_type.v1"` if present in `reg`.
void attach_builtin_z3_verifiers(SynthesisRegistry& reg);

}  // namespace dendron::synth
