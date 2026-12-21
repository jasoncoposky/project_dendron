# Direction #5 Design Specification: Agent-Safe Executable Synthesis (`dendron_synth`)

**Date**: 2026-12-20  
**Status**: Proposed (Ready for CUJ Alignment & Review)  
**Scope**: Standalone synthesis plane in `project_dendron` (`dendron_synth`, optional `dendron_synth_z3`, and `dendron-synth` CLI / MCP stdio server), plus fail-closed consumer integration in `l3kvg` (`SynthBridge`) and `project_lithos` (`LithosBlake3BundleSealer`, `/admin/synth/*` HTTP routes, `lithos-cli synth`).

---

## 1. Motivation & Goals

Across Directions #1–#4, `lite3-cpp` + `project_dendron` established a zero-copy active-data substrate for data lenses (`lite3.lens@1`), parallel storage-shard pushdown (`l3kvg`), formal policy verification (`lithos.pep@2` → Z3), and zero-copy Active Objects (`lite3.active@1` → `l3kvg` + `project_lithos`). Until now, all ASTs executing on this substrate have been authored manually by humans or hard-coded in C++.

When AI agents or autonomous swarms need to synthesize executable logic (a redaction lens, a shard aggregation query, a PEP governance policy, an `ActiveType` state machine, or a domain-specific analysis check), emitting untrusted Python/Lua/C++ scripts introduces arbitrary code execution risks, unbounded resource usage, fragile parsing, and opaque behavior that cannot be formally verified before execution.

### Core Goals
- **Standalone-First Synthesis Plane**: `project_dendron` owns the complete agent-safe synthesis contract—grammar export, structured self-repair diagnostics, sandboxed dry-run execution, optional Z3 formal proof certificates, and tamper-evident `ExecutableBundle` packaging—with zero dependency on any daemon, broker, or third-party crypto library.
- **Dialect-Agnostic Engine + First-Class Built-In Profiles**: One reusable `SynthesisProfile` / `SynthesisRegistry` / `SynthesisPipeline` engine serves built-in Dendron profiles (`dendron.predicate.v1`, `dendron.lens.v1`, `dendron.active_type.v1`) and host-registered custom profiles (`l3kvg.*`, `lithos.pep.v2`, `project_insight`, `agentic_blackboard`, or arbitrary custom dialects).
- **Constrained Decoding & Fast Self-Repair**: Export type-stratified **JSON Schema (draft-2020-12)** (for LLM structured outputs / constrained decoding / MCP validators) alongside compact manifests (`export_schema_json`), paired with machine-actionable `RepairDiagnostic`s (exact JSON path, expected vs. actual, ranked edit-distance & type-filtered candidates, and concrete Z3 counterexample witnesses).
- **Tiered Governance & Fail-Closed Portability**: Package verified executables into canonical Lite3 `ExecutableBundle`s with pinned `ExecLimits`, SHA-256 content addressing, pluggable cryptographic sealing (`IBundleSealer`), a `PROPOSED → VERIFIED → APPROVED → REVOKED` lifecycle, and enforced separation of duties (`approver_id != author_id`) for state-mutating and governance profiles.
- **Universal Harness Ergonomics**: Ship a zero-dependency `dendron-synth` binary in `project_dendron` offering both one-shot CLI subcommands and a persistent `--stdio` MCP-compatible JSON-RPC 2.0 server, while wiring thin fail-closed consumers in `l3kvg` and `project_lithos`.

### Explicit Non-Goals
- **Not a general-purpose scripting runtime**: We do not add arbitrary host I/O, network syscalls, or Turing-complete untrusted scripting ops to Dendron; all synthesized programs execute strictly inside `BytecodeVM` under pinned `ExecLimits`.
- **No `agentic_blackboard` coupling in this wave**: `agentic_blackboard` has a pending approved backend migration from local POSIX CAS to `project_lithos` (`2026-12-07-lithos-storage-backend-design.md`). Keeping `dendron_synth` standalone ensures zero coupling to deprecated CAS code and lets `agentic_blackboard` plug in cleanly afterward as an equal consumer.
- **No cross-service push-deployment orchestrator**: Consumers pull or ingest portable sealed `ExecutableBundle`s directly rather than embedding cross-service mTLS/credential forwarding inside `project_dendron`.

---

## 2. Architecture Overview

```mermaid
flowchart TB
    HARNESS["Any LLM / Agent Harness<br/>(Claude, Gemini, vLLM, MCP clients, CLI, Swarms)"]

    subgraph Dendron["project_dendron — Standalone Synthesis Plane"]
        REG["SynthesisRegistry & SynthesisProfile<br/>(Schema, Op Allow/Deny, Root Type,<br/>ValidationLimits, ExecLimits, TrustTier, Hooks)"]
        GRAM["export_json_schema()<br/>• Type-stratified draft-2020-12 $defs<br/>• Strict mode & optional depth unrolling<br/>• Cached per (profile, schema_fp, opts)"]
        PIPE["SynthesisPipeline::verify_and_package()<br/>1. Decode & Profile Gate<br/>2. 3-Tier Validate + RepairDiagnostics<br/>3. Pass Pipeline & Bytecode Compile<br/>4. Sandboxed Dry-Run (TestVectors)<br/>5. Formal Proof Gate (Z3 / Host Hook)"]
        Z3["dendron_synth_z3 (optional)<br/>• ActiveTypeVerifier hook<br/>• Predicate & Lens SMT invariant proofs<br/>• Concrete JSON counterexample witnesses"]
        BND["ExecutableBundle (Canonical Lite3 v1)<br/>• SHA-256 bundle_id & payload_sha256<br/>• Pinned ExecLimits & VerificationCertificate<br/>• Lifecycle (PROPOSED→VERIFIED→APPROVED→REVOKED)<br/>• Pluggable IBundleSealer (HMAC-SHA256 / BLAKE3 / Ed25519)"]
        CLI["dendron-synth<br/>• CLI subcommands<br/>• --stdio MCP JSON-RPC 2.0 server"]

        REG --> GRAM
        REG --> PIPE
        Z3 --> PIPE
        PIPE --> BND
        REG --> CLI
        GRAM --> CLI
        PIPE --> CLI
        BND --> CLI
    end

    subgraph L3KVG["l3kvg Consumer (SynthBridge)"]
        L3P["l3kvg.{predicate,lens,active_type}.v1"]
        L3U["unpack_verified_bundle() →<br/>CompiledShardPredicate / transform_blob_bundle /<br/>register_active_type_bundle"]
        L3P --> L3U
    end

    subgraph Lithos["project_lithos Consumer"]
        LTP["lithos.{pep.v2,lens.v1,active_type.v1}<br/>+ LithosBlake3BundleSealer"]
        LTA["/admin/synth/{profiles,schema,verify,approve,ingest}<br/>+ lithos-cli synth"]
        LTP --> LTA
    end

    HARNESS <-->|"Grammar / Candidate AST / Repair / Bundle"| CLI
    HARNESS <-->|"HTTP / CLI"| LTA
    BND --> L3U
    BND --> LTA
```

---

## 3. `project_dendron`: `dendron_synth` Library Design

### 3.1 CMake Targets & Dependency Hygiene
- **`dendron_synth`** (`STATIC`):
  - Sources: `src/synth/sha256.cpp`, `src/synth/json_schema.cpp`, `src/synth/repair.cpp`, `src/synth/bundle.cpp`, `src/synth/pipeline.cpp`, `src/synth/builtin_profiles.cpp`.
  - Public header: `include/dendron/synth.hpp`.
  - Links `PUBLIC dendron_active_lite3`. Zero third-party crypto or JSON library dependencies beyond `lite3-cpp` (already linked by `dendron_codec_lite3`).
  - Compile flags: `-fno-rtti -Wall -Wextra`.
- **`dendron_synth_z3`** (`STATIC`, optional — built whenever `TARGET dendron_active_z3` exists):
  - Sources: `src/synth/synth_z3.cpp`.
  - Public header: `include/dendron/synth_z3.hpp`.
  - Links `PUBLIC dendron_synth dendron_active_z3`.
  - Compile flags: `-fno-rtti -Wall -Wextra` (omits `-fno-exceptions` for Z3 C++ API; Z3 4.8.12-safe: uses `Z3_is_string_sort(...)`, never `z3::expr::is_string()`, and `z3::prefixof(prefix, str)`).
- **`dendron-synth`** (`EXECUTABLE`, controlled by `option(DENDRON_BUILD_CLI ... ${_dendron_is_top_level})`):
  - Sources: `src/synth/cli_main.cpp`.
  - Links `PRIVATE dendron_synth` and conditionally `dendron_synth_z3` (with compile definition `DENDRON_SYNTH_HAS_Z3=1`).

### 3.2 `SynthesisProfile` & `SynthesisRegistry`
```cpp
enum class ArtifactKind : uint8_t {
    AstModule = 0,
    ActiveTypeSpec = 1,
    CustomEnvelope = 2, // Host-defined structured envelope wrapping 1+ schema-validated ASTs (e.g. lithos.pep.v2 PolicySet)
};

enum class TrustTier : uint8_t {
    PureReadOnly = 0,   // Eligible for auto-promotion VERIFIED -> APPROVED if configured
    StateMutating = 1,  // Stops at VERIFIED; requires independent approver_id != author_id
    Governance = 2,     // Stops at VERIFIED; requires independent approver_id != author_id + strict proofs
};

struct BundleExecLimits {
    ExecLimits vm_limits{};           // max_steps, max_depth, max_loop_iterations
    uint32_t max_output_bytes = 65536;
    uint32_t max_bytecode_ops = 4096;
};

struct SynthesisProfile {
    std::string name;                                 // e.g. "dendron.lens.v1"
    std::string description;
    ArtifactKind artifact_kind = ArtifactKind::AstModule;
    std::shared_ptr<const Schema> schema;             // Immutable compiled Schema

    // Op & root policy (empty allowed_ops means "all ops in schema minus denied_ops")
    std::vector<std::string> allowed_ops;
    std::vector<std::string> denied_ops;
    std::vector<NodeCategory> allowed_root_categories; // e.g. {Expr} or {Stmt}
    TypeId expected_root_type = kTypeAny;              // e.g. kTypeBool for predicates
    uint32_t min_roots = 1;
    uint32_t max_roots = 1;

    // Resource & governance controls
    uint32_t max_input_bytes = 262144;                // 256 KiB synthesis input ceiling
    ValidationLimits validation_limits{};
    BundleExecLimits exec_limits{};
    TrustTier trust_tier = TrustTier::PureReadOnly;
    bool auto_approve_verified = false;               // Only honored when trust_tier == PureReadOnly
    bool require_exact_proof = false;                 // If true, Z3 Unknown fails synthesis
    bool require_dry_run_vectors = false;             // If true, >=1 passing TestVector required

    // Optional host-supplied hooks (custom_schema_builder & custom_envelope_codec required for CustomEnvelope)
    CustomSchemaBuilder custom_schema_builder = nullptr; // Composes host envelope schema using pre-generated stratified $defs
    CustomEnvelopeCodec custom_envelope_codec = nullptr; // Decodes, validates, compiles & canonically encodes CustomEnvelope
    DomainValidatorHook domain_validator = nullptr;
    DryRunEvaluator dry_run_evaluator = nullptr;
    FormalVerifierHook formal_verifier = nullptr;
};
```

- **`SynthesisRegistry`**:
  - Thread-safe (`std::shared_mutex`) map of `profile_name -> std::shared_ptr<const SynthesisProfile>` plus an internal bounded JSON Schema cache keyed by `(profile_name, schema_fingerprint, target_active_type_fp, JsonSchemaOptions)`.
  - `register_profile(SynthesisProfile)` validates profile consistency upfront (non-empty name, non-null schema, `min_roots >= 1 && min_roots <= max_roots`, every `allowed_ops` entry exists in `schema`, `CustomEnvelope` profiles provide both `custom_schema_builder` and `custom_envelope_codec`, and `auto_approve_verified` rejected if `trust_tier != PureReadOnly`).
  - `register_builtin_profiles(SynthesisRegistry&)`: registers:
    1. **`dendron.predicate.v1`**: `core.*` + read-only `lite3.lens@1` ops (`lite3.lens.get`, `lite3.lens.has`, `lite3.lens.ctx_get`, `lite3.lens.ctx_has`) and `lite3.active.prop` (when bound to a target `ActiveType`; denies mutating lens ops `set`/`copy`/`drop`/`mask`/`rename` and `core.control.for_each`), single `Expr` root returning `Bool`, `TrustTier::PureReadOnly`, `auto_approve_verified = true`, built-in `DryRunEvaluator` executing the predicate over `(record, ctx)` inputs (and resolving computed properties when a `target_active_type` is bound).
    2. **`dendron.lens.v1`**: `core.*` + full `lite3.lens@1` (`get`, `has`, `ctx_get`, `ctx_has`, `set`, `copy`, `drop`, `mask`, `rename`, `for_each_field`), single `Stmt` root, `TrustTier::PureReadOnly`, `auto_approve_verified = true`, built-in `DryRunEvaluator` transforming `(in_record, ctx) -> out_record` via `CompiledLens`.
    3. **`dendron.active_type.v1`**: `ArtifactKind::ActiveTypeSpec`, `lite3.active@1` schema, `TrustTier::StateMutating`, `auto_approve_verified = false`, built-in `DryRunEvaluator` supporting `validate`, `property`, `transition`, and `method` test vectors (resolving mixins via optional `ActiveTypeRegistry*`).

### 3.3 Type-Stratified Draft-2020-12 JSON Schema Export
```cpp
struct JsonSchemaOptions {
    bool strict_mode = true;              // additionalProperties: false, explicit required[], anyOf discriminators
    uint32_t max_inline_depth = 0;        // 0 = recursive $ref; >0 = depth-bounded unrolling for restricted decoders
    bool allow_omit_fingerprint = true;   // schema_fingerprint & dialects optional in synthesis input envelope
    bool include_descriptions = true;     // emit op/attr/slot descriptions for LLM guidance
    const ActiveType* target_active_type = nullptr; // Optional: constrains lens field paths & active.prop names to exact enums
};

Result<std::string> export_json_schema(const SynthesisProfile& profile,
                                       JsonSchemaOptions opts = {});
```

#### Stratification Mechanics
1. **Effective Op Set**: computes `effective_ops(profile)` by applying `allowed_ops` and `denied_ops` to `profile.schema->ops()` (and includes `lite3.active.prop` only when `target_active_type != nullptr` or the profile explicitly enables it).
2. **Type-Stratified `$defs` Buckets**:
   - Every effective op receives a concrete object schema `$defs/op_<sanitized_op_name>` with:
     - `"op": {"const": "<op.name>"}`
     - `"attrs"`: exact object schema with per-attribute JSON type (`boolean`/`integer`/`number`/`string`/`array`/`object`/`null`), `enum` from `AttrSpec::allowed_values`, `required` array from `AttrSpec::required`, and `additionalProperties: false` in `strict_mode`. When `opts.target_active_type != nullptr`:
       - `lite3.lens.get` / `lite3.lens.has` constrain their `"field"` attribute to an `enum` of the `ActiveType`'s declared field paths.
       - `lite3.active.prop` constrains its `"name"` attribute to an `enum` of the `ActiveType`'s declared computed property names.
     - `"children"`:
       - For `ChildSpec::Mode::Fixed`: object with named slot keys (`slot.name`), `required` for non-optional slots, and each slot referencing `$defs/<BucketFor(slot.category, slot.expected_type)>`.
       - For `ChildSpec::Mode::Variadic`: array with `minItems` / `maxItems` and `items` referencing `$defs/<BucketFor(variadic_category, variadic_type)>`.
   - Bucket definitions (`Expr_Bool`, `Expr_Int64`, `Expr_Float64`, `Expr_Numeric`, `Expr_String`, `Expr_Any`, `Stmt_Any`, `Decl_Any`, etc.) use `anyOf` (in `strict_mode`) or `oneOf` referencing every op whose `(category, return_type)` is type-compatible with that bucket (including `kTypeAny`-returning ops such as `lite3.lens.get`, `lite3.lens.ctx_get`, or `core.var.get`, and widening `Int64`/`Float64` into `Numeric`).
3. **Top-Level Envelope**:
   - For `ArtifactKind::AstModule`: requires `"roots"` array (`minItems = profile.min_roots`, `maxItems = profile.max_roots`) whose items reference the root bucket matching `(allowed_root_categories, expected_root_type)`. When `allow_omit_fingerprint == false`, requires `"version": {"const": 1}`, `"schema_fingerprint": {"const": "<fp>"}`, and `"dialects"`.
   - For `ArtifactKind::ActiveTypeSpec`: emits the complete `ActiveType` JSON Schema (`name`, `version`, `mixins`, `fields` with type/required/bounds/enum/regex, `properties` referencing `Expr_Any` over `lite3.active@1`, `invariants` referencing `Expr_Bool`, `transitions` referencing `Expr_Bool`, `methods` referencing `Stmt_Any`, `migrations`).
   - For `ArtifactKind::CustomEnvelope`: invokes `profile.custom_schema_builder(profile, opts, stratified_defs)` so host envelopes (like `lithos.pep.v2`'s multi-rule `{name, version, description, rules: [{id, op, phase, priority, ast}]}`) embed the exact pre-generated stratified `$defs` (`Stmt_Any`, `Expr_Bool`, etc.) without duplicating grammar generation.
4. **Bounded Depth Unrolling (`max_inline_depth > 0`)**:
   - At depth `d == max_inline_depth`, buckets include only **leaf ops** (ops with zero required children, e.g., literals, `var.get`, `lens.get`, `lens.has`, `lens.ctx_get`, `lens.ctx_has`, `active.prop`) so the emitted JSON Schema is strictly acyclic (DAG) with zero recursive `$ref` cycles—required by LLM structured-output backends that forbid recursive `$ref`.
5. **Caching**: `SynthesisRegistry::export_json_schema(profile_name, opts)` caches generated JSON strings keyed by `(profile_name, schema_fingerprint, target_active_type_fp, opts)` so repeated agent/MCP requests execute in microseconds with zero regeneration overhead.

---

## 4. Verification Pipeline, `RepairDiagnostic`s, Dry-Run & `dendron_synth_z3`

### 4.1 Structured `RepairDiagnostic` & Candidate Ranking
```cpp
enum class SynthStage : uint8_t {
    Decode = 0,
    ProfilePolicy = 1,
    Validate = 2,
    Compile = 3,
    DryRun = 4,
    FormalProof = 5,
    Seal = 6,
};

struct RepairDiagnostic {
    SynthStage stage = SynthStage::Validate;
    ErrorCode error_code = ErrorCode::Ok;
    std::string code;                     // Stable string code, e.g. "UnknownOp", "Z3Counterexample"
    std::string json_path;                // JSON path into candidate input, e.g. "$.roots[0].children.rhs"
    std::string message;
    std::string expected;                 // Expected type, category, op set, or output
    std::string actual;                   // Observed value/type/op
    std::vector<std::string> candidates;  // Up to 5 ranked valid ops / attrs / slots / enum values
    std::string witness_json;             // Optional concrete counterexample or failing test vector
};
```

**Deterministic Candidate Generation** (implemented in `src/synth/repair.cpp`, zero allocations beyond result vector):
- **Unknown / Disallowed Op**: computes bounded Levenshtein edit distance against `effective_ops(profile)` (filtering by expected `(category, type)` when known), returning up to 5 closest valid op names (preferring prefix/substring and same-dialect matches).
- **Unknown Attr / Missing Attr / Invalid Enum**: lists exact allowed attribute names or `AttrSpec::allowed_values` from the offending `OpDef`.
- **Unknown Child Slot**: lists the exact `ChildSpec::slots` names in declaration order.
- **Type / Category Mismatch**: states `expected` vs `actual` and returns up to 5 profile-allowed ops matching the required `(category, expected_type)`.
- **ActiveType Errors**: preserves exact JSON paths (e.g., `$.fields[2].min`, `$.invariants[0].expr`, `$.methods.seal.body`) so agents pinpoint the failing section immediately.

### 4.2 Five-Stage Fail-Closed `SynthesisPipeline`
```cpp
struct TestVector {
    std::string name;
    std::string input_json;               // Target record / object (for ActiveType: old_state or object)
    std::string new_state_json;           // Optional (for ActiveType can_transition vectors)
    std::string ctx_json;                 // Optional read-only context object
    std::string op;                       // Optional ActiveType action: "validate"|"property"|"transition"|"method"
    std::string target_name;              // Optional property or method name
    std::optional<std::string> expected_json; // Exact canonical JSON output/value expectation
    std::optional<bool> expected_ok;      // Expected success/failure boolean
};

struct SafetyInvariantSpec {
    std::string name;
    std::string precondition_ast_json;    // Optional Bool AST constraining symbolic inputs
    std::string property_ast_json;        // Bool AST that must hold for ALL inputs satisfying precondition
};

struct SynthesisRequest {
    std::string profile_name;
    std::string payload_json;             // Candidate JSON (mutually exclusive with payload_lite3)
    std::vector<uint8_t> payload_lite3;   // Optional candidate Lite3 binary
    std::string author_id;                // Mandatory non-empty agent/user identity
    std::string parent_bundle_id;         // Optional prior bundle_id or candidate_sha256 for multi-turn repair lineage
    std::vector<TestVector> test_vectors;
    std::vector<SafetyInvariantSpec> safety_invariants;
    uint32_t z3_timeout_ms = 5000;
    const ActiveTypeRegistry* active_type_registry = nullptr; // Optional: resolves mixins during ActiveTypeSpec synthesis
    const ActiveType* target_active_type = nullptr;           // Optional: binds computed properties/fields for predicate/lens synthesis
};
```

**Execution Flow (`SynthesisPipeline::verify_and_package`)**:
0. **Deterministic Candidate Fingerprint**: Computes `candidate_sha256` (64-hex SHA-256 of the raw candidate payload bytes) upfront and **always returns it** in `SynthesisResult`—even on failure—so multi-turn repair loops can chain `parent_bundle_id` across both failed attempts and prior verified revisions.
1. **Stage 1 — Decode & Profile Policy Gate**:
   - Rejects empty `author_id`, unknown `profile_name`, or payload exceeding `profile.max_input_bytes`.
   - For `AstModule`: parses JSON (or Lite3). If `schema_fingerprint` / `dialects` are omitted and the profile permits it, injects canonical values into a staged Lite3 buffer before calling `decode_lite3` with `profile.validation_limits`; if explicitly present, requires exact fingerprint match. Walks decoded AST nodes verifying every op is in `effective_ops(profile)` and root count/category match profile rules. If `req.target_active_type != nullptr` and `lite3.active.prop` is used, verifies referenced property names exist on `target_active_type` (with edit-distance candidate hints on typos!).
   - For `ActiveTypeSpec`: compiles JSON/Lite3 via `ActiveType::compile` / `compile_lite3` using `req.active_type_registry` (if provided) for mixin resolution, and verifies all embedded ASTs obey `effective_ops(profile)` and `profile.validation_limits`.
   - For `CustomEnvelope`: invokes `profile.custom_envelope_codec` to parse the host envelope, validate every embedded AST against `profile.schema`, `effective_ops(profile)`, and `profile.validation_limits`, and return structured `RepairDiagnostic`s with full JSON paths (e.g., `$.rules[1].ast.roots[0].children.cond`).
2. **Stage 2 — 3-Tier Validation + Repair Enrichment**:
   - Runs `Validator` (`ValidationOptions{.limits = profile.validation_limits}` + `profile.domain_validator`), verifying root return type compatibility against `profile.expected_root_type`. Any diagnostic is enriched via `enrich_diagnostics(...)` into `RepairDiagnostic`s and aborts before compilation.
3. **Stage 3 — Pass Pipeline, Compilation & Canonical Serialization**:
   - For `AstModule`: runs `ConstantFold`, `NormalizeInSets`, `BindLocals`, `CSE` (plus `inline_active_properties` when `target_active_type != nullptr` and `lite3.active.prop` is present), compiles to `BytecodeProgram`, verifies `program.instructions.size() <= profile.exec_limits.max_bytecode_ops`, and encodes canonical deterministic `payload_lite3` via `encode_lite3`.
   - For `ActiveTypeSpec`: encodes canonical deterministic `payload_lite3` via `encode_active_type_lite3`.
   - For `CustomEnvelope`: compiles and canonically serializes `payload_lite3` via `profile.custom_envelope_codec`.
4. **Stage 4 — Sandboxed Dry-Run**:
   - If `profile.require_dry_run_vectors && req.test_vectors.empty()`, fails with `RepairDiagnostic(stage=DryRun, code="MissingTestVectors")`.
   - For each `TestVector`, invokes `profile.dry_run_evaluator` with `profile.exec_limits` strictly enforced (VM step cap, loop cap, recursion depth, output buffer size ceiling). Records `DryRunResult{name, ok, steps_used, elapsed_ns, actual_json, error}`. Any vector failure or mismatch against `expected_ok` / `expected_json` emits a `RepairDiagnostic(stage=DryRun)` with `expected`, `actual`, and `witness_json`.
5. **Stage 5 — Formal Proof Gate**:
   - If `profile.formal_verifier` is registered, invokes it with `(compiled_artifact, req.safety_invariants, req.z3_timeout_ms)` to populate `VerificationCertificate`.
   - `Counterexample` fails synthesis and appends a `RepairDiagnostic(stage=FormalProof, code="Z3Counterexample", witness_json=...)`.
   - `Unknown` fails synthesis when `profile.require_exact_proof == true` (emitting `RepairDiagnostic(stage=FormalProof, code="ProofUnknown")`); otherwise records `Unknown` in the certificate.
6. **Packaging & Sealing**:
   - If all stages succeed, constructs the canonical `ExecutableBundle`, assigns initial lifecycle status (`APPROVED` with `approver_id = "auto:verified"` iff `trust_tier == PureReadOnly && auto_approve_verified`; otherwise `VERIFIED`), seals it via `IBundleSealer`, and returns `SynthesisResult{ok=true, status, bundle_id, candidate_sha256, keyed_seal, bundle_lite3, certificate, dry_run_results}`.

### 4.3 `dendron_synth_z3` Optional Formal Proof Hooks
Implemented in `src/synth/synth_z3.cpp` (Z3 4.8.12-safe, per-check solver timeout via `z3::params::set("timeout", timeout_ms)`):
- **`make_active_type_z3_hook()`**:
  - Wraps `dendron::ActiveTypeVerifier`:
    1. `satisfiable`: `check_satisfiable(type)` — rejects vacuous/contradictory schemas.
    2. `method_preservation:<name>`: `prove_method_preserves_invariants(type, method)` for every declared method — catches state-corrupting methods before deployment.
    3. `migration_soundness:<from_ver>`: `prove_migration_soundness(type, migration)` for every declared migration.
    4. Caller-supplied `SafetyInvariantSpec` checks lowered via `prove_invariant_implies` / `prove_transition_property`.
  - Every `Counterexample` serializes the concrete Z3 model assignments into `witness_json` (`{"old": {...}, "new": {...}, "ctx": {...}}`).
- **`make_predicate_z3_hook()`** & **`make_lens_z3_hook()`**:
  - Lowers pure `core.*` + `lite3.lens@1` ASTs through `dendron_smt_z3` (using the same symbolic Lite3 field/presence model as `dendron_active_z3`):
    - Checks optional non-degeneracy (`is_satisfiable` so an agent doesn't accidentally synthesize a dead `false` filter).
    - Checks every caller- or profile-supplied `SafetyInvariantSpec` (`precondition => property` by checking `UNSAT(precondition && !property)`). For lenses, properties can assert invariants over both input fields (`in.*`) and output fields (`out.*`, e.g., `!out.has("ssn")` or `out.get("ssn") == "***"`).
    - On `SAT`, extracts a concrete JSON counterexample record into `witness_json`.
  - Fail-closed: any unmodeled op (loops, unbounded strings, non-linear ops) downgrades the check result to `Unknown` (never falsely `Proven`).

---

## 5. Sealed `ExecutableBundle`, Trust Lifecycle & `dendron-synth` CLI/MCP Server

### 5.1 Canonical Lite3 `ExecutableBundle` Schema (`version = 1`)
Stored as a single deterministic `lite3cpp::Buffer` object:

| Field | Lite3 Type | Description |
|---|---|---|
| `version` | `Int64` | Wire format version (`1`). |
| `bundle_id` | `String` | 64-hex SHA-256 over `"dendron.synth.id.v1\0" \|\| profile \|\| "\0" \|\| schema_fp \|\| "\0" \|\| payload_sha256`. |
| `profile` | `String` | Registered `SynthesisProfile::name`. |
| `artifact_kind` | `String` | `"ast_module"`, `"active_type"`, or `"custom_envelope"`. |
| `schema_fingerprint` | `String` | 16-hex Dendron schema fingerprint. |
| `payload_sha256` | `String` | 64-hex SHA-256 of `payload_lite3`. |
| `payload_lite3` | `Bytes` | Canonical compiled Lite3 binary of `AstModule` or `ActiveType`. |
| `exec_limits` | `Object` | `{max_steps, max_depth, max_loop_iterations, max_output_bytes, max_bytecode_ops}`. |
| `provenance` | `Object` | `{author_id, parent_bundle_id, created_at_ms, trust_tier}`. |
| `verification` | `Object` | `{validated, dry_run_passed, dry_run_count, z3_status, checks: [{name, status, elapsed_ms, witness_json}]}`. |
| `lifecycle` | `Object` | `{status, approver_id, approved_at_ms, revoked_by, revoke_reason}`. |
| `seal` | `Object` | `{algorithm, key_id, digest_hex, signature_hex}`. |

### 5.2 Cryptographic Sealing & Pluggable `IBundleSealer`
- **Canonical Seal Preimage**: Deterministic length-prefixed serialization of `"dendron.synth.bundle.v1\0"` followed by every non-`seal` field in fixed order (`version`, `bundle_id`, `profile`, `artifact_kind`, `schema_fingerprint`, `payload_sha256`, `exec_limits`, `provenance`, `verification`, `lifecycle`). Because `payload_sha256` binds `payload_lite3` and `seal` binds all metadata including `lifecycle` and `exec_limits`, **any single-bit mutation anywhere in the bundle breaks seal verification**.
- **Built-In Sealers (Zero External Dependencies)**:
  - `Sha256IntegritySealer`: unkeyed SHA-256 (`algorithm = "sha256"`, `is_keyed() == false`) — suitable only for local/ephemeral integrity checks.
  - `HmacSha256Sealer`: keyed HMAC-SHA256 (`algorithm = "hmac-sha256"`, `is_keyed() == true`, constant-time tag comparison) — built on the same ~120 LOC pure-C++20 SHA-256 implementation.
- **Host Sealers (`IBundleSealer`)**:
  ```cpp
  class IBundleSealer {
  public:
      virtual ~IBundleSealer() = default;
      virtual std::string_view algorithm() const noexcept = 0;
      virtual std::string_view key_id() const noexcept = 0;
      virtual bool is_keyed() const noexcept = 0;
      virtual std::string seal(std::span<const uint8_t> preimage) const = 0;
      virtual bool verify(std::span<const uint8_t> preimage,
                          std::string_view key_id,
                          std::string_view signature_hex) const = 0;
  };
  ```
  Allows `project_lithos` to drop in `LithosBlake3BundleSealer` (`blake3_hasher_init_keyed`) and external consumers to drop in Ed25519/HSM signers without modifying `project_dendron`.

### 5.3 Trust State Machine & Consumer Unpack Gate
```mermaid
stateDiagram-v2
    [*] --> PROPOSED: synthesis failed (optional diagnostic record)
    [*] --> VERIFIED: verify_and_package() passed (StateMutating / Governance)
    [*] --> APPROVED: verify_and_package() passed (PureReadOnly + auto_approve_verified)
    VERIFIED --> APPROVED: approve_bundle(approver_id != author_id)
    VERIFIED --> REVOKED: revoke_bundle()
    APPROVED --> REVOKED: revoke_bundle()
```

- **`approve_bundle(bundle_view, approver_id, sealer, now_ms)`**:
  1. Verifies current `seal` and `payload_sha256` via `sealer`.
  2. Requires `status == VERIFIED`, `!approver_id.empty()`, and **`approver_id != provenance.author_id`** (hard separation of duties).
  3. Re-encodes bundle with `status = "APPROVED"`, `approver_id`, `approved_at_ms`, and fresh `seal`.
- **`revoke_bundle(bundle_view, revoker_id, reason, sealer)`**:
  1. Verifies current `seal` and `payload_sha256` via `sealer`.
  2. Rejects empty `revoker_id` or already-`REVOKED` bundle.
  3. Re-encodes bundle with `status = "REVOKED"`, `revoked_by`, `revoke_reason`, and fresh `seal`.
- **`unpack_verified_bundle(bundle_view, expected_profile, expected_schema, sealer, UnpackOptions)`**:
  - Fail-closed gate enforcing:
    1. `version == 1` and all required fields well-typed.
    2. `sealer.is_keyed()` when `opts.require_keyed_seal == true` (default `true`!).
    3. `seal` verification passes AND `sha256(payload_lite3) == payload_sha256` AND `bundle_id` matches recomputed ID.
    4. `lifecycle.status == "APPROVED"` (unless `opts.allow_verified_only == true` for dry-run inspection). Never accepts `PROPOSED` or `REVOKED`.
    5. `profile == expected_profile` and `schema_fingerprint == expected_schema.fingerprint()`.
    6. `exec_limits` does not exceed `opts.max_allowed_limits` (every bound checked component-wise).
  - Returns `VerifiedBundleView` containing parsed metadata, `exec_limits`, and zero-copy `std::span<const uint8_t> payload_bytes`.

### 5.4 Standalone `dendron-synth` CLI & MCP Stdio Server
Shipped directly in `project_dendron` (zero runtime dependencies):
- **Sealing Configuration**:
  - **Keyed mode (recommended)**: reads HMAC-SHA256 secret from `DENDRON_SYNTH_HMAC_KEY` env var or `--key-file <path>` (optional `--key-id <id>`), emitting `"keyed": true` in all responses and requiring keyed seals on `inspect` / `dry-run` / `approve` / `revoke`.
  - **Explicit local unkeyed mode (`--allow-unkeyed`)**: falls back to `Sha256IntegritySealer` for local/ephemeral agent workflows without key setup; sets `"keyed": false` in every response so agents and operators can never mistake an unkeyed test bundle for a production-signed bundle. Without either a key or `--allow-unkeyed`, `verify`/`approve`/`revoke`/`dry-run` fail closed with an actionable configuration error.
- **CLI Subcommands**:
  - `dendron-synth profiles` → JSON list of registered profiles, trust tiers, and Z3 availability.
  - `dendron-synth schema --profile <name> [--format json-schema|manifest] [--strict] [--max-depth N]` → emits grammar JSON to stdout.
  - `dendron-synth verify --profile <name> --author <id> [--input file.json|-] [--tests vectors.json] [--invariants inv.json] [--out bundle.l3b]` → runs full pipeline, writes JSON summary (including `diagnostics[]`, `dry_run[]`, `certificate`, `bundle_id`, `candidate_sha256`, `keyed`, `status`, `bundle_base64`) and optional binary `.l3b` file; exits `0` on verified/approved, `2` on repairable validation/Z3 failure, `1` on usage/IO error.
  - `dendron-synth approve --bundle in.l3b --approver <id> --out out.l3b`
  - `dendron-synth revoke --bundle in.l3b --revoker <id> --reason <msg> --out out.l3b`
  - `dendron-synth inspect --bundle in.l3b` → verifies seal and prints full bundle metadata + decoded JSON payload.
  - `dendron-synth dry-run --bundle in.l3b --input record.json [--ctx ctx.json]` → verifies bundle (`allow_verified_only = true`, so independent verifiers can dry-run `VERIFIED` `StateMutating`/`Governance` bundles *before* approving them!) and runs under its pinned `ExecLimits`.
- **MCP-Compatible Stdio JSON-RPC 2.0 Mode (`dendron-synth --stdio [--allow-unkeyed | --key-file <path>]`)**:
  - Reads newline-delimited JSON-RPC 2.0 frames on stdin, writes responses to stdout (logs strictly to stderr).
  - Implements standard MCP lifecycle (`initialize`, `notifications/initialized`, `ping`), resources (`resources/list`, `resources/templates/list`, `resources/read` for `dendron://profiles`, `dendron://schema/{profile}`, `dendron://manifest/{profile}`), and tools (`tools/list`, `tools/call`):
    - `dendron_list_profiles`
    - `dendron_get_schema`
    - `dendron_verify_and_package`
    - `dendron_dry_run_bundle` (accepts `VERIFIED` or `APPROVED` bundles so verifiers can test before approval)
    - `dendron_approve_bundle`
    - `dendron_revoke_bundle`
    - `dendron_inspect_bundle`
  - Any MCP-capable LLM harness can mount `dendron-synth --stdio` directly as a sub-millisecond local synthesis & verification server.

---

## 6. Ecosystem Consumer Integration

### 6.1 `l3kvg` Consumer Bridge (`include/L3KVG/SynthBridge.hpp`, `src/SynthBridge.cpp`)
- `l3kvg_engine` links `PUBLIC dendron_synth` (already built from sibling `project_dendron`).
- **`l3kvg::register_l3kvg_synth_profiles(dendron::synth::SynthesisRegistry&)`**:
  - `"l3kvg.predicate.v1"`: exact `ShardPushdown` read-only expression schema (`core.*` + `lite3.lens.{get,has,ctx_get,ctx_has}` + `lite3.active.prop` when bound to a target `ActiveType`; `PureReadOnly`, `auto_approve_verified = true`, `ExecLimits` matching shard pushdown bounds).
  - `"l3kvg.lens.v1"`: `lite3.lens@1` (`PureReadOnly`, `auto_approve_verified = true`).
  - `"l3kvg.active_type.v1"`: `lite3.active@1` `ActiveTypeSpec` (`StateMutating`, `auto_approve_verified = false`).
- **Fail-Closed Verified Ingestion APIs** (all strictly enforce `status == APPROVED` and `allow_verified_only = false`):
  - `l3kvg::compile_verified_predicate_bundle(bundle_view, sealer, opts, const dendron::ActiveType* active_type = nullptr)` → unpacks via `unpack_verified_bundle` (`expected_profile = "l3kvg.predicate.v1"`), enforces pinned `ExecLimits`, forwards optional `active_type` for `lite3.active.prop` inlining, and returns a 0-alloc `CompiledShardPredicate` ready for `Engine::pushdown_scan` / `pushdown_aggregate`.
  - `Engine::transform_blob_bundle(key, bundle_view, sealer, ctx_view, opts)` → unpacks `l3kvg.lens.v1` bundle and executes via existing `transform_blob` path (preserving bound-prefix active-object enforcement!).
  - `Engine::register_active_type_bundle(bundle_view, sealer, opts)` → unpacks `l3kvg.active_type.v1` bundle, compiles via `ActiveType::compile_lite3` against `Engine::active_type_registry()` for mixin resolution, and registers into `Engine::active_type_registry()` (preserving Direction #2 immutability & anti-hijack rules).

### 6.2 `project_lithos` Consumer Integration
- `lithos_core` links `PUBLIC dendron_synth` and (when `TARGET dendron_synth_z3` exists) `PUBLIC dendron_synth_z3` with `LITHOS_HAS_SYNTH_Z3=1`.
- **`LithosBlake3BundleSealer`** (`include/lithos/synth_profiles.hpp`, `src/synth_profiles.cpp`):
  - Implements `dendron::synth::IBundleSealer` using `blake3_hasher_init_keyed(key_32B)` (`algorithm = "blake3-keyed"`, `is_keyed() == true`, constant-time 32-byte digest comparison), derived from LithOS's existing `MetaStore` seal key with distinct domain label `"lithos.synth.bundle.key.v1"`.
- **Registered LithOS Profiles**:
  - `"lithos.pep.v2"`: `ArtifactKind::CustomEnvelope` over `lithos.pep@2` schema (`TrustTier::Governance`, `auto_approve_verified = false`, `require_exact_proof = true`). Envelope JSON format: `{name, version, description?, rules: [{id, op, phase, priority, ast}]}` where each rule's `ast` reuses the type-stratified `Stmt_Any` JSON Schema of `lithos.pep@2`. Wires `PepFormalVerifier` as `FormalVerifierHook` across all rules together (safety invariants, dead/shadowed/halt-unreachable detection, and live `BytecodeVM`-replayed counterexample witnesses!).
  - `"lithos.lens.v1"`: `lite3.lens@1` (`TrustTier::PureReadOnly`, `auto_approve_verified = true`), wiring `dendron_synth_z3` lens safety hook when Z3 is enabled.
  - `"lithos.active_type.v1"`: `lite3.active@1` `ActiveTypeSpec` (`TrustTier::StateMutating`, `auto_approve_verified = false`), passing the server's zone-scoped `ActiveTypeRegistry` for mixin resolution and wiring `make_active_type_z3_hook()` when Z3 is enabled.
- **HTTP Admin API (`src/http_routes_synth.cpp`) & `lithos-cli synth`**:
  - `GET /admin/synth/profiles`: returns registered LithOS synthesis profiles, trust tiers, and Z3 capability status.
  - `GET /admin/synth/schema/:profile`: query params `format=json-schema|manifest`, `strict=0|1`, `max_depth=N`, optional `active_type=<name@ver>&zone=<z>` (constrains field/property enums to that zone-visible `ActiveType`!); returns cached grammar JSON.
  - `POST /admin/synth/verify`: JSON body `{profile, payload, author_id, zone?, active_type?, parent_bundle_id?, tests?, invariants?, z3_timeout_ms?}`; executes `SynthesisPipeline` with `LithosBlake3BundleSealer` (resolving zone-scoped `ActiveTypeRegistry` for mixins); returns `200` on pass (`{ok: true, status, bundle_id, candidate_sha256, keyed: true, certificate, dry_run, bundle_base64}`) or `422` on repairable failure (`{ok: false, candidate_sha256, diagnostics, dry_run, certificate}`).
  - `POST /admin/synth/dry-run`: JSON body `{bundle_base64, input, new_state?, ctx?, op?, target_name?}`; verifies BLAKE3 seal (`allow_verified_only = true`, accepting `VERIFIED` or `APPROVED` bundles for pre-approval verification) and executes under pinned `ExecLimits`.
  - `POST /admin/synth/approve`: JSON body `{bundle_base64, approver_id}`; enforces `approver_id != author_id` (`403` on self-approval) and returns re-sealed `APPROVED` `bundle_base64`.
  - `POST /admin/synth/revoke`: JSON body `{bundle_base64, revoker_id, reason}`; returns re-sealed `REVOKED` `bundle_base64`.
  - `POST /admin/synth/ingest`: JSON body `{bundle_base64, zone?, name?, version?, bind_prefix?}`; runs `unpack_verified_bundle` with `LithosBlake3BundleSealer` (`require_keyed_seal = true`, `allow_verified_only = false`, `status == APPROVED` mandatory):
    - `lithos.lens.v1` → validates non-empty `name` and registers into `PepResponseLensRegistry` (identical path to `PUT /admin/lenses/:name`).
    - `lithos.active_type.v1` → enforces Direction #2's reserved-prefix guard (`49` system prefixes), zone isolation, and BLAKE3-sealed immutable `MetaStore` persistence (`active_type:{zone}:{name}:{version}`).
    - `lithos.pep.v2` → persists the verified multi-rule bundle as a `DRAFT` `PolicySet` in LithOS's `PolicySet` store (ready for operator activation via existing `POST /admin/policy-sets/:id/activate` with `--monotonic`/`--strict` gates).
  - `lithos-cli synth {profiles|schema|verify|dry-run|approve|revoke|ingest}` commands wired in `cli_client.hpp/.cpp` and `cli_main.cpp`.

---

## 7. Security & Failure-Mode Matrix

| Threat / Failure Mode | Defense |
|---|---|
| Agent hallucinates unknown op, wrong arg type, or missing attr | Type-stratified draft-2020-12 JSON Schema blocks at decode time; `RepairDiagnostic` returns exact `json_path`, `expected`/`actual`, and top-5 edit-distance candidates. |
| Agent produces infinite loop, deep recursion, or memory-bomb output | `ValidationLimits` (node/depth/byte caps) + pinned `BundleExecLimits` (`max_steps`, `max_loop_iterations`, `max_depth`, `max_output_bytes`) enforced in both dry-run and consumer execution. |
| Agent crafts a plausible-looking AST that violates a security invariant | Optional Z3 `FormalVerifierHook` (`ActiveTypeVerifier`, `PepFormalVerifier`, predicate/lens invariants) returns `Counterexample` + concrete JSON witness; `require_exact_proof` fails closed on `Unknown`. |
| Agent self-approves a mutating `ActiveType` or PEP policy | `TrustTier::StateMutating`/`Governance` cannot set `auto_approve_verified`; `approve_bundle` rejects `approver_id == author_id` fail-closed. |
| Caller tampers with bundle `status`, `exec_limits`, or `payload_lite3` | Domain-separated `seal` covers all fields + `payload_sha256`; `unpack_verified_bundle` rejects tampered, revoked, unapproved, or unkeyed seals fail-closed. |
| Bundle from one profile or schema replayed into another consumer | `unpack_verified_bundle` enforces exact `profile`, `schema_fingerprint`, and `exec_limits <= consumer_max_limits`. |
| Malicious ActiveType bundle attempts to hijack system keys in LithOS | `POST /admin/synth/ingest` reuses Direction #2's 49-prefix `kReservedPrefixes` guard, bidirectional prefix shadowing check, and zone isolation. |

---

## 8. Verification Plan

1. **`project_dendron`**:
   - **`test_synth`**:
     - Built-in profile registration + invalid profile rejection (e.g., `auto_approve_verified` on `StateMutating`).
     - Type-stratified JSON Schema export for `dendron.predicate.v1` (including `ctx_get`/`ctx_has` and optional `target_active_type` field/property enums), `dendron.lens.v1`, `dendron.active_type.v1`, and a `CustomEnvelope` profile (strict mode, recursive `$ref` vs. `max_inline_depth` acyclic unrolling, schema cache hit, `allow_omit_fingerprint`).
     - Repair diagnostics: unknown op typo (`core.cmp.equals` → `core.cmp.eq`), disallowed op in pure predicate (`lite3.lens.set`), wrong child type, missing attr, invalid enum, exact `json_path`, deterministic `candidate_sha256` on both success and failure.
     - Sandboxed dry-run: passing vectors, mismatching expectation diagnostics, `StepLimitExceeded` / `LoopLimitExceeded` / `OutputLimitExceeded` traps, and pre-approval `VERIFIED`-bundle dry-run.
     - Built-in SHA-256 NIST test vectors + `HmacSha256Sealer` tamper tests (mutating `status`, `exec_limits`, `approver_id`, or `payload_lite3` fails `unpack_verified_bundle`).
     - Trust lifecycle: `PureReadOnly` auto-approve, `StateMutating` stops at `VERIFIED`, self-approval rejected, independent approval succeeds, revocation blocks unpack, mixin resolution via `ActiveTypeRegistry*`.
     - `dendron-synth` CLI subcommands (`profiles`, `schema`, `verify`, `approve`, `revoke`, `inspect`, `dry-run` in both keyed and `--allow-unkeyed` modes) and `--stdio` MCP JSON-RPC 2.0 end-to-end session (`initialize`, `tools/list`, `resources/read`, `tools/call`).
   - **`test_synth_z3`**:
     - `ActiveType` satisfiable + invariant-preserving method (`Proven`), buggy method (`Counterexample` with concrete JSON witness), unsatisfiable invariant (`Counterexample`/fail), migration soundness.
     - Predicate/lens safety invariant (`Proven` when SSN dropped/masked; `Counterexample` with concrete failing record when SSN leaked).
     - `Unknown` fails closed when `require_exact_proof == true`.
2. **`l3kvg`**:
   - **`test_synth_bridge`**: end-to-end synthesis → verified bundle → `compile_verified_predicate_bundle` (both plain fields + `ctx_get` and bound `ActiveType` computed properties) running parallel `Engine::pushdown_scan` / `pushdown_aggregate`, `Engine::transform_blob_bundle`, `Engine::register_active_type_bundle` (with mixin inheritance), plus rejection of tampered, revoked, unapproved, wrong-profile, and over-budget bundles.
3. **`project_lithos`**:
   - **`test_lithos_synth`**: `LithosBlake3BundleSealer` tamper tests, `GET /admin/synth/profiles` & `/admin/synth/schema/:profile` (including `?active_type=...&zone=...` enum narrowing), `POST /admin/synth/verify` (multi-rule `lithos.pep.v2` `CustomEnvelope` with Z3 counterexample witness + repair → pass; lens; ActiveType with mixin resolution), `POST /admin/synth/dry-run` on `VERIFIED` bundles pre-approval, `POST /admin/synth/approve` (rejects self-approval `403`, accepts distinct approver `200`), `POST /admin/synth/revoke`, `POST /admin/synth/ingest` (rejects unapproved/revoked/tampered/reserved-prefix; publishes approved lens into `PepResponseLensRegistry`, approved ActiveType into BLAKE3-sealed `MetaStore` with zone isolation, and approved `lithos.pep.v2` as a `DRAFT` `PolicySet` ready for activation).
4. **Cross-Ecosystem Regression Check**:
   - Run full `ctest` in `project_dendron`, existing `l3kvg` test suites, existing `project_lithos` test suites, and `project_insight` `[smt],[lens]` tests.
