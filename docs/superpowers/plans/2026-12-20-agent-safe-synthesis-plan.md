# Direction #5: Agent-Safe Executable Synthesis (`dendron_synth`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the standalone `dendron_synth` + optional `dendron_synth_z3` synthesis plane and `dendron-synth` CLI/MCP stdio server in `project_dendron`, and wire fail-closed `ExecutableBundle` consumers in `l3kvg` and `project_lithos`.

**Architecture:** `project_dendron` owns the complete synthesis contract (dialect-agnostic `SynthesisProfile`/`SynthesisRegistry`, type-stratified draft-2020-12 JSON Schema export, edit-distance `RepairDiagnostic`s, 5-stage `SynthesisPipeline` with sandboxed dry-run & optional Z3 formal proofs, pure-C++20 SHA-256/HMAC-SHA256 + pluggable `IBundleSealer`, canonical Lite3 `ExecutableBundle` v1 with separation-of-duties lifecycle, and a zero-dependency `dendron-synth` CLI / MCP JSON-RPC 2.0 `--stdio` server). `l3kvg` and `project_lithos` consume sealed, verified `ExecutableBundle`s through a single fail-closed `unpack_verified_bundle` gate without introducing any coupling to `agentic_blackboard`.

**Architecture Diagram:**

```mermaid
flowchart TB
    HARNESS["Any LLM / Agent Harness (MCP, CLI, HTTP)"]

    subgraph Dendron["project_dendron"]
        REG["SynthesisRegistry & Profiles<br/>(AstModule | ActiveTypeSpec | CustomEnvelope)"]
        JS["export_json_schema()<br/>(Type-Stratified draft-2020-12 + Cache)"]
        REP["RepairDiagnostic Engine<br/>(JSON Path + Top-5 Ranked Candidates)"]
        PIPE["SynthesisPipeline (5 Stages)<br/>Decode → Validate → Compile → DryRun → Proof"]
        Z3["dendron_synth_z3 (Optional Z3 4.8.12)<br/>ActiveType + Predicate/Lens Invariants"]
        BND["ExecutableBundle v1 (Lite3)<br/>SHA-256 + IBundleSealer + Lifecycle"]
        CLI["dendron-synth CLI / --stdio MCP Server"]
        REG --> JS
        REG --> PIPE
        REP --> PIPE
        Z3 --> PIPE
        PIPE --> BND
        BND --> CLI
    end

    subgraph L3KVG["l3kvg (SynthBridge)"]
        L3U["compile_verified_predicate_bundle<br/>transform_blob_bundle<br/>register_active_type_bundle"]
    end

    subgraph Lithos["project_lithos"]
        LTH["LithosBlake3BundleSealer<br/>lithos.{pep.v2,lens.v1,active_type.v1}<br/>/admin/synth/* + lithos-cli synth"]
    end

    HARNESS <--> CLI
    HARNESS <--> LTH
    BND --> L3U
    BND --> LTH
```

**Tech Stack:** C++20, CMake 3.20+, `lite3-cpp`, `project_dendron` (`dendron_core`, `dendron_dialects`, `dendron_codec_lite3`, `dendron_lens_lite3`, `dendron_active_lite3`, optional `dendron_smt_z3` / `dendron_active_z3` with Z3 4.8.12), `l3kvg`, `project_lithos` (`blake3`, `cpp-httplib`, `MetaStore`, `PepFormalVerifier`).

## Global Constraints

- **Spec Reference:** [2026-12-20-agent-safe-synthesis-design.md](file:///home/darkfell/dev/project_dendron/docs/superpowers/specs/2026-12-20-agent-safe-synthesis-design.md) (`project_dendron` `main` @ `f7d6fd2`).
- **Zero Extra Dependencies in `dendron_synth`:** Links only `PUBLIC dendron_active_lite3`; pure-C++20 SHA-256 & HMAC-SHA256; compiled with `-fno-rtti -Wall -Wextra`.
- **Z3 4.8.12 API Safety (`dendron_synth_z3`):** Never call `z3::expr::is_string()` — always use `Z3_is_string_sort(e.ctx(), e.get_sort())`; `z3::prefixof(prefix, str)` argument order; omit `-fno-exceptions` while keeping `-fno-rtti -Wall -Wextra`.
- **Fail-Closed Security Everywhere:** `unpack_verified_bundle` defaults `require_keyed_seal = true` and `allow_verified_only = false`; `approve_bundle` strictly rejects `approver_id == provenance.author_id`; `REVOKED`, tampered, wrong-profile, wrong-fingerprint, or over-budget bundles always fail closed.
- **Protect Pre-Existing Uncommitted Work in `project_lithos`:** Never run `git add -A` or `git checkout` on `project_lithos`. Selectively stage ONLY our Direction #5 files/hunks (leaving pre-existing user changes to `policy_catalog.*`, `http_routes_policy.cpp`, `http_ui.cpp`, `metastore.*` `list_pids`, etc. untouched).
- **Do Not Touch `agentic_blackboard`:** Intentionally deferred until its approved CAS → LithOS backend replacement lands.

---

### Task 1: `dendron_synth` Public Header, Pure-C++20 SHA-256 / HMAC-SHA256 & `SynthesisRegistry`

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/synth.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/synth/sha256.cpp`
- Create: `/home/darkfell/dev/project_dendron/src/synth/registry.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt`
- Test: `/home/darkfell/dev/project_dendron/tests/test_synth.cpp`

**Interfaces:**
- Consumes: `dendron/active_lite3.hpp`, `dendron/codec_lite3.hpp`, `dendron/lens_lite3.hpp`, `dendron/validator.hpp`, `dendron/engine.hpp`.
- Produces (`namespace dendron::synth`):
  - `std::array<uint8_t, 32> sha256_bytes(std::span<const uint8_t>) noexcept`
  - `std::string sha256_hex(std::span<const uint8_t>)`, `std::string hmac_sha256_hex(std::span<const uint8_t> key, std::span<const uint8_t> data)`
  - `bool constant_time_hex_equal(std::string_view a, std::string_view b) noexcept`
  - `IBundleSealer`, `Sha256IntegritySealer`, `HmacSha256Sealer`
  - `ArtifactKind`, `TrustTier`, `SynthStage`, `ProofCheckStatus`, `BundleStatus`, `BundleExecLimits`, `JsonSchemaOptions`, `RepairDiagnostic`, `DryRunResult`, `ProofCheckResult`, `VerificationCertificate`, `TestVector`, `SafetyInvariantSpec`, `SynthesisProfile`, `SynthesisRequest`, `SynthesisResult`, `UnpackOptions`, `VerifiedBundleView`
  - `SynthesisRegistry` (`register_profile`, `find`, `list`, `export_json_schema`, `clear_schema_cache`)

- [ ] **Step 1: Write the failing test (`tests/test_synth.cpp`)**

Create `/home/darkfell/dev/project_dendron/tests/test_synth.cpp` testing NIST SHA-256 vectors (`""`, `"abc"`), RFC 4231 HMAC-SHA256 vector, `HmacSha256Sealer` sign/verify + wrong-key rejection, `Sha256IntegritySealer::is_keyed() == false`, and `SynthesisRegistry::register_profile` validation (valid registration, duplicate rejection, `auto_approve_verified` rejected on `StateMutating`/`Governance`, `CustomEnvelope` rejected without hooks, unknown op in `allowed_ops` rejected):

```cpp
#include "dendron/synth.hpp"
#include "dendron/lens_lite3.hpp"
#include "test_harness.hpp"

using namespace dendron;
using namespace dendron::synth;

TEST_CASE(sha256_and_hmac_nist_vectors) {
    CHECK_EQ(sha256_hex(std::span<const uint8_t>{}),
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::string abc = "abc";
    CHECK_EQ(sha256_hex(std::span<const uint8_t>(
                 reinterpret_cast<const uint8_t*>(abc.data()), abc.size())),
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
    const std::string key = "Jefe";
    const std::string msg = "what do ya want for nothing?";
    const std::string mac = hmac_sha256_hex(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(key.data()), key.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
    CHECK_EQ(mac, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    HmacSha256Sealer sealer("test-key-1", key);
    CHECK(sealer.is_keyed());
    CHECK_EQ(sealer.algorithm(), "hmac-sha256");
    const auto sig = sealer.seal(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
    CHECK(sealer.verify(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size()), "test-key-1", sig));
    CHECK(!sealer.verify(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size()), "wrong-id", sig));

    Sha256IntegritySealer unkeyed;
    CHECK(!unkeyed.is_keyed());
    CHECK_EQ(unkeyed.algorithm(), "sha256");
}

TEST_CASE(registry_profile_validation) {
    SynthesisRegistry reg;
    auto schema = default_lens_schema();

    SynthesisProfile bad_auto;
    bad_auto.name = "bad.auto";
    bad_auto.schema = schema;
    bad_auto.trust_tier = TrustTier::StateMutating;
    bad_auto.auto_approve_verified = true;
    CHECK(!reg.register_profile(bad_auto).ok());

    SynthesisProfile bad_custom;
    bad_custom.name = "bad.custom";
    bad_custom.artifact_kind = ArtifactKind::CustomEnvelope;
    bad_custom.schema = schema;
    CHECK(!reg.register_profile(bad_custom).ok());

    SynthesisProfile bad_op;
    bad_op.name = "bad.op";
    bad_op.schema = schema;
    bad_op.allowed_ops = {"nonexistent.op"};
    CHECK(!reg.register_profile(bad_op).ok());

    SynthesisProfile ok_prof;
    ok_prof.name = "ok.pred";
    ok_prof.schema = schema;
    ok_prof.allowed_root_categories = {NodeCategory::Expr};
    ok_prof.expected_root_type = kTypeBool;
    ok_prof.trust_tier = TrustTier::PureReadOnly;
    ok_prof.auto_approve_verified = true;
    CHECK(reg.register_profile(ok_prof).ok());
    CHECK(!reg.register_profile(ok_prof).ok()); // duplicate rejected
    CHECK(reg.find("ok.pred") != nullptr);
    CHECK_EQ(reg.list().size(), 1u);
}
```

- [ ] **Step 2: Wire `dendron_synth` and `test_synth` into `CMakeLists.txt` and verify build fails**

Add `dendron_synth` static library target (linking `PUBLIC dendron_active_lite3`, `-fno-rtti -Wall -Wextra`) and `test_synth` test executable in `/home/darkfell/dev/project_dendron/CMakeLists.txt`, then run:
`cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build && cmake --build /home/darkfell/dev/project_dendron/build --target test_synth`
Expected: FAIL (missing `dendron/synth.hpp` and source files).

- [ ] **Step 3: Implement `include/dendron/synth.hpp`, `src/synth/sha256.cpp`, and `src/synth/registry.cpp`**

Implement:
- Full public API declarations in `include/dendron/synth.hpp` matching Sections 3–5 of the spec (including `CustomSchemaBuilder`, `CustomEnvelopeCodec`, `DryRunEvaluator`, `FormalVerifierHook`, `SynthesisProfile`, `SynthesisRegistry`, `export_json_schema`, `enrich_diagnostics`, `SynthesisPipeline`, `approve_bundle`, `revoke_bundle`, `unpack_verified_bundle`, `register_builtin_profiles`, and base64 encode/decode utilities for CLI/HTTP transport).
- FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 + constant-time byte comparison + `Sha256IntegritySealer` + `HmacSha256Sealer` + RFC 4648 base64 helpers in `src/synth/sha256.cpp`.
- Thread-safe `SynthesisRegistry` (`std::shared_mutex`) with upfront profile validation and bounded LRU/evicting schema cache (max 128 entries keyed by `(profile_name, schema_fp, target_active_type_fp, opts)`) in `src/synth/registry.cpp` (stubbing `export_json_schema` temporarily or providing full cache lookup delegating to `export_json_schema`).

- [ ] **Step 4: Run `test_synth` to verify Task 1 passes**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_synth -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_synth --output-on-failure`
Expected: PASS (100% of Task 1 test cases pass, zero warnings).

- [ ] **Step 5: Commit Task 1**

```bash
git -C /home/darkfell/dev/project_dendron add include/dendron/synth.hpp src/synth/sha256.cpp src/synth/registry.cpp CMakeLists.txt tests/test_synth.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(synth): add dendron_synth API, pure-C++20 SHA-256/HMAC sealer, and SynthesisRegistry"
```

---

### Task 2: Type-Stratified Draft-2020-12 JSON Schema Exporter

**Files:**
- Create: `/home/darkfell/dev/project_dendron/src/synth/json_schema.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `src/synth/json_schema.cpp` to `dendron_synth`)
- Modify: `/home/darkfell/dev/project_dendron/tests/test_synth.cpp`

**Interfaces:**
- Consumes: `SynthesisProfile`, `SynthesisRegistry`, `Schema`, `OpDef`, `ActiveType` (`fields()`, `properties()`), `lite3cpp::Buffer` / `lite3_json`.
- Produces:
  - `std::vector<const OpDef*> effective_ops(const SynthesisProfile& profile, const ActiveType* target_active_type = nullptr)`
  - `Result<std::string> export_json_schema(const SynthesisProfile& profile, JsonSchemaOptions opts = {})`
  - `Result<std::string> SynthesisRegistry::export_json_schema(std::string_view profile_name, JsonSchemaOptions opts = {})` (cached)

- [ ] **Step 1: Write failing JSON Schema tests in `tests/test_synth.cpp`**

Add tests covering:
1. `AstModule` pure predicate profile: parses back cleanly via `lite3cpp::lite3_json::from_json`, contains `"$schema": "https://json-schema.org/draft/2020-12/schema"`, `"$defs"` with type-stratified buckets (`Expr_Bool`, `Expr_Int64`, `Expr_String`, `Expr_Any`), excludes denied ops (`lite3.lens.set`, `core.control.for_each`), includes `lite3.lens.ctx_get`/`ctx_has`, sets `additionalProperties: false` in `strict_mode`, and omits `schema_fingerprint` from top-level `required` when `allow_omit_fingerprint = true` (and includes it when `false`).
2. `max_inline_depth = 2`: verifies emitted schema has zero recursive self-`$ref` cycles and depth-2 buckets only allow leaf ops.
3. `target_active_type != nullptr`: verifies `lite3.lens.get` `"field"` attr carries an exact `"enum"` of the ActiveType's field paths and `lite3.active.prop` `"name"` attr carries an exact `"enum"` of the ActiveType's computed property names.
4. `ArtifactKind::ActiveTypeSpec`: verifies emitted schema defines `name`, `version`, `mixins`, `fields`, `invariants` (referencing `Expr_Bool`), `properties`, `transition_guards`, `methods` (referencing `Stmt_Any`), and `migrations`.
5. `ArtifactKind::CustomEnvelope`: verifies `custom_schema_builder` receives the pre-generated stratified `$defs` and composes them cleanly, and verifies `SynthesisRegistry::export_json_schema` caches repeated calls identically.

- [ ] **Step 2: Run `test_synth` to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_synth -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_synth --output-on-failure`
Expected: FAIL.

- [ ] **Step 3: Implement `src/synth/json_schema.cpp`**

Implement deterministic JSON Schema draft-2020-12 generation (building directly into a clean JSON string writer or `lite3cpp::Buffer` → `to_json_string`—preferring a dedicated deterministic JSON writer so object key order is canonical and exact `"$schema"` / `"$defs"` / `"$ref"` strings have zero Lite3 B-tree overhead):
- `effective_ops(profile, target_active_type)` respecting `allowed_ops`, `denied_ops`, and gating `lite3.active.prop` when `target_active_type == nullptr` unless explicitly in `allowed_ops` (for `ActiveTypeSpec`).
- Type-stratified bucket builder (`Expr_Bool`, `Expr_Int64`, `Expr_Float64`, `Expr_String`, `Expr_Bytes`, `Expr_List`, `Expr_Map`, `Expr_Any`, `Stmt_Any`) using `type_compatible(op.return_type, expected_type)` (including `kTypeAny` ops in typed expr buckets).
- Depth-unrolled DAG emission when `opts.max_inline_depth > 0`: generates `$defs/d<k>_<bucket>` up to `d == max_inline_depth` where only zero-child leaf ops are emitted.
- `target_active_type` attr narrowing for `lite3.lens.get`/`has` (`field` enum) and `lite3.active.prop` (`name` enum).
- Top-level schemas for `AstModule`, `ActiveTypeSpec`, and `CustomEnvelope` (passing the serialized stratified `$defs` JSON object to `profile.custom_schema_builder`).

- [ ] **Step 4: Build and run `test_synth`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_synth -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_synth --output-on-failure`
Expected: PASS.

- [ ] **Step 5: Commit Task 2**

```bash
git -C /home/darkfell/dev/project_dendron add src/synth/json_schema.cpp CMakeLists.txt tests/test_synth.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(synth): add type-stratified draft-2020-12 JSON Schema exporter with depth unrolling and ActiveType enum narrowing"
```

---

### Task 3: Structured `RepairDiagnostic` Engine & Edit-Distance Candidate Ranking

**Files:**
- Create: `/home/darkfell/dev/project_dendron/src/synth/repair.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `src/synth/repair.cpp`)
- Modify: `/home/darkfell/dev/project_dendron/tests/test_synth.cpp`

**Interfaces:**
- Consumes: `Diagnostic`, `ErrorCode`, `SynthesisProfile`, `Schema`, `OpDef`, `ActiveType`.
- Produces:
  - `std::vector<std::string> rank_candidates(std::string_view query, std::span<const std::string_view> vocabulary, size_t max_k = 5)`
  - `std::vector<RepairDiagnostic> enrich_diagnostics(SynthStage stage, const std::vector<Diagnostic>& diags, const SynthesisProfile& profile, const ActiveType* target_active_type = nullptr)`
  - `std::string repair_diagnostics_to_json(const std::vector<RepairDiagnostic>& diags)`

- [ ] **Step 1: Write failing repair diagnostic tests in `tests/test_synth.cpp`**

Add tests verifying:
1. Bounded Levenshtein `rank_candidates`: `"core.cmp.equals"` ranks `"core.cmp.eq"` #1; `"core.logc.and"` ranks `"core.logic.and"` #1; completely unrelated gibberish returns bounded top-K without crashing.
2. `enrich_diagnostics`:
   - `ErrorCode::UnknownOp` with `"Unknown op 'core.cmp.equals'"` → populates `json_path`, `actual = "core.cmp.equals"`, and `candidates` starting with `"core.cmp.eq"`.
   - `ErrorCode::UnknownAttr` / `ErrorCode::MissingRequiredAttr` / `ErrorCode::EnumConstraintViolation` → populates exact valid attr names / allowed enum values from the offending `OpDef`.
   - `ErrorCode::TypeMismatch` → extracts expected vs. actual type and suggests up to 5 profile-allowed ops returning the expected type.
   - `repair_diagnostics_to_json` emits valid JSON parseable by `lite3_json::from_json`.

- [ ] **Step 2: Run `test_synth` to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_synth -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_synth --output-on-failure`
Expected: FAIL.

- [ ] **Step 3: Implement `src/synth/repair.cpp`**

Implement:
- Allocation-light two-row Levenshtein edit distance (with substring/prefix bonus and deterministic lexicographic tie-breaking).
- `error_code_name(ErrorCode)` and `synth_stage_name(SynthStage)` stable string mappings.
- `enrich_diagnostics(...)` inspecting `Diagnostic::code`, `Diagnostic::span.path` (normalized to `$.<path>` JSONPath), and `Diagnostic::message` to extract offending op/attr/slot/type tokens and attach ranked `candidates` strictly filtered to `effective_ops(profile, target_active_type)` (never suggesting a denied op!).
- Deterministic JSON escaping & serialization (`repair_diagnostics_to_json`).

- [ ] **Step 4: Build and run `test_synth`**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_synth -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_synth --output-on-failure`
Expected: PASS.

- [ ] **Step 5: Commit Task 3**

```bash
git -C /home/darkfell/dev/project_dendron add src/synth/repair.cpp CMakeLists.txt tests/test_synth.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(synth): add structured RepairDiagnostic engine with bounded edit-distance candidate ranking"
```

---

### Task 4: Canonical Lite3 `ExecutableBundle`, Trust Lifecycle, `SynthesisPipeline` & Built-In Profiles

**Files:**
- Create: `/home/darkfell/dev/project_dendron/src/synth/bundle.cpp`
- Create: `/home/darkfell/dev/project_dendron/src/synth/pipeline.cpp`
- Create: `/home/darkfell/dev/project_dendron/src/synth/builtin_profiles.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt`
- Modify: `/home/darkfell/dev/project_dendron/tests/test_synth.cpp`

**Interfaces:**
- Consumes: `sha256.cpp`, `json_schema.cpp`, `repair.cpp`, `ActiveType`, `ActiveTypeRegistry`, `CompiledLens`, `BytecodeVM`, `PassManager`, `Validator`.
- Produces:
  - `Result<lite3cpp::Buffer> encode_executable_bundle(...)`
  - `Result<lite3cpp::Buffer> approve_bundle(lite3cpp::BufferView bundle_view, std::string_view approver_id, const IBundleSealer& sealer, int64_t approved_at_ms = 0, bool allow_unkeyed = false)`
  - `Result<lite3cpp::Buffer> revoke_bundle(lite3cpp::BufferView bundle_view, std::string_view revoker_id, std::string_view reason, const IBundleSealer& sealer, bool allow_unkeyed = false)`
  - `Result<VerifiedBundleView> unpack_verified_bundle(lite3cpp::BufferView bundle_view, std::string_view expected_profile, uint64_t expected_schema_fp, const IBundleSealer& sealer, UnpackOptions opts = {})`
  - `Result<VerifiedBundleView> inspect_bundle(lite3cpp::BufferView bundle_view, const IBundleSealer& sealer, bool require_keyed_seal = true)`
  - `SynthesisPipeline` (`verify_and_package`, `dry_run_bundle`)
  - `void register_builtin_profiles(SynthesisRegistry& reg)` (`dendron.predicate.v1`, `dendron.lens.v1`, `dendron.active_type.v1`)

- [ ] **Step 1: Write comprehensive failing tests in `tests/test_synth.cpp`**

Add tests covering:
1. **`dendron.predicate.v1` end-to-end**:
   - Synthesizes a valid `lite3.lens.get` + `lite3.lens.ctx_get` predicate **omitting `schema_fingerprint`**, passes dry-run `TestVector`s, auto-promotes to `APPROVED` (`approver_id == "auto:verified"`), unpacks via `unpack_verified_bundle` with `HmacSha256Sealer`, and executes correctly.
   - Synthesizes a predicate using `lite3.active.prop` bound to a `target_active_type` — passes when property exists, emits `RepairDiagnostic` with ranked property candidate on typo!
   - Rejects disallowed mutating op (`lite3.lens.set`) with `SynthStage::ProfilePolicy` diagnostic.
   - Rejects infinite/over-budget loop or `StepLimitExceeded` in dry-run with `SynthStage::DryRun` diagnostic, still returning deterministic `candidate_sha256`.
2. **`dendron.lens.v1` end-to-end**:
   - Synthesizes a redaction lens (`copy` + `drop("ssn")` / `mask`), dry-runs against sample JSON with `expected_json` verification (tests both pass and mismatch diff diagnostic), enforces `max_output_bytes` ceiling.
3. **`dendron.active_type.v1` end-to-end**:
   - Synthesizes an `ActiveType` inheriting a mixin from an `ActiveTypeRegistry*`, dry-runs `validate`, `property`, `transition`, and `method` vectors, stops at `VERIFIED` (`StateMutating`).
   - Self-approval (`approver_id == author_id`) FAILS closed.
   - Independent approval (`approver_id != author_id`) transitions `VERIFIED -> APPROVED` and re-seals.
   - Pre-approval dry-run (`dry_run_bundle`) succeeds on `VERIFIED` bundle; `unpack_verified_bundle` (default `allow_verified_only = false`) rejects `VERIFIED` and accepts `APPROVED`.
   - `revoke_bundle` transitions to `REVOKED` and causes both `unpack_verified_bundle` and `dry_run_bundle` to fail closed.
4. **Tamper & Replay Resistance**:
   - Flipping `lifecycle.status` from `VERIFIED` to `APPROVED`, raising `exec_limits.max_steps`, modifying a byte of `payload_lite3`, using wrong `HmacSha256Sealer` key, passing unkeyed bundle when `require_keyed_seal = true`, wrong `expected_profile`, wrong `expected_schema_fp`, or `exec_limits > max_allowed_limits` ALL fail closed!
5. **`CustomEnvelope` end-to-end**:
   - Registers a test multi-rule `CustomEnvelope` profile and verifies encode, seal, approve, unpack, and structured JSON path repair diagnostics.

- [ ] **Step 2: Run `test_synth` to verify failure**

Run: `cmake --build /home/darkfell/dev/project_dendron/build --target test_synth -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build -R test_synth --output-on-failure`
Expected: FAIL.

- [ ] **Step 3: Implement `src/synth/bundle.cpp`, `src/synth/pipeline.cpp`, and `src/synth/builtin_profiles.cpp`**

Implement:
- `src/synth/bundle.cpp`:
  - Deterministic length-prefixed canonical seal preimage builder (`"dendron.synth.bundle.v1\0"` + all non-`seal` fields in fixed order) and `bundle_id` builder (`"dendron.synth.id.v1\0"` + `profile` + `schema_fp` + `payload_sha256`).
  - Lite3 v1 bundle encoder/decoder with strict field type checking and bounded array reserves (never trusting untrusted counts).
  - `approve_bundle`, `revoke_bundle`, `unpack_verified_bundle`, and `inspect_bundle` enforcing every security invariant fail-closed.
- `src/synth/pipeline.cpp`:
  - 5-stage `SynthesisPipeline::verify_and_package`:
    - Stage 0: compute `candidate_sha256`.
    - Stage 1: enforce `max_input_bytes`, non-empty `author_id`, profile lookup, JSON/Lite3 decode with optional `schema_fingerprint`/`dialects` stamping (when omitted and allowed; exact check when present), op allow/deny walk, root count/category check, and `ActiveType` property existence check when `target_active_type != nullptr`.
    - Stage 2: 3-tier `Validator` + `domain_validator` + root type check + `enrich_diagnostics`.
    - Stage 3: `PassManager` (`ConstantFold`, `NormalizeInSets`, `BindLocals`, `CSE`, plus `inline_active_properties` when bound) → `BytecodeVM` compilation (checking `max_bytecode_ops`) → canonical `payload_lite3`.
    - Stage 4: sandboxed `TestVector` dry-run via `profile.dry_run_evaluator` enforcing `BundleExecLimits` (`vm_limits`, `max_output_bytes`).
    - Stage 5: optional `profile.formal_verifier` → `VerificationCertificate` (`Counterexample` always fails; `Unknown` fails iff `profile.require_exact_proof`).
    - Stage 6: initial status (`APPROVED` iff `PureReadOnly && auto_approve_verified`; else `VERIFIED`) + `IBundleSealer` seal.
  - `SynthesisPipeline::dry_run_bundle`: calls `unpack_verified_bundle` with `allow_verified_only = true` (rejecting `PROPOSED`/`REVOKED`/tampered) and runs `profile.dry_run_evaluator` under the bundle's pinned `exec_limits`.
- `src/synth/builtin_profiles.cpp`:
  - `dendron.predicate.v1` (with `lite3.lens.{get,has,ctx_get,ctx_has}` + conditional `lite3.active.prop`, built-in `DryRunEvaluator` supporting `target_active_type`).
  - `dendron.lens.v1` (with `CompiledLens` `DryRunEvaluator` + `max_output_bytes` enforcement).
  - `dendron.active_type.v1` (with `ActiveType` `validate`/`property`/`transition`/`method` `DryRunEvaluator`).

- [ ] **Step 4: Build and run `test_synth` + full `project_dendron` CTest**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`
Expected: ALL tests pass (zero regressions across existing 15 tests + new `test_synth`).

- [ ] **Step 5: Commit Task 4**

```bash
git -C /home/darkfell/dev/project_dendron add src/synth/bundle.cpp src/synth/pipeline.cpp src/synth/builtin_profiles.cpp CMakeLists.txt tests/test_synth.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(synth): implement ExecutableBundle v1, trust lifecycle, SynthesisPipeline, and built-in profiles"
```

---

### Task 5: Optional `dendron_synth_z3` Formal Proof Pack

**Files:**
- Create: `/home/darkfell/dev/project_dendron/include/dendron/synth_z3.hpp`
- Create: `/home/darkfell/dev/project_dendron/src/synth/synth_z3.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `dendron_synth_z3` & `test_synth_z3` guarded by `if(TARGET dendron_active_z3)`)
- Test: `/home/darkfell/dev/project_dendron/tests/test_synth_z3.cpp`

**Interfaces:**
- Consumes: `dendron/synth.hpp`, `dendron/active_z3.hpp`, `dendron/smt_z3.hpp`, `z3++.h`.
- Produces (`namespace dendron::synth`):
  - `FormalVerifierHook make_active_type_z3_hook()`
  - `FormalVerifierHook make_predicate_z3_hook(bool check_satisfiable = true)`
  - `FormalVerifierHook make_lens_z3_hook()`
  - `void attach_builtin_z3_verifiers(SynthesisRegistry& reg)` (attaches Z3 hooks to `dendron.predicate.v1`, `dendron.lens.v1`, and `dendron.active_type.v1`)

- [ ] **Step 1: Write failing Z3 synthesis proof tests (`tests/test_synth_z3.cpp`)**

Test:
1. `ActiveType` with valid invariant + preserving method → `VerificationCertificate` reports `satisfiable: Proven` and `method_preservation:<name>: Proven`; synthesis succeeds (`VERIFIED`).
2. `ActiveType` with buggy method that violates invariant → fails synthesis with `RepairDiagnostic(stage=FormalProof, code="Z3Counterexample")` containing non-empty parseable `witness_json` showing exact failing field values!
3. `ActiveType` with contradictory invariants (`x > 10 && x < 5`) → fails `satisfiable` check.
4. `dendron.lens.v1` with safety invariant *"output never contains `ssn`"* (`!out.has("ssn")`):
   - Lens that drops `"ssn"` → `Proven` (`APPROVED`).
   - Lens that forgets to drop `"ssn"` → `Counterexample` with concrete JSON witness input where `ssn` is present in output!
5. `dendron.predicate.v1` with dead contradictory predicate (`x > 5 && x < 2`) → fails non-degeneracy check; valid predicate with safety invariant *"never matches when `clearance < 3`"* → `Proven` when guarded, `Counterexample` with `clearance` witness when unguarded.
6. Unmodeled loop/op with `require_exact_proof = true` → returns `Unknown` and fails closed (`ProofUnknown`).

- [ ] **Step 2: Add `dendron_synth_z3` & `test_synth_z3` to `CMakeLists.txt` and verify build fails**

Run: `cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build && cmake --build /home/darkfell/dev/project_dendron/build --target test_synth_z3`
Expected: FAIL.

- [ ] **Step 3: Implement `include/dendron/synth_z3.hpp` and `src/synth/synth_z3.cpp`**

Implement (strictly Z3 4.8.12-safe: `Z3_is_string_sort`, `z3::prefixof(prefix, str)`, `z3::params::set("timeout", timeout_ms)`):
- `make_active_type_z3_hook()`: delegates to `ActiveTypeVerifier` for `check_satisfiable`, every method's `prove_method_preserves_invariants`, every migration (when prior version exists in `ActiveTypeRegistry*`), and caller `SafetyInvariantSpec`s; formats `ActiveCounterexample` assignments into canonical JSON `witness_json`.
- `make_predicate_z3_hook()` & `make_lens_z3_hook()`: symbolically executes `core.*` + `lite3.lens@1` (`get`, `has`, `ctx_get`, `ctx_has`, `set`, `copy`, `drop`, `mask`, `rename`, `if`/`ite`, `let`, `seq`) tracking `(value, present)` maps for input `in.*`, context `ctx.*`, and output `out.*`; verifies non-degeneracy and caller `SafetyInvariantSpec`s (`UNSAT(precondition && !property)`); extracts concrete JSON counterexample witnesses on `SAT`; downgrades any unmodeled op (e.g., `for_each_field` / `for_each`) to `Unknown` (never falsely `Proven`).
- `attach_builtin_z3_verifiers(SynthesisRegistry&)`.

- [ ] **Step 4: Build and run `test_synth_z3` + full `project_dendron` CTest**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`
Expected: PASS.

- [ ] **Step 5: Commit Task 5**

```bash
git -C /home/darkfell/dev/project_dendron add include/dendron/synth_z3.hpp src/synth/synth_z3.cpp CMakeLists.txt tests/test_synth_z3.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(synth_z3): add optional Z3 4.8.12 formal verification hooks for ActiveType, predicate, and lens synthesis"
```

---

### Task 6: Standalone `dendron-synth` CLI & MCP JSON-RPC 2.0 `--stdio` Server

**Files:**
- Create: `/home/darkfell/dev/project_dendron/src/synth/cli_main.cpp`
- Modify: `/home/darkfell/dev/project_dendron/CMakeLists.txt` (add `DENDRON_BUILD_CLI`, `dendron-synth`, and `test_synth_cli`)
- Test: `/home/darkfell/dev/project_dendron/tests/test_synth_cli.cpp`

**Interfaces:**
- Consumes: `dendron/synth.hpp`, optional `dendron/synth_z3.hpp` (`DENDRON_SYNTH_HAS_Z3=1`).
- Produces: standalone executable `dendron-synth`:
  - CLI subcommands: `profiles`, `schema`, `verify`, `approve`, `revoke`, `inspect`, `dry-run` (with `--key-file` / `DENDRON_SYNTH_HMAC_KEY` or explicit `--allow-unkeyed`).
  - MCP stdio JSON-RPC 2.0 mode (`dendron-synth --stdio`): `initialize`, `notifications/initialized`, `ping`, `resources/list`, `resources/templates/list`, `resources/read` (`dendron://profiles`, `dendron://schema/{profile}`, `dendron://manifest/{profile}`), `tools/list`, `tools/call` (`dendron_list_profiles`, `dendron_get_schema`, `dendron_verify_and_package`, `dendron_dry_run_bundle`, `dendron_approve_bundle`, `dendron_revoke_bundle`, `dendron_inspect_bundle`).

- [ ] **Step 1: Write failing CLI & MCP stdio integration test (`tests/test_synth_cli.cpp`)**

Test spawning the built `dendron-synth` executable (passing its path via compile definition `DENDRON_SYNTH_BIN`):
1. `dendron-synth profiles` → returns exit 0 + JSON listing `dendron.predicate.v1`, `dendron.lens.v1`, `dendron.active_type.v1`.
2. `dendron-synth schema --profile dendron.lens.v1 --strict` → valid JSON Schema draft-2020-12.
3. `dendron-synth verify` without key or `--allow-unkeyed` → fails closed (exit 1) with actionable error!
4. `dendron-synth verify` with `DENDRON_SYNTH_HMAC_KEY` on a broken AST → returns exit 2 + JSON `diagnostics[]` with ranked `candidates` + `candidate_sha256`; on a repaired AST → returns exit 0 + `bundle_base64` + writes `.l3b` file + `"keyed": true`.
5. `dendron-synth dry-run`, `approve` (rejecting self-approval, accepting distinct approver), `revoke`, and `inspect` roundtrip.
6. `dendron-synth --stdio --allow-unkeyed`: sends newline-delimited JSON-RPC 2.0 `initialize`, `resources/read` (`dendron://schema/dendron.predicate.v1`), `tools/list`, `tools/call` (`dendron_verify_and_package` → `dendron_dry_run_bundle` → `dendron_inspect_bundle`) over pipe and validates every JSON-RPC response (`"keyed": false` flagged explicitly in unkeyed mode).

- [ ] **Step 2: Add `dendron-synth` & `test_synth_cli` to `CMakeLists.txt` and verify build fails**

Run: `cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build && cmake --build /home/darkfell/dev/project_dendron/build --target test_synth_cli`
Expected: FAIL.

- [ ] **Step 3: Implement `src/synth/cli_main.cpp`**

Implement clean CLI argument parsing + sealer loader (`--key-file` / `DENDRON_SYNTH_HMAC_KEY` vs. explicit `--allow-unkeyed`), all 7 subcommands, and the persistent line-delimited JSON-RPC 2.0 `--stdio` MCP server loop (logging strictly to `stderr`, never polluting `stdout`, bounding max line size to 1 MiB).

- [ ] **Step 4: Build and run `test_synth_cli` + full `project_dendron` CTest**

Run: `cmake --build /home/darkfell/dev/project_dendron/build -j$(nproc) && ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`
Expected: ALL `project_dendron` tests pass.

- [ ] **Step 5: Commit Task 6**

```bash
git -C /home/darkfell/dev/project_dendron add src/synth/cli_main.cpp CMakeLists.txt tests/test_synth_cli.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(synth): add standalone dendron-synth CLI and MCP JSON-RPC 2.0 --stdio server"
```

---

### Task 7: `l3kvg` Consumer Integration (`SynthBridge`)

**Files:**
- Create: `/home/darkfell/dev/l3kvg/include/L3KVG/SynthBridge.hpp`
- Create: `/home/darkfell/dev/l3kvg/src/SynthBridge.cpp`
- Modify: `/home/darkfell/dev/l3kvg/include/L3KVG/Engine.hpp`
- Modify: `/home/darkfell/dev/l3kvg/src/Engine.cpp`
- Modify: `/home/darkfell/dev/l3kvg/CMakeLists.txt` (link `PUBLIC dendron_synth`, add `src/SynthBridge.cpp` & `test_synth_bridge`)
- Test: `/home/darkfell/dev/l3kvg/tests/test_synth_bridge.cpp`

**Interfaces:**
- Consumes: `dendron/synth.hpp`, `L3KVG/ShardPushdown.hpp`, `L3KVG/Engine.hpp`.
- Produces (`namespace l3kvg`):
  - `void register_l3kvg_synth_profiles(dendron::synth::SynthesisRegistry& reg)` (`l3kvg.predicate.v1`, `l3kvg.lens.v1`, `l3kvg.active_type.v1`)
  - `dendron::Result<std::shared_ptr<const CompiledShardPredicate>> compile_verified_predicate_bundle(lite3cpp::BufferView bundle_view, const dendron::synth::IBundleSealer& sealer, dendron::synth::UnpackOptions opts = {}, const dendron::ActiveType* active_type = nullptr)`
  - `Engine::transform_blob_bundle(...)`
  - `Engine::register_active_type_bundle(...)`

- [ ] **Step 1: Write failing integration test (`l3kvg/tests/test_synth_bridge.cpp`)**

Test:
1. Synthesize `l3kvg.predicate.v1` (with `lite3.lens.get` + `lite3.lens.ctx_get`) via `SynthesisPipeline` + `HmacSha256Sealer` → `compile_verified_predicate_bundle` → execute `Engine::pushdown_scan` and `Engine::pushdown_aggregate` over 500 records, asserting exact match counts.
2. Synthesize `l3kvg.predicate.v1` using `lite3.active.prop("is_high_value")` bound to a registered `ActiveType` → `compile_verified_predicate_bundle(..., active_type.get())` → `Engine::pushdown_scan` matches expected records.
3. Synthesize `l3kvg.lens.v1` → `Engine::transform_blob_bundle` transforms stored record cleanly (and respects bound-prefix active-object enforcement!).
4. Synthesize `l3kvg.active_type.v1` (inheriting a mixin already in `Engine::active_type_registry()`):
   - Unapproved `VERIFIED` bundle → `Engine::register_active_type_bundle` REJECTS fail-closed.
   - Approved (`approver_id != author_id`) → `Engine::register_active_type_bundle` succeeds and enables `Engine::put_active`.
   - Revoked, tampered, unkeyed, wrong-profile, and over-budget (`max_steps` exceeding `opts.max_allowed_limits`) bundles ALL rejected fail-closed!

- [ ] **Step 2: Wire `SynthBridge` into `l3kvg/CMakeLists.txt` and verify build fails**

Run: `cmake -S /home/darkfell/dev/l3kvg -B /home/darkfell/dev/l3kvg/build && cmake --build /home/darkfell/dev/l3kvg/build --target test_synth_bridge`
Expected: FAIL.

- [ ] **Step 3: Implement `SynthBridge.hpp/.cpp` and `Engine` bundle methods**

Implement:
- `register_l3kvg_synth_profiles` registering `"l3kvg.predicate.v1"`, `"l3kvg.lens.v1"`, and `"l3kvg.active_type.v1"`.
- `compile_verified_predicate_bundle` calling `unpack_verified_bundle` (`allow_verified_only = false`, `expected_profile = "l3kvg.predicate.v1"`), enforcing pinned `vm_limits`, and delegating to `CompiledShardPredicate::compile_lite3(..., active_type)`.
- `Engine::transform_blob_bundle` unpacking `"l3kvg.lens.v1"` (`allow_verified_only = false`) and delegating to `Engine::transform_blob` under the bundle's pinned `vm_limits`.
- `Engine::register_active_type_bundle` unpacking `"l3kvg.active_type.v1"` (`allow_verified_only = false`), compiling with `&active_type_registry()` for mixin resolution, and registering into `active_type_registry()` (preserving Direction #2 immutability & anti-hijack guarantees).

- [ ] **Step 4: Build and run `test_synth_bridge` + existing `l3kvg` suites**

Run: `cmake --build /home/darkfell/dev/l3kvg/build --target test_synth_bridge test_active_objects test_shard_pushdown test_dendron_lens test_l3kvg -j$(nproc) && /home/darkfell/dev/l3kvg/build/test_synth_bridge && /home/darkfell/dev/l3kvg/build/test_active_objects && /home/darkfell/dev/l3kvg/build/test_shard_pushdown && /home/darkfell/dev/l3kvg/build/test_dendron_lens`
Expected: ALL pass.

- [ ] **Step 5: Commit Task 7**

```bash
git -C /home/darkfell/dev/l3kvg add include/L3KVG/SynthBridge.hpp src/SynthBridge.cpp include/L3KVG/Engine.hpp src/Engine.cpp CMakeLists.txt tests/test_synth_bridge.cpp
git -C /home/darkfell/dev/l3kvg commit -m "feat(synth): add fail-closed SynthBridge verified ExecutableBundle ingestion for predicates, lenses, and ActiveTypes"
```

---

### Task 8: `project_lithos` Consumer Integration (`LithosBlake3BundleSealer`, `/admin/synth/*` API & `lithos-cli synth`)

> [!IMPORTANT]
> **Protect pre-existing uncommitted user work in `project_lithos`!** Check `git diff` carefully and selectively stage ONLY our Direction #5 files/hunks (`git add -p` on modified existing files like `CMakeLists.txt`).

**Files:**
- Create: `/home/darkfell/dev/project_lithos/include/lithos/synth_profiles.hpp`
- Create: `/home/darkfell/dev/project_lithos/src/synth_profiles.cpp`
- Create: `/home/darkfell/dev/project_lithos/src/http_routes_synth.cpp`
- Modify: `/home/darkfell/dev/project_lithos/include/lithos/http_server.hpp` (add `register_synth_routes()` + synth registry/sealer members)
- Modify: `/home/darkfell/dev/project_lithos/src/http_server.cpp` (call `register_synth_routes()` and initialize `LithosBlake3BundleSealer` & `SynthesisRegistry`)
- Modify: `/home/darkfell/dev/project_lithos/include/lithos/cli_client.hpp` & `/home/darkfell/dev/project_lithos/src/cli_client.cpp` & `/home/darkfell/dev/project_lithos/src/cli_main.cpp` (add `lithos-cli synth {profiles|schema|verify|dry-run|approve|revoke|ingest}`)
- Modify: `/home/darkfell/dev/project_lithos/CMakeLists.txt` (add `src/synth_profiles.cpp`, `src/http_routes_synth.cpp`, link `dendron_synth` + optional `dendron_synth_z3` with `LITHOS_HAS_SYNTH_Z3=1`, add `test_lithos_synth`)
- Test: `/home/darkfell/dev/project_lithos/tests/test_lithos_synth.cpp`

**Interfaces:**
- Consumes: `dendron/synth.hpp`, optional `dendron/synth_z3.hpp`, `lithos/pep_formal_verifier.hpp`, `lithos/pep_response_lens.hpp`, `lithos/active_types.hpp`, `lithos/metastore.hpp`, `blake3.h`.
- Produces:
  - `LithosBlake3BundleSealer : public dendron::synth::IBundleSealer` (`algorithm = "blake3-keyed"`, `blake3_hasher_init_keyed`)
  - `register_lithos_synth_profiles(dendron::synth::SynthesisRegistry&, ...)` (`lithos.pep.v2` `CustomEnvelope`, `lithos.lens.v1`, `lithos.active_type.v1`)
  - HTTP admin endpoints: `GET /admin/synth/profiles`, `GET /admin/synth/schema/:profile`, `POST /admin/synth/verify`, `POST /admin/synth/dry-run`, `POST /admin/synth/approve`, `POST /admin/synth/revoke`, `POST /admin/synth/ingest`
  - `lithos-cli synth {profiles|schema|verify|dry-run|approve|revoke|ingest}`

- [ ] **Step 1: Write failing integration test (`project_lithos/tests/test_lithos_synth.cpp`)**

Test against a live ephemeral `LithosHttpServer` (mirroring `test_lithos_active_types.cpp`):
1. `LithosBlake3BundleSealer` sign/verify + single-bit tamper rejection + wrong-key rejection.
2. `GET /admin/synth/profiles` lists `lithos.pep.v2`, `lithos.lens.v1`, `lithos.active_type.v1` with Z3 status.
3. `GET /admin/synth/schema/lithos.pep.v2` returns strict draft-2020-12 JSON Schema wrapping `{name, version, description, rules: [{id, op, phase, priority, ast}]}` with stratified `lithos.pep@2` `Stmt_Any`; `GET /admin/synth/schema/lithos.lens.v1?active_type=lithos.Branch@1&zone=z1` narrows field enums to `lithos.Branch@1` fields!
4. **PEP Synthesis + Z3 Counterexample + Repair + Approval + Ingest**:
   - `POST /admin/synth/verify` with a buggy `lithos.pep.v2` policy violating a safety invariant (e.g., low-assurance delete allowed) → returns `422` with `RepairDiagnostic(stage=FormalProof)` + concrete counterexample `witness_json` + `candidate_sha256`.
   - Agent repairs policy → `POST /admin/synth/verify` returns `200`, `status = "VERIFIED"`, `keyed = true`, BLAKE3-sealed `bundle_base64`.
   - `POST /admin/synth/ingest` on `VERIFIED` (not yet `APPROVED`) → returns `403` fail-closed.
   - `POST /admin/synth/approve` with `approver_id == author_id` → returns `403` (separation of duties!).
   - `POST /admin/synth/approve` with distinct `approver_id` → returns `200`, `status = "APPROVED"`.
   - `POST /admin/synth/ingest` with `APPROVED` bundle → returns `201` and persists `PolicySetRecord` in `MetaStore` (verified via `store.get_policy_set(...)`)!
5. **Lens & ActiveType Synthesis + Dry-Run + Revocation + Reserved-Prefix Guard**:
   - `lithos.lens.v1` auto-approves → `POST /admin/synth/ingest` registers into `PepResponseLensRegistry`.
   - `lithos.active_type.v1` stops at `VERIFIED` → `POST /admin/synth/dry-run` executes pre-approval → distinct `approver_id` approves → `POST /admin/synth/ingest` rejects reserved prefix (`"ref:"`) with `400`, succeeds on user prefix (`"lab:"`) with BLAKE3-sealed `MetaStore` persistence & zone isolation.
   - `POST /admin/synth/revoke` → `POST /admin/synth/ingest` rejects revoked bundle with `403`.

- [ ] **Step 2: Wire targets in `project_lithos/CMakeLists.txt` and verify build fails**

Run: `cmake -S /home/darkfell/dev/project_lithos -B /home/darkfell/dev/project_lithos/build && cmake --build /home/darkfell/dev/project_lithos/build --target test_lithos_synth`
Expected: FAIL.

- [ ] **Step 3: Implement `synth_profiles.hpp/.cpp`, `http_routes_synth.cpp`, `http_server` wiring, and `lithos-cli synth`**

Implement:
- `LithosBlake3BundleSealer`: derives 32-byte key via `blake3_hasher_init_derive_key("lithos.synth.bundle.key.v1")` from server secret (or ephemeral CSPRNG key if unset), signs via `blake3_hasher_init_keyed`, verifies in constant time.
- `lithos.pep.v2` `CustomEnvelope` schema builder & codec:
  - Envelope JSON: `{name, version, description?, rules: [{id, op, phase, priority, ast}]}` where `op` enum = `open|read|write|put|stat|delete`, `phase` enum = `pre|post|error|finally`, `ast` = single-root `Stmt` over `lithos.pep@2`.
  - Validates each rule AST, compiles `DendronPolicyBundle`, runs `PepFormalVerifier` (rule analysis + caller/default safety invariants + live `BytecodeVM` replay), and serializes canonical `rules_json` inside `payload_lite3`.
- `lithos.lens.v1` & `lithos.active_type.v1` profiles with `dendron_synth_z3` hooks when `LITHOS_HAS_SYNTH_Z3=1`.
- `http_routes_synth.cpp`: all 7 `/admin/synth/*` routes with full admin authentication/authorization (`authenticate_request` + `authorize_request`), zone isolation, reserved-prefix check (matching Direction #2's 49 prefixes), and `MetaStore::publish_policy_set` / `publish_active_type` / `PepResponseLensRegistry::register_lens` ingestion.
- `cli_client.hpp/.cpp` & `cli_main.cpp`: `lithos-cli synth {profiles|schema|verify|dry-run|approve|revoke|ingest}`.

- [ ] **Step 4: Build and run `test_lithos_synth` + `lithos-cli` + existing LithOS test suites**

Run: `cmake --build /home/darkfell/dev/project_lithos/build --target test_lithos_synth lithos-cli test_lithos_active_types test_pep_formal_verifier test_pep_response_lens test_pep_dendron_v2 test_policy_sets_compliance -j$(nproc)` and run every test binary.
Expected: ALL pass.

- [ ] **Step 5: Selectively stage and commit Task 8 (preserving pre-existing user changes)**

Verify `git -C /home/darkfell/dev/project_lithos diff --cached` contains ONLY Direction #5 files/hunks before committing:
```bash
git -C /home/darkfell/dev/project_lithos commit -m "feat(synth): add LithosBlake3BundleSealer, /admin/synth/* API, multi-rule PEP synthesis, and lithos-cli synth"
```

---

### Task 9: Documentation Sync & Cross-Ecosystem Verification

**Files:**
- Modify: `/home/darkfell/dev/project_dendron/docs/research/2026-12-18-active-data-substrate-vision.md` (mark Direction #5 **Delivered** with verified test & component summary)
- Modify: `/home/darkfell/dev/project_dendron/README.md` (document `dendron_synth`, `dendron_synth_z3`, and `dendron-synth` CLI / `--stdio` MCP usage)
- Modify: `/home/darkfell/dev/l3kvg/README.md` (document `SynthBridge` verified bundle ingestion)

- [ ] **Step 1: Update documentation across `project_dendron` and `l3kvg`**

Document actual verified APIs, CLI flags, MCP tools/resources, and test counts (never speculative numbers).

- [ ] **Step 2: Run full cross-ecosystem verification sweep**

1. `project_dendron`: `ctest --test-dir /home/darkfell/dev/project_dendron/build --output-on-failure`
2. `l3kvg`: run `test_synth_bridge`, `test_active_objects`, `test_shard_pushdown`, `test_dendron_lens`, `test_property_index`, `test_l3kvg`
3. `project_lithos`: run `test_lithos_synth`, `test_lithos_active_types`, `test_pep_formal_verifier`, `test_pep_response_lens`, `test_pep_dendron_v2`, `test_policy_sets_compliance`
4. `project_insight`: verify zero regressions with `insight_tests "[smt],[lens]"`

- [ ] **Step 3: Commit documentation updates & push clean branches**

Commit docs in `project_dendron` and `l3kvg`, verify `git status` across all repos (confirming zero disturbance to pre-existing user uncommitted work in `project_lithos`/`project_insight`), and push `project_dendron` (`main`), `l3kvg` (`feat/dendron-lens`), and `project_lithos` (`feat/dendron-pep-v2`).
