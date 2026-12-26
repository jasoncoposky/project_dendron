# `project_dendron` Telos Port & `project_morphe` Substrate Design

**Date:** 2026-12-26  
**Repository:** `/home/darkfell/dev/project_dendron`  
**Status:** Approved

---

## 1. Goal & Scope

Port the deterministic, security-critical, and hot-path execution kernels of `project_dendron` (~29.4k LOC, 10 CMake libraries, 18 CTest suites) to Z3-verified Telos modules in-place, while migrating its zero-copy binary substrate from legacy `../lib/lite3-cpp` to `../project_morphe`.

### Key Constraints
1. **100% Source/ABI Preservation**: Public headers under `include/dendron/*.hpp` and all 10 CMake targets (`dendron_core`, `dendron_dialects`, `dendron_codec_lite3`, `dendron_lens_lite3`, `dendron_active_lite3`, `dendron_synth`, `dendron_smt_z3`, `dendron_active_z3`, `dendron_synth_z3`, `dendron-synth`) remain drop-in compatible for all downstream consumers.
2. **Bootstrap Safety**: `project_telos` embeds `project_dendron` via `add_subdirectory` to build the `telos` compiler binary itself, and `project_insight` embeds `project_dendron` with zero build-time dependency on `project_telos`. Both set `LITE3CPP_USE_TELOS=OFF`. `project_dendron` MUST support `DENDRON_USE_TELOS=ON|AUTO|OFF` and automatically resolve to `OFF` whenever `LITE3CPP_USE_TELOS=OFF` is forced by an embedding parent.
3. **Zero-Regression Performance**: Release (`-O3`, portable `"cpu": "generic"`) benchmarks comparing `DENDRON_USE_TELOS=ON` (with Telos `project_morphe`) against `DENDRON_USE_TELOS=OFF` (with legacy `lite3-cpp`) target `>= 1.0x` geometric mean speedup with zero hot-path heap allocations.

---

## 2. Build & Substrate Architecture

### 2.1 `project_morphe` Substrate Migration
- Update `project_dendron/CMakeLists.txt` so `LITE3CPP_DIR` prefers `${CMAKE_CURRENT_SOURCE_DIR}/../project_morphe` if present, falling back to `${CMAKE_CURRENT_SOURCE_DIR}/../lib/lite3-cpp`.
- `project_morphe` exports `add_library(lite3-cpp ALIAS morphe)` and automatically bridges `LITE3CPP_USE_TELOS` into `MORPHE_USE_TELOS`, enabling zero-churn migration across `dendron_codec_lite3`, `dendron_lens_lite3`, `dendron_active_lite3`, and `dendron_synth`.

### 2.2 `DENDRON_USE_TELOS` Toggle & Single Static Archive
- Add `DENDRON_USE_TELOS` cache string (`ON|AUTO|OFF`):
  - If `LITE3CPP_USE_TELOS` is defined and falsy (`OFF`), default `DENDRON_USE_TELOS` to `OFF` (bootstrap-safe for `project_telos` and `project_insight`).
  - Otherwise default `DENDRON_USE_TELOS` to `AUTO` (resolves `ON` when `telos` CLI is located in `$PATH`, `~/.local/bin`, or `../project_telos/build`).
- When enabled:
  - Compile the unified workspace `project_dendron/telos/` via `telos build --emit=staticlib` into `libdendron_telos_core.a` + `dendron_telos.h`.
  - Link `libdendron_telos_core.a` into `dendron_core` (`PUBLIC` include dir for `dendron_telos.h` and `PUBLIC` compile definition `DENDRON_USE_TELOS=1`).
  - `dendron_telos.h` and `morphe_telos.h` compose cleanly in the same translation unit via `#ifndef TELOS_TYPE_<name>_DEFINED` typedef guards emitted by `project_telos`.

---

## 3. Unified `project_dendron/telos` Module Map (14 Modules, 4 Waves)

All modules live inside one Telos workspace (`project_dendron/telos/telos.toml`) for single-graph Prisma visualization, cross-module LTO inlining, automatic zero-PLT `export_c` cloning, and unified Z3 verification.

### Wave 1 — Substrate, Core Primitives & Cryptography
1. **`dendron_hash.telos`**
   - `djb2_hash(bytes)` (exact `u32` parity with `dendron::djb2_hash`).
   - `fnv1a_64_step` / `fnv1a_64_bytes` / `fnv1a_64_u64` (schema & active-type fingerprinting).
   - Overflow-free checked `i64` arithmetic: `checked_add_i64`, `checked_sub_i64`, `checked_mul_i64`, `checked_div_i64`, `checked_mod_i64` (Z3-proven no signed overflow / div-by-zero / `INT64_MIN / -1`).
2. **`dendron_match.telos`**
   - Bounded iterative `glob_match` (`*`, `?`, zero recursion / stack overflow impossible).
   - Bounded iterative `sql_like_match` (`%`, `_`, escape char).
   - Bounded `levenshtein_distance` (2-row rolling DP over fixed stack buffer, used by `src/synth/repair.cpp` edit-distance diagnostics).
3. **`dendron_crypto.telos`**
   - Pure Z3-verified `SHA-256` (FIPS 180-4 message schedule, 64-round compression, streaming/one-shot 32-byte digest + lowercase hex formatter).
   - `HMAC-SHA256` (RFC 2104 ipad/opad keying).
   - Branch-free `constant_time_equal` and `constant_time_hex_equal` (XOR accumulator, timing-side-channel resistant).
   - RFC 4648 `base64_encode` and strict `base64_decode` (padding & output capacity bounds Z3-proven).
   - Replaces `src/synth/sha256.cpp` computational/crypto internals when `DENDRON_USE_TELOS=1`.
4. **`dendron_bundle_verify.telos`**
   - `ExecutableBundle` v1 canonical preimage verification (`sha256` / `hmac-sha256` algorithm dispatch + constant-time signature check).
   - Monotonic `BundleStatus` transition state machine (`Proposed → Verified → Approved → Revoked`) with Z3-proven invariant that `Revoked` is absorbing and cannot transition back to `Approved` or `Verified`.

### Wave 2 — Structural Validator, Bytecode Verifier & `BytecodeVM`
5. **`dendron_value_pod.telos`**
   - 24-byte C-ABI POD value layout (`DendronPodVal`: `tag`, `pad`, `w0`, `w1`) matching `Value`'s 7 zero-alloc tags (`Null`, `Bool`, `Int64`, `Float64`, `StringView`, `BytesView`, `Opaque`).
   - Canonical tag ranking (`0..10`) and fast ordered comparison (`Eq`/`Neq`/`Lt`/`Lte`/`Gt`/`Gte`) including `i64`/`f64` promotion and bytewise string/bytes comparison.
6. **`dendron_validator.telos`**
   - Tier-1 structural AST validator: iterative 3-color (`White`/`Gray`/`Black`) DFS over contiguous `Node[]` + `NodeId[]` slices.
   - Z3-proven bounds on node-ID validity, overflow-free `child_offset + child_count` and `attr_offset + attr_count`, cycle detection, `max_depth`, and `max_nodes` budgets, emitting post-order traversal and first diagnostic code/node.
7. **`dendron_bc_verify.telos`**
   - Static bytecode verifier over packed 8-byte `Instruction[]` stream before execution.
   - Proves jump targets in `0..code_len`, stack depth within `0..64`, loop nesting within `0..16`, valid `ByteOp` tags, and constant/local/host-op table indices within bounds.
8. **`dendron_vm.telos`**
   - Hot `BytecodeVM` interpreter executing all `core.{literal,logic,cmp,arith,control}` opcodes, short-circuit jumps, loop iteration & step budgets, 64-slot POD stack, 16-slot inline `EvalFrame`, and binary search for `InSet` directly inside Telos with zero FFI crossings per opcode.
   - Invokes a single C-ABI trampoline (`dendron_vm_host_call`) ONLY for `HostExpr`/`HostStmt` dialect operations and managed (`tag >= 7`) `Value` slow paths.

### Wave 3 — Compiler, Pass Kernels & Lite3 Lens / Active-Object Kernels
9. **`dendron_pass_kernels.telos`**
   - Pure deterministic constant-folding evaluators (`fold_unary`, `fold_binary`, `fold_cmp`, `fold_logic`) and `normalize_in_sets` canonical ordering/dedup kernels backing `src/core/pass.cpp`.
10. **`dendron_bc_emit.telos`**
    - 8-byte `Instruction` packer/unpacker (`op`, `flags`, `imm16`, `imm32`) and bounds-verified jump-target patcher backing `BytecodeCompiler`.
11. **`dendron_lens_path.telos`**
    - Zero-alloc dotted-path segment tokenizer & validator (`a.b.c` → bounded offsets/lengths), key-hash precomputation, and redaction mask/sentinel helpers backing `src/lens_lite3/lens_lite3.cpp`.
12. **`dendron_active_shape.telos`**
    - `ActiveType` field-shape, numeric range (`min_i64`/`max_i64`/`min_f64`/`max_f64`), enum membership, required-field presence, and version-tag verifier backing `src/active_lite3/active_lite3.cpp`.

### Wave 4 — Synthesis Policy & AST Wire Codec
13. **`dendron_synth_policy.telos`**
    - Deterministic synthesis profile policy gatekeeper: opcode allowlist/denylist bitsets, trust-tier capability matrix (`PureReadOnly`, `StateMutating`, `Governance`), node/depth/bytecode budget enforcement, and proof-verdict aggregation backing `src/synth/pipeline.cpp` & `src/synth/builtin_profiles.cpp`.
14. **`dendron_codec_wire.telos`**
    - Binary AST wire header/version/schema-fingerprint/tag & layout bounds verifier backing `src/codec_lite3/codec_lite3.cpp` over `project_morphe` buffers.

---

## 4. Explicit C++20 Thin Glue (Non-Goals for Telos)

- **Z3 C++ API bindings** (`dendron_smt_z3`, `dendron_active_z3`, `dendron_synth_z3`) — direct `z3++` wrapper code.
- **Managed ref-counted `Value` lifecycle & STL containers** (`std::shared_ptr` for `OwnedString`, `OwnedBytes`, `List`, `Map`; `AstModule`, `Schema`, `ActiveTypeDef` C++ structs).
- **`dendron-synth` CLI & MCP `--stdio` server** (`src/synth/cli_main.cpp`).

---

## 5. Verification & Performance Criteria

1. **Z3 Formal Verification**: `telos verify --all` passes with **0 unverified VCs and 0 warnings** across all 14 modules.
2. **Dual-Mode CTest Parity**: All 18/18 `project_dendron` CTests + dedicated Telos-vs-C++ parity tests pass in both `-DDENDRON_USE_TELOS=ON` and `-DDENDRON_USE_TELOS=OFF`.
3. **Downstream Smoke Tests**:
   - `project_telos` builds and passes 18/18 CTests (with `LITE3CPP_USE_TELOS=OFF` → `DENDRON_USE_TELOS=OFF`).
   - `project_insight` builds and passes 58/58 CTests (`-j1`).
   - `project_lithos` builds and passes its PEP/lens/active/synth CTests with `DENDRON_USE_TELOS=ON` + `project_morphe`.
4. **Performance Scorecard**: 5-trial interleaved Release (`-O3`, `"cpu": "generic"`) comparison across `bench_dendron` workloads + crypto/bundle sealing targeting **`>= 1.0x` geomean** and **0 hot-path heap allocations**.
