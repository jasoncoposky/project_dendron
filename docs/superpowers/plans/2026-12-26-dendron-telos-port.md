# `project_dendron` Telos Port & `project_morphe` Substrate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Migrate `project_dendron` from legacy `lite3-cpp` to `project_morphe` and port its 14 core deterministic, security-critical, and hot-path execution kernels into a single Z3-verified Telos workspace (`project_dendron/telos/`) with a bootstrap-safe `DENDRON_USE_TELOS=ON|AUTO|OFF` toggle and `>= 1.0x` Release performance parity.

**Architecture:** One unified Telos workspace at `project_dendron/telos/` compiles via `telos_add_library(dendron_telos ... OPT O3 LTO)` into a single static archive linked into `dendron_core` when `DENDRON_USE_TELOS` resolves enabled (and automatically disabled when embedded inside `project_telos` or `project_insight` where `LITE3CPP_USE_TELOS=OFF`). Hot loops (`BytecodeVM`, `Validator`, `SHA-256`/`HMAC`/`Base64`, `CompiledLens` path/redact, `ActiveType` shape checks) execute end-to-end inside Z3-verified Telos over contiguous slices and a 24-byte C-ABI POD value layout, calling back into C++ via a single trampoline only for host dialect callbacks and ref-counted managed `Value` slow paths.

**Architecture Diagram:**

```mermaid
graph TD
    subgraph "Downstream Consumers"
        TELOS["project_telos (bootstrap: LITE3CPP_USE_TELOS=OFF -> DENDRON_USE_TELOS=OFF)"]
        INSIGHT["project_insight (LITE3CPP_USE_TELOS=OFF -> DENDRON_USE_TELOS=OFF)"]
        LITHOS["project_lithos (DENDRON_USE_TELOS=ON + project_morphe)"]
    end

    subgraph "project_dendron C++20 Public Facade (100% ABI-Compatible)"
        CORE["dendron_core (ast, schema, validator, pass, engine)"]
        DIAL["dendron_dialects (std_dialects, BytecodeVM)"]
        CODEC["dendron_codec_lite3 + dendron_lens_lite3 + dendron_active_lite3"]
        SYNTH["dendron_synth (sha256, repair, bundle, pipeline, CLI/MCP)"]
        Z3GLUE["dendron_smt_z3 + dendron_active_z3 + dendron_synth_z3 (libz3 C++)"]
    end

    subgraph "Z3-Verified Telos Workspaces (O3 + LTO, cpu=generic)"
        DTELOS["dendron_telos (14 modules: hash, match, crypto, bundle_verify, value_pod, validator, bc_verify, vm, pass_kernels, bc_emit, lens_path, active_shape, synth_policy, codec_wire)"]
        MORPHE["project_morphe (11 modules: morphe_telos B-tree/JSON substrate)"]
    end

    TELOS --> CORE
    INSIGHT --> CORE
    LITHOS --> SYNTH
    CORE --> DTELOS
    DIAL --> CORE
    CODEC --> DIAL
    CODEC --> MORPHE
    SYNTH --> CODEC
    SYNTH --> DTELOS
    Z3GLUE --> SYNTH
```

**Tech Stack:** C++20 (`-fno-rtti`), CMake 3.20+, Telos 1.0.0 (`ir_version 5`, S-expr format, Z3 formal verification, LLVM 18 O3+LTO), `project_morphe` (`lite3-cpp` alias), CTest.

## Global Constraints

- Public headers in `include/dendron/*.hpp` and all 10 CMake targets MUST remain 100% source- and ABI-compatible for `project_telos`, `project_insight`, and `project_lithos`.
- Bootstrap safety: whenever `LITE3CPP_USE_TELOS` is `OFF` (as forced by `project_telos` and `project_insight`), `DENDRON_USE_TELOS` MUST default to `OFF` without invoking `telos`.
- Every `.telos` module MUST pass `telos verify` with **0 unverified VCs and 0 diagnostics** and include executable `(test ...)` blocks.
- Build target CPU MUST remain portable `"cpu": "generic"` with `"opt_level": "O3"` and `"lto": true`.
- All 18 existing `project_dendron` CTests plus new Telos parity tests MUST pass in BOTH `-DDENDRON_USE_TELOS=ON` and `-DDENDRON_USE_TELOS=OFF` builds.
- Never commit untracked scratch directories (such as `.superpowers/`).

---

## Wave 1 — Substrate Migration, Build Plumbing, Core Primitives & Cryptography

### Task 1: Migrate `project_dendron` Substrate to `project_morphe` & Scaffold `DENDRON_USE_TELOS` + `dendron_hash`

**Files:**
- Modify: `CMakeLists.txt:1-130`
- Create: `telos/telos.workspace.json`
- Create: `telos/.gitignore`
- Create: `telos/modules/dendron_hash.telos`
- Modify: `src/core/schema.cpp:75-136`
- Create: `tests/test_telos_wave1_parity.cpp`
- Modify: `CMakeLists.txt` (register `test_telos_wave1_parity`)

**Interfaces:**
- Consumes: `project_morphe` (`lite3-cpp` alias), `project_telos/cmake/TelosMacros.cmake` (`telos_add_library`)
- Produces C-ABI (`dendron_telos.h`):
  - `uint32_t dendron_djb2_hash(telos_slice_u8 key)`
  - `uint64_t dendron_fnv1a_64_step(uint64_t hash, uint8_t b)`
  - `uint64_t dendron_fnv1a_64_bytes(uint64_t hash, telos_slice_u8 data)`
  - `int32_t dendron_checked_add_i64(int64_t a, int64_t b, telos_mut_slice_i64 out)`
  - `int32_t dendron_checked_sub_i64(int64_t a, int64_t b, telos_mut_slice_i64 out)`
  - `int32_t dendron_checked_mul_i64(int64_t a, int64_t b, telos_mut_slice_i64 out)`
  - `int32_t dendron_checked_div_i64(int64_t a, int64_t b, telos_mut_slice_i64 out)`
  - `int32_t dendron_checked_mod_i64(int64_t a, int64_t b, telos_mut_slice_i64 out)`

- [ ] **Step 1: Update `CMakeLists.txt` to prefer `../project_morphe` and add `DENDRON_USE_TELOS=ON|AUTO|OFF`**

In `CMakeLists.txt`, update the `LITE3CPP_DIR` lookup and add the `DENDRON_USE_TELOS` toggle mirroring `project_morphe/CMakeLists.txt`:

```cmake
set(_dendron_default_use_telos "AUTO")
if(DEFINED LITE3CPP_USE_TELOS AND NOT "${LITE3CPP_USE_TELOS}" STREQUAL "")
    string(TOUPPER "${LITE3CPP_USE_TELOS}" _l3_mode)
    if(_l3_mode STREQUAL "OFF" OR _l3_mode STREQUAL "FALSE" OR _l3_mode STREQUAL "0" OR _l3_mode STREQUAL "NO")
        set(_dendron_default_use_telos "OFF")
    endif()
endif()
set(DENDRON_USE_TELOS "${_dendron_default_use_telos}" CACHE STRING
    "Link Z3-verified Telos core workspace (ON|AUTO|OFF)")
set_property(CACHE DENDRON_USE_TELOS PROPERTY STRINGS ON AUTO OFF)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../project_morphe/CMakeLists.txt")
    set(_default_lite3cpp_dir "${CMAKE_CURRENT_SOURCE_DIR}/../project_morphe")
else()
    set(_default_lite3cpp_dir "${CMAKE_CURRENT_SOURCE_DIR}/../lib/lite3-cpp")
endif()
set(LITE3CPP_DIR "${_default_lite3cpp_dir}" CACHE PATH "Path to project_morphe (or legacy lite3-cpp)")
```

When `_dendron_enable_telos` resolves `TRUE`, call:
```cmake
telos_add_library(dendron_telos
    WORKSPACE "${CMAKE_CURRENT_SOURCE_DIR}/telos"
    OPT O3
    LTO
)
target_link_libraries(dendron_core PUBLIC dendron_telos)
target_compile_definitions(dendron_core PUBLIC DENDRON_USE_TELOS=1)
```

- [ ] **Step 2: Create `telos/telos.workspace.json`, `telos/.gitignore`, and `telos/modules/dendron_hash.telos`**

Create `telos/telos.workspace.json`:
```json
{
  "build": {
    "artifact_kind": "lib",
    "cpu": "generic",
    "lto": true,
    "opt_level": "O3"
  },
  "default_format": "sexpr",
  "modules": [
    {
      "name": "dendron_hash",
      "path": "modules/dendron_hash.telos"
    }
  ],
  "schema_version": 1,
  "workspace_name": "dendron_telos"
}
```

Create `telos/modules/dendron_hash.telos` implementing unsigned-byte `dendron_djb2_hash`, `dendron_fnv1a_64_step`, `dendron_fnv1a_64_bytes`, and Z3-verified overflow-free `dendron_checked_{add,sub,mul,div,mod}_i64` (returning `1` on ok with `out[0]` written, `0` on overflow/div-by-zero) with `(test ...)` cases covering boundary values (`INT64_MAX`, `INT64_MIN`, `-1`, `0`, high-bit UTF-8 bytes).

- [ ] **Step 3: Verify `dendron_hash.telos` with Z3 and wire into `src/core/schema.cpp` (`Fnv1a64::update_bytes`)**

Run:
```bash
telos verify /home/darkfell/dev/project_dendron/telos/modules/dendron_hash.telos
telos test /home/darkfell/dev/project_dendron/telos/modules/dendron_hash.telos
```
Expected: 100% VCs verified, 0 diagnostics, all Telos unit tests PASS.

Wire `dendron_fnv1a_64_bytes` behind `#ifdef DENDRON_USE_TELOS` in `src/core/schema.cpp`.

- [ ] **Step 4: Write `tests/test_telos_wave1_parity.cpp` and run full dual-mode CTest (`ON` and `OFF`)**

Write parity assertions verifying `dendron_djb2_hash` == `dendron::djb2_hash` (empty, ASCII, high-bit `0x80..0xFF`), `dendron_fnv1a_64_bytes` == C++ `Fnv1a64`, and all 5 checked `i64` ops across edge cases (`INT64_MIN`, `INT64_MAX`, `-1`, `0`, overflow/underflow).

Build & run BOTH configurations:
```bash
cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build_telos -DCMAKE_BUILD_TYPE=Release -DDENDRON_USE_TELOS=ON
cmake --build /home/darkfell/dev/project_dendron/build_telos -j$(nproc)
ctest --test-dir /home/darkfell/dev/project_dendron/build_telos --output-on-failure

cmake -S /home/darkfell/dev/project_dendron -B /home/darkfell/dev/project_dendron/build_notelos -DCMAKE_BUILD_TYPE=Release -DDENDRON_USE_TELOS=OFF -DLITE3CPP_USE_TELOS=OFF
cmake --build /home/darkfell/dev/project_dendron/build_notelos -j$(nproc)
ctest --test-dir /home/darkfell/dev/project_dendron/build_notelos --output-on-failure
```
Expected: 19/19 PASS in `build_telos`, 19/19 PASS in `build_notelos`.

- [ ] **Step 5: Commit Task 1**

```bash
git -C /home/darkfell/dev/project_dendron add CMakeLists.txt telos/ src/core/schema.cpp tests/test_telos_wave1_parity.cpp
git -C /home/darkfell/dev/project_dendron commit -m "feat(telos): migrate substrate to project_morphe and add dendron_hash workspace foundation"
```

---

### Task 2: `dendron_match.telos` — Bounded Glob, SQL LIKE & Levenshtein Edit Distance

**Files:**
- Create: `telos/modules/dendron_match.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/dialects/std_dialects.cpp` (if string matchers exist) & `src/synth/repair.cpp:115-180`
- Modify: `tests/test_telos_wave1_parity.cpp`

**Interfaces:**
- Produces C-ABI:
  - `int32_t dendron_glob_match(telos_slice_u8 pattern, telos_slice_u8 text)` (returns `1` match, `0` no match; iterative backtrack on `*`, `?`, zero recursion)
  - `int32_t dendron_sql_like_match(telos_slice_u8 pattern, telos_slice_u8 text, uint8_t escape_ch)` (returns `1` match, `0` no match; `%`, `_`, escape)
  - `uint32_t dendron_levenshtein_bounded(telos_slice_u8 a, telos_slice_u8 b, int32_t case_insensitive, telos_mut_slice_u8 scratch)` (2-row rolling DP over caller-supplied stack scratch, exact parity with `repair.cpp:132-175`, max window `128 = 96 prefix + 32 suffix`)

- [ ] **Step 1: Implement `telos/modules/dendron_match.telos` with Z3 termination & slice-bounds proofs**
- [ ] **Step 2: Register in `telos/telos.workspace.json` and run `telos verify` + `telos test`**
- [ ] **Step 3: Wire `dendron_levenshtein_bounded` behind `#ifdef DENDRON_USE_TELOS` in `src/synth/repair.cpp`**
- [ ] **Step 4: Expand `tests/test_telos_wave1_parity.cpp` with glob (`*`, `?`, catastrophic backtracking inputs `a*a*a*b`), SQL LIKE (`%`, `_`, escaped `\%`/`\_`), and Levenshtein parity (>128-byte truncation window, case-insensitive ASCII) and run CTest in `build_telos` and `build_notelos`**
- [ ] **Step 5: Commit Task 2**

---

### Task 3: `dendron_crypto.telos` & `dendron_bundle_verify.telos` — SHA-256, HMAC-SHA256, Constant-Time Compare, Base64 & Bundle Lifecycle

**Files:**
- Create: `telos/modules/dendron_crypto.telos`
- Create: `telos/modules/dendron_bundle_verify.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/synth/sha256.cpp`
- Modify: `src/synth/bundle.cpp`
- Modify: `tests/test_telos_wave1_parity.cpp`

**Interfaces:**
- Produces C-ABI (`dendron_crypto`):
  - `int32_t dendron_sha256(telos_slice_u8 data, telos_mut_slice_u8 out32)` (`out32.len >= 32`)
  - `int32_t dendron_sha256_hex(telos_slice_u8 data, telos_mut_slice_u8 out64)` (`out64.len >= 64`)
  - `int32_t dendron_hmac_sha256(telos_slice_u8 key, telos_slice_u8 data, telos_mut_slice_u8 out32)`
  - `int32_t dendron_hmac_sha256_hex(telos_slice_u8 key, telos_slice_u8 data, telos_mut_slice_u8 out64)`
  - `int32_t dendron_constant_time_equal(telos_slice_u8 a, telos_slice_u8 b)` (branch-free XOR accumulator)
  - `int32_t dendron_constant_time_hex_equal(telos_slice_u8 a, telos_slice_u8 b)` (ASCII lowercase-normalized branch-free XOR accumulator)
  - `int64_t dendron_base64_encode(telos_slice_u8 data, telos_mut_slice_u8 out)` (returns bytes written or `-1` on insufficient capacity)
  - `int64_t dendron_base64_decode(telos_slice_u8 encoded, telos_mut_slice_u8 out)` (strict RFC 4648 validation, returns bytes written or `-1` on invalid input/padding)
- Produces C-ABI (`dendron_bundle_verify`):
  - `int32_t dendron_bundle_verify_seal(int32_t alg_id, telos_slice_u8 preimage, telos_slice_u8 key, telos_slice_u8 expected_sig_hex)` (`alg_id`: `0=sha256`, `1=hmac-sha256`; calls `dendron_crypto` directly inside LTO workspace)
  - `int32_t dendron_bundle_status_transition_valid(int32_t from_status, int32_t to_status)` (Z3-proven: `Revoked(3)` is strictly absorbing; `Proposed(0)->Verified(1)->Approved(2)->Revoked(3)` and any active state `->Revoked(3)` allowed; no downgrade)
  - `int32_t dendron_parse_fingerprint_hex(telos_slice_u8 sv, telos_mut_slice_u64 out)` (strict `"0x" + 16 lowercase hex` parser matching `bundle.cpp:113-131`)

- [ ] **Step 1: Implement `telos/modules/dendron_crypto.telos` (FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, constant-time compare, RFC 4648 Base64) and verify 100% VCs via `telos verify` + `telos test`**
- [ ] **Step 2: Implement `telos/modules/dendron_bundle_verify.telos` importing `dendron_crypto`, with Z3 proof of monotonic revocation and seal dispatch, and verify via `telos verify` + `telos test`**
- [ ] **Step 3: Wire `src/synth/sha256.cpp` (`sha256_bytes`, `sha256_hex`, `hmac_sha256_hex`, `constant_time_equal`, `constant_time_hex_equal`, `base64_encode`, `base64_decode`) and `src/synth/bundle.cpp` behind `#ifdef DENDRON_USE_TELOS`**
- [ ] **Step 4: Add NIST FIPS 180-4 SHA-256 vectors (`""`, `"abc"`, 55B/56B/64B/128B boundaries, 1MB multi-block), RFC 4231 HMAC-SHA256 Test Cases 1–7, RFC 4648 Base64 vectors + malformed padding tests, and bundle transition matrix tests to `tests/test_telos_wave1_parity.cpp`; run CTest in BOTH `build_telos` and `build_notelos`**
- [ ] **Step 5: Commit Task 3 (Wave 1 Complete)**

---

## Wave 2 — POD Value Bridge, Structural Validator, Bytecode Verifier & `BytecodeVM`

### Task 4: `dendron_value_pod.telos` & `dendron_validator.telos` — POD Value Comparison & Tier-1 Structural AST Validator

**Files:**
- Create: `telos/modules/dendron_value_pod.telos`
- Create: `telos/modules/dendron_validator.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/core/validator.cpp`
- Create: `tests/test_telos_wave2_parity.cpp`
- Modify: `CMakeLists.txt` (register `test_telos_wave2_parity`)

**Interfaces:**
- Produces C-ABI (`dendron_value_pod`):
  - `int32_t dendron_pod_canonical_rank(uint8_t tag)`
  - `int32_t dendron_pod_compare_scalar(uint8_t tag_a, uint64_t a0, uint64_t a1, uint8_t tag_b, uint64_t b0, uint64_t b1, int32_t cmp_kind)` (returns `1` true, `0` false, `-1` requires string/bytes/managed comparison)
  - `int32_t dendron_pod_compare_bytes(telos_slice_u8 a, telos_slice_u8 b, int32_t cmp_kind)`
- Produces C-ABI (`dendron_validator`):
  - `int32_t dendron_validate_ast_structure(telos_slice_u32 node_child_off, telos_slice_u32 node_child_cnt, telos_slice_u32 node_attr_off, telos_slice_u32 node_attr_cnt, telos_slice_u32 children, uint32_t total_attrs, telos_slice_u32 roots, uint32_t max_nodes, uint32_t max_depth, telos_mut_slice_u32 post_order_out, telos_mut_slice_u32 out_meta)`
  - Returns `0` (`ErrorCode::Ok`) with `out_meta[0] = post_order_count`, or non-zero `ErrorCode` (`InvalidNodeId`, `CycleDetected`, `DepthLimitExceeded`, `NodeLimitExceeded`) with `out_meta[1] = offending_node_id`.
  - Uses explicit iterative 3-color DFS (`White=0`, `Gray=1`, `Black=2`) over caller-supplied stack/scratch slices so Z3 proves zero stack overflow, zero out-of-bounds access, and termination.

- [ ] **Step 1: Implement `dendron_value_pod.telos` and `dendron_validator.telos`, register in `telos.workspace.json`, verify 100% VCs (`telos verify` + `telos test`)**
- [ ] **Step 2: Wire `dendron_validate_ast_structure` into `src/core/validator.cpp` (fast structural pre-pass populating `post_order` when `DENDRON_USE_TELOS=1` and no error, falling back to diagnostic-rich C++ path only on error so exact error message text & spans remain 100% identical!)**
- [ ] **Step 3: Write `tests/test_telos_wave2_parity.cpp` testing DAG sharing, direct/indirect cycles, depth limits (`0`, `1`, `max_depth`, `max_depth+1`), node limits, integer-overflowing `child_offset + child_count` (`0xFFFFFFFF + 2`), and scalar/bytes POD comparisons; run CTest in both `build_telos` and `build_notelos`**
- [ ] **Step 4: Commit Task 4**

---

### Task 5: `dendron_bc_verify.telos` & `dendron_vm.telos` — Static Bytecode Verifier & Zero-Alloc Hot `BytecodeVM`

**Files:**
- Create: `telos/modules/dendron_bc_verify.telos`
- Create: `telos/modules/dendron_vm.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/dialects/bytecode.cpp`
- Modify: `tests/test_telos_wave2_parity.cpp`

**Interfaces:**
- Consumes: `dendron_hash` (checked `i64` arithmetic), `dendron_value_pod` (scalar/bytes comparisons)
- Produces C-ABI (`dendron_bc_verify`):
  - `int32_t dendron_bc_verify_program(telos_slice_u64 code, uint32_t const_count, uint32_t local_count, uint32_t host_expr_count, uint32_t host_stmt_count, uint32_t inset_count)` (verifies every `Instruction`'s opcode tag `0..38`, jump targets `< code.len`, table indices, and `<= 64` stack / `<= 16` loop bounds; returns `0` valid or error code + failing PC)
- Produces C-ABI (`dendron_vm`):
  - Packed flat POD stack/frame representation (parallel `u8 tags[64]`, `u64 w0[64]`, `u64 w1[64]` for stack + `tags[16]/w0[16]/w1[16]` for inline frame + `const_tags/const_w0/const_w1` for POD constant pool).
  - `int32_t dendron_vm_run_segment(telos_slice_u64 code, uint32_t start_pc, uint32_t max_steps, uint32_t max_loop_iters, telos_slice_u8 const_tags, telos_slice_u64 const_w0, telos_slice_u64 const_w1, telos_mut_slice_u8 stack_tags, telos_mut_slice_u64 stack_w0, telos_mut_slice_u64 stack_w1, telos_mut_slice_u8 frame_tags, telos_mut_slice_u64 frame_w0, telos_mut_slice_u64 frame_w1, telos_mut_slice_u32 loop_pc, telos_mut_slice_u32 loop_iters, telos_mut_slice_u32 state_inout)`
  - **Pause-and-Resume Trampoline Protocol** (zero indirect function pointers needed across Telos/C++ boundary, 100% Z3-verifiable!):
    - `dendron_vm_run_segment` executes all pure/core opcodes (`PushConst`, `PushNull`, `PushBool`, `LoadLocal`, `StoreLocal`, `Pop`, `Dup`, `Not`, `Neg`, `Add`, `Sub`, `Mul`, `Div`, `Mod`, `Eq`, `Neq`, `Lt`, `Lte`, `Gt`, `Gte`, `Jump`, `JumpIfFalse`, `JumpIfTrue`, `JumpIfFalseKeep`, `JumpIfTrueKeep`, `LoopEnter`, `LoopIter`, `LoopLeave`, `Return`, `Halt`, etc.) inside a tight Telos inner loop.
    - When it hits a `HostExpr`, `HostStmt`, `InSet`, `AsyncSchedule`, or managed `Value` (`tag >= 7`) or non-inline local (`slot >= 16`), it writes `(pc, sp, loop_sp, steps, signal, yield_reason)` to `state_inout` and returns `YIELD_HOST` to `BytecodeVM::execute`, which runs the C++ handler and immediately re-enters `dendron_vm_run_segment`!
    - Pure arithmetic loops (`bench_arith_loop_64_vm`) execute **0 yields**; PEP/GenQuery policies yield ONLY on host attribute reads, keeping 100% of core VM dispatch & arithmetic Z3-verified!

- [ ] **Step 1: Implement `dendron_bc_verify.telos` matching all 39 `ByteOp` enum values in `include/dendron/bytecode.hpp`; verify 100% VCs (`telos verify` + `telos test`)**
- [ ] **Step 2: Implement `dendron_vm.telos` importing `dendron_hash` and `dendron_value_pod`, with Z3-proven PC bounds, stack bounds (`0..64`), loop stack bounds (`0..16`), and step/loop budget termination; verify 100% VCs (`telos verify` + `telos test`)**
- [ ] **Step 3: Wire `dendron_bc_verify_program` (in `BytecodeCompiler::compile`) and `dendron_vm_run_segment` (in `BytecodeVM::execute`) behind `#ifdef DENDRON_USE_TELOS` in `src/dialects/bytecode.cpp`, preserving 0 heap allocations (`test_zero_alloc`)**
- [ ] **Step 4: Add differential VM parity tests (all 39 opcodes, short-circuit logic, nested loops, step/loop limit errors, overflow errors, mixed `i64`/`f64` comparisons, managed `Value` yield/resume) to `tests/test_telos_wave2_parity.cpp`; run CTest in BOTH `build_telos` and `build_notelos` AND check `bench_dendron` throughput immediately**
- [ ] **Step 5: Commit Task 5 (Wave 2 Complete)**

---

## Wave 3 — Compiler, Pass Kernels & Lite3 Lens / Active-Object Kernels

### Task 6: `dendron_pass_kernels.telos` & `dendron_bc_emit.telos` — Constant Folding & Bytecode Instruction Packing

**Files:**
- Create: `telos/modules/dendron_pass_kernels.telos`
- Create: `telos/modules/dendron_bc_emit.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/core/pass.cpp`
- Modify: `src/dialects/bytecode.cpp`
- Create: `tests/test_telos_wave3_parity.cpp`
- Modify: `CMakeLists.txt` (register `test_telos_wave3_parity`)

**Interfaces:**
- Produces C-ABI (`dendron_pass_kernels`):
  - `int32_t dendron_fold_unary_pod(int32_t op_kind, uint8_t tag, uint64_t w0, telos_mut_slice_u8 out_tag, telos_mut_slice_u64 out_w0)`
  - `int32_t dendron_fold_binary_pod(int32_t op_kind, uint8_t ta, uint64_t a0, uint8_t tb, uint64_t b0, telos_mut_slice_u8 out_tag, telos_mut_slice_u64 out_w0)`
  - `int64_t dendron_dedup_sorted_i64(telos_mut_slice_i64 vals)` (in-place sorted dedup returning new length, Z3-proven strictly increasing output)
- Produces C-ABI (`dendron_bc_emit`):
  - `uint64_t dendron_bc_pack_instr(uint8_t op, uint8_t flags, uint16_t imm16, uint32_t imm32)`
  - `int32_t dendron_bc_patch_jump(telos_mut_slice_u64 code, uint32_t jump_pc, uint32_t target_pc)` (Z3-proven bounds on `jump_pc < code.len` and `target_pc <= code.len`)

- [ ] **Step 1: Implement `dendron_pass_kernels.telos` and `dendron_bc_emit.telos`, register in `telos.workspace.json`, verify 100% VCs (`telos verify` + `telos test`)**
- [ ] **Step 2: Wire into `src/core/pass.cpp` and `src/dialects/bytecode.cpp` behind `#ifdef DENDRON_USE_TELOS`**
- [ ] **Step 3: Add parity tests in `tests/test_telos_wave3_parity.cpp` and verify both `build_telos` and `build_notelos` CTest suites pass**
- [ ] **Step 4: Commit Task 6**

---

### Task 7: `dendron_lens_path.telos` & `dendron_active_shape.telos` — Lite3 Lens Path & ActiveType Shape/Range Verification

**Files:**
- Create: `telos/modules/dendron_lens_path.telos`
- Create: `telos/modules/dendron_active_shape.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/lens_lite3/lens_lite3.cpp`
- Modify: `src/active_lite3/active_lite3.cpp`
- Modify: `tests/test_telos_wave3_parity.cpp`

**Interfaces:**
- Produces C-ABI (`dendron_lens_path`):
  - `int32_t dendron_lens_split_path(telos_slice_u8 path, telos_mut_slice_u32 seg_offsets, telos_mut_slice_u32 seg_lengths, telos_mut_slice_u32 seg_hashes, uint32_t max_segs)` (zero-alloc dotted path parser rejecting empty/leading-dot/trailing-dot/double-dot segments and precomputing segment `djb2` hashes in one pass; returns segment count or `-1` invalid)
  - `int32_t dendron_lens_mask_string(telos_slice_u8 in_str, uint32_t keep_prefix, uint32_t keep_suffix, uint8_t mask_ch, telos_mut_slice_u8 out_buf)` (bounds-proven redaction helper)
- Produces C-ABI (`dendron_active_shape`):
  - `int32_t dendron_active_check_i64_range(int64_t val, int32_t has_min, int64_t min_v, int32_t has_max, int64_t max_v)`
  - `int32_t dendron_active_check_f64_range(double val, int32_t has_min, double min_v, int32_t has_max, double max_v)` (NaN-rejecting!)
  - `int32_t dendron_active_type_compatible(uint16_t expected_type_id, uint8_t lite3_type_tag)` (exact mapping between `lite3cpp::Type` and Dendron `TypeId`)
  - `int32_t dendron_active_check_version_tag(telos_slice_u8 doc_type, telos_slice_u8 expected_type, telos_slice_u8 doc_ver, telos_slice_u8 expected_ver)`

- [ ] **Step 1: Implement `dendron_lens_path.telos` and `dendron_active_shape.telos`, register in `telos.workspace.json`, verify 100% VCs (`telos verify` + `telos test`)**
- [ ] **Step 2: Wire into `src/lens_lite3/lens_lite3.cpp` and `src/active_lite3/active_lite3.cpp` behind `#ifdef DENDRON_USE_TELOS`**
- [ ] **Step 3: Expand `tests/test_telos_wave3_parity.cpp` with path-splitting edge cases (malformed dots, max segments), NaN/boundary range checks, and Lite3 type-tag compatibility checks; run CTest in BOTH `build_telos` and `build_notelos`**
- [ ] **Step 4: Commit Task 7 (Wave 3 Complete)**

---

## Wave 4 — Synthesis Policy, Wire Codec & Full Ecosystem Verification

### Task 8: `dendron_synth_policy.telos` & `dendron_codec_wire.telos` — Synthesis Gatekeeper & AST Wire Validation

**Files:**
- Create: `telos/modules/dendron_synth_policy.telos`
- Create: `telos/modules/dendron_codec_wire.telos`
- Modify: `telos/telos.workspace.json`
- Modify: `src/synth/pipeline.cpp`
- Modify: `src/codec_lite3/codec_lite3.cpp`
- Create: `tests/test_telos_wave4_parity.cpp`
- Modify: `CMakeLists.txt` (register `test_telos_wave4_parity`)

**Interfaces:**
- Produces C-ABI (`dendron_synth_policy`):
  - `int32_t dendron_synth_check_budgets(uint32_t node_count, uint32_t max_nodes, uint32_t depth, uint32_t max_depth, uint32_t bc_ops, uint32_t max_bc_ops)`
  - `int32_t dendron_synth_op_allowed(uint16_t op_id, telos_slice_u64 allow_bitset, telos_slice_u64 deny_bitset)` (deny overrides allow; Z3-proven word/bit index bounds)
  - `int32_t dendron_synth_aggregate_proof_status(telos_slice_u8 check_statuses)` (strict fail-closed lattice: any `Counterexample(1)` -> `Counterexample`; else any `Unknown(2)` -> `Unknown`; else all `Proven(0)` -> `Proven`; empty/all `Skipped(3)` -> `Skipped`)
  - `int32_t dendron_synth_tier_allows_mutation(uint8_t trust_tier)` (`PureReadOnly(0)` -> `0`, `StateMutating(1)`/`Governance(2)` -> `1`)
- Produces C-ABI (`dendron_codec_wire`):
  - `int32_t dendron_codec_validate_header(int64_t format_version, int64_t expected_version, uint64_t wire_fingerprint, uint64_t schema_fingerprint, int32_t verify_fp, uint32_t node_count, uint32_t max_nodes)`
  - `int32_t dendron_codec_validate_node_wire(uint32_t op_id, uint32_t schema_op_count, uint32_t child_count, uint32_t attr_count, uint32_t max_children, uint32_t max_attrs)`

- [ ] **Step 1: Implement `dendron_synth_policy.telos` and `dendron_codec_wire.telos`, register in `telos.workspace.json`, verify 100% VCs across ALL 14 modules (`telos verify --all` / per-module verify + test)**
- [ ] **Step 2: Wire into `src/synth/pipeline.cpp` and `src/codec_lite3/codec_lite3.cpp` behind `#ifdef DENDRON_USE_TELOS`**
- [ ] **Step 3: Write `tests/test_telos_wave4_parity.cpp` covering proof-status lattice fail-closed proofs, bitset allow/deny precedence, budget limits, and wire header validation; run CTest in BOTH `build_telos` and `build_notelos`**
- [ ] **Step 4: Commit Task 8 (Wave 4 Complete)**

---

### Task 9: Interleaved Release Parity Benchmarks, Downstream Smoke Tests & Documentation

**Files:**
- Modify: `benchmarks/bench_dendron.cpp` (add SHA-256 / HMAC-SHA256 / Validator benchmark cases if missing, keeping existing 12 benchmark lines intact)
- Modify: `README.md` (document `project_morphe` substrate, `DENDRON_USE_TELOS=ON|AUTO|OFF`, 14 Z3-verified Telos modules, VC counts, and 5-trial interleaved benchmark scorecard)
- Update: `project_telos`, `project_insight`, `project_lithos` (verify clean builds & CTests; no breakage)

- [ ] **Step 1: Run `telos verify` across all 14 modules in `project_dendron/telos/` and record exact VC/loop/slice-bounds totals (must be 100% verified, 0 diagnostics)**
- [ ] **Step 2: Run 5-trial interleaved Release (`-O3`, `"cpu": "generic"`) comparison between `build_telos/bench_dendron` (`DENDRON_USE_TELOS=ON` + `project_morphe`) and `build_notelos/bench_dendron` (`DENDRON_USE_TELOS=OFF` + `LITE3CPP_USE_TELOS=OFF`)**
  - Target: `>= 1.0x` geomean across all workloads and `allocs=0` on PEP/Lens hot paths. If any hot benchmark regresses below `0.95x`, profile and tighten the C-ABI boundary / Telos loop before finalizing.
- [ ] **Step 3: Downstream Smoke Verification**
  - `project_telos`: rebuild & `ctest --test-dir /home/darkfell/dev/project_telos/build --output-on-failure` (verify 18/18 PASS with bootstrap `OFF`).
  - `project_insight`: rebuild & `ctest --test-dir /home/darkfell/dev/project_insight/build --output-on-failure -j1` (verify 58/58 PASS).
  - `project_lithos`: verify `project_lithos` builds cleanly against updated `project_dendron` and passes its PEP/lens/active/synth tests.
- [ ] **Step 4: Update `project_dendron/README.md` with architecture, Telos verification metrics, and benchmark scorecard; commit & push `project_dendron` `main` to `origin/main`**
