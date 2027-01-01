# Implementation Plan: Specular Dual-Loop Model Checking in `project_dendron` (Stage S0) & `project_lithos` `lithos_lease.telos` Pilot (Stage S1)

**Date:** 2027-01-01
**Architecture:** Unified proving plane inside **`project_dendron`** (`dendron_modelcheck` + `dendron.protocol@1` + `tools/specular/`), inherited transitively by **`project_telos`**, **`project_lithos`**, **`project_morphekv`**, **`project_morphekvg`**, **`irods_database_plugin_morphekvg`**, and **`project_prisma`**.
**Replay Target:** **Telos IR v7 AST `.telos` `@test` modules** executed natively by `telos ws test` and checked by `telos ws verify`.

---

## Stage S0: `project_dendron` — `dendron_modelcheck`, `dendron.protocol@1`, `trace_sink.hpp` & `specular_run.py`

**Files to Create / Update in `/home/darkfell/dev/project_dendron`:**
1. `include/dendron/modelcheck_tla.hpp` & `src/modelcheck/modelcheck_tla.cpp` (`dendron_modelcheck` static lib):
   - Frozen `dendron.protocol@1` dialect (`spec`, `var`, `action`, `invariant`, `liveness`, `cfg`).
   - Deterministic TLA+ `.tla`, `.cfg`, and Loop-A `Trace.tla`/`Trace.cfg` emitter walking `dendron::NodeView`.
   - TLC counterexample parser (`parse_tlc_counterexample`) → deterministic **Telos IR v7 `.telos` `@test` module lowerer** (`emit_telos_replay_module`).
2. `include/dendron/trace_sink.hpp`:
   - Zero-overhead opt-in NDJSON trace emitter (`SPECULAR_TRACE_FILE` env var; atomic fast-path when disabled).
3. `tools/specular/fetch_tla2tools.sh` & `tools/specular/specular_run.py`:
   - Downloads & caches official `tla2tools.jar` into gitignored `tools/specular/cache/tla2tools.jar`.
   - `--mode check` (TLC model check + JSON report + counterexample extraction).
   - `--mode validate-trace` (NDJSON → `<Name>TraceData.tla` + anti-vacuity action-coverage guard + TLC trace validation).
   - `--mode emit-telos-replay` (lowers TLC counterexample JSON + binding spec → `.telos` IR v7 `@test` module).
4. `CMakeLists.txt` & `.gitignore`:
   - Add `dendron_modelcheck` library (built with `-fno-rtti -fno-exceptions -Wall -Wextra` matching `dendron_core` / `dendron_dialects`) and `test_modelcheck_tla` CTest.
   - Ignore `tools/specular/cache/`.
5. `tests/test_modelcheck_tla.cpp`:
   - Exercises `dendron.protocol@1` validation, TLA+ emission, real TLC PASS on a sound protocol, real TLC VIOLATION on an intentionally buggy protocol → counterexample parsed → lowered to a **Telos IR v7 `.telos` `@test` module** → executed by `/home/darkfell/dev/project_telos/build/telos`, and real `TraceSink` NDJSON → Loop A TLC trace validation + anti-vacuity rejection test.

**Exit Gate (Stage S0):**
- `cmake --build build -j$(nproc)` (`0` warnings), `ctest --test-dir build --output-on-failure` (`100%` PASS including `test_modelcheck_tla`), Spec + Code Review `APPROVED`.

---

## Stage S1 (Pilot): `project_lithos` `lithos_lease.telos` Dual-Loop Verification + `project_telos` Transitive Bridge

**Goals:**
1. Inspect `project_lithos/telos/modules/lithos_lease.telos` and `project_lithos/src/lease_manager.cpp`; ensure all lease conflict, epoch-fencing, recall, expiry, and writer-validation transition rules live cleanly as Z3-verified Telos ASTs in `lithos_lease.telos`.
2. Express the `LeaseManager` protocol as a **`dendron.protocol@1`** spec in `project_lithos/specs/tla/` (emitting `LeaseManager.tla`, `LeaseManager.cfg`, `LeaseManagerTrace.tla`), modeling competing protocol heads (S3 / FUSE / iRODS) issuing `AcquireRead`, `AcquireWrite`, `UpgradeWrite`, `InitiateRecall`, `AckRecall`, `ExpireLease`, `ReleaseLease`, and `WriteWithEpoch`.
3. Add zero-overhead `dendron::trace::TraceSink` NDJSON trace emission to `LeaseManager` transitions (`SPECULAR_TRACE_FILE`).
4. Run **Loop A (TLC Trace Validation)** over traces emitted by real `project_lithos` lease tests with anti-vacuity 100% action-coverage verification.
5. Run **Loop B (Exhaustive TLC Model Checking)** over all safety invariants (`LeaseMutualExclusion`, `MonotonicWriterEpoch`, `NoStaleEpochCommit`, `RecallSafety`) and liveness (`RecallEventuallyCompletes`).
6. Verify **Counterexample → Telos AST `@test` replay** on both a seeded fault-injection mutation (proving the pipeline catches a real missing-fence bug and generates a failing `.telos` replay test in `telos ws test`) and the fixed `lithos_lease.telos` (proving `telos ws verify` + `telos ws test` + TLC check + Trace Validation ALL pass `100%`).
7. Expose `project_telos` transitive bridge (`telos ws modelcheck` / `tools/modelcheck` wrapper invoking `project_dendron/tools/specular/specular_run.py`) so every Telos workspace inherits horizontal model checking from Dendron.

**Exit Gate (Stage S1):**
- `project_lithos`: `telos ws verify` (`0` failed VCs), `telos ws test` (`100%` PASS including replay tests), `specular_run.py --mode check` (`PASS`), `specular_run.py --mode validate-trace` (`PASS`, 100% action coverage), and `ctest` (`100%` PASS).
- Spec + Code Review `APPROVED`, committed & pushed cleanly.
