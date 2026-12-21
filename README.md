# project_dendron

A zero-dependency C++20 (`-fno-rtti`, `-fno-exceptions` compatible) schema-validated flat-arena AST library, 3-tier validator, pass pipeline, and zero-copy execution engine, with a `lite3-cpp` binary/JSON wire codec.

## Architecture & Targets

| CMake Target | Dependencies | Flags | Responsibility |
|---|---|---|---|
| `dendron_core` | None (C++20 STL) | `-fno-rtti -fno-exceptions` | Flat-arena IR (`AstModule`, `AstBuilder`, `NodeView`), `Value`/`Type`, `SchemaRegistry`/`Schema`, 3-tier `Validator`, `PassManager`, `ExecutionEngine` |
| `dendron_dialects` | `dendron_core` | `-fno-rtti -fno-exceptions` | Standard composable dialects (`core.literal`, `core.logic`, `core.cmp`, `core.arith`, `core.control`), handlers, and computed-goto `BytecodeVM` |
| `dendron_codec_lite3` | `dendron_core`, `lite3-cpp` | `-fno-rtti` | Direct binary `lite3cpp::Buffer` & JSON (`lite3_json`) AST/schema codecs with exception-free `Result<T>` boundary |
| `dendron_lens_lite3` | `dendron_dialects`, `dendron_codec_lite3` | `-fno-rtti` | Zero-copy `lite3.lens@1` dialect & `CompiledLens` (`BufferView` → `Buffer` redaction, projection, and schema migration) |
| `dendron_active_lite3` | `dendron_lens_lite3` | `-fno-rtti` | Zero-copy Active Objects (`lite3.active@1` dialect, compile-time mixins & property inlining, `ActiveType`, `create_object`, `validate`, `eval_property`, `can_transition`, `invoke_method`, `migrate`, `ActiveTypeRegistry`, `ActiveEnvelope`) |
| `dendron_smt_z3` *(optional)* | `dendron_dialects`, `libz3` | `-fno-rtti` | Built when `DENDRON_ENABLE_Z3=ON` and `libz3` is found; lowers `core.*` expressions + extensible `DialectExprLowerer` callbacks to Z3, including exact wildcard glob & CSV regex lowering and SAT model extraction |
| `dendron_active_z3` *(optional)* | `dendron_active_lite3`, `dendron_smt_z3` | `-fno-rtti` | Built when `dendron_smt_z3` is enabled; Z3 `ActiveTypeVerifier` (SAT, symbolic `lite3.lens@1` execution, inductive invariant preservation, transition safety, `v1 → v2` migration soundness) |

## Zero-Copy, Zero-Latency Guarantees

- **Zero heap allocations on steady-state evaluation**: verified by `test_zero_alloc` (`0` allocations across 1,000 `exec` + `eval` iterations).
- **Flat-arena IR**: relocatable 32-bit `NodeId` indices, contiguous `std::vector<char>` / `std::vector<uint8_t>` literal pools, 16-byte `NodeView` returning `std::span`s, immutable `std::shared_ptr<const AstModule>` for lock-free hot reload.
- **O(1) dense `OpId` dispatch & Computed-Goto `BytecodeVM`**: flat function-pointer tables (no `std::function`, no virtuals, no hash maps, no RTTI), 16-slot stack-allocated `EvalFrame`, 8-byte bytecode instructions with constant/local superinstructions and inverted `for_each` loops (**4.8M PEP evals/s**, **10.8M GenQuery rows/s**).
- **Zero-copy borrowed `Value`s**: `std::string_view` and `BytesView` pointing directly into `lite3cpp::BufferView`s with explicit `materialize()` only at async boundaries (`AsyncScheduler` / `core.control.delay`).

## Build, Test & Benchmark

```bash
cmake -S . -B build_rel -DCMAKE_BUILD_TYPE=Release \
  -DDENDRON_ENABLE_LTO=ON -DDENDRON_ENABLE_NATIVE_ARCH=ON
cmake --build build_rel -j
ctest --test-dir build_rel --output-on-failure
./build_rel/bench_dendron
```

*(Override the `lite3-cpp` path with `-DLITE3CPP_DIR=/path/to/lite3-cpp` if not located at `../lib/lite3-cpp`. Set `-DDENDRON_ENABLE_Z3=OFF` to skip `dendron_smt_z3`.)*

## Reference Dialect Demos

- `./build_rel/pep_policy_demo` — Lithos-style PEP rules (JSON decode with `"ui"`, `PassManager`, binary `lite3cpp::Buffer` round-trip, zero-copy request reads, `AsyncScheduler` + `EvalFrame::materialize()`, `export_schema_json`)
- `./build_rel/genquery_demo` — Lithos-style GenQuery AST (Pass 1 index pushdown hint extractor + Pass 2 residual `ExecutionEngine` filter)
- `./build_rel/smt_lowering_demo` — Insight-style branch condition AST (`ConstantFoldPass` + SMT-LIB2 lowering pass)

## Documentation

- **Active-Data Substrate Vision & Roadmap**: [docs/research/2026-12-18-active-data-substrate-vision.md](docs/research/2026-12-18-active-data-substrate-vision.md)
- **Direction #2 Design Spec (Zero-Copy Active Objects)**: [docs/superpowers/specs/2026-12-20-active-objects-design.md](docs/superpowers/specs/2026-12-20-active-objects-design.md)
- **Direction #2 Implementation Plan**: [docs/superpowers/plans/2026-12-20-active-objects-plan.md](docs/superpowers/plans/2026-12-20-active-objects-plan.md)
- **Design Specification**: [docs/superpowers/specs/2026-12-15-project-dendron-design.md](docs/superpowers/specs/2026-12-15-project-dendron-design.md)
- **Implementation Plan**: [docs/superpowers/plans/2026-12-15-project-dendron.md](docs/superpowers/plans/2026-12-15-project-dendron.md)

## License

BSD 3-Clause License. See [LICENSE](LICENSE).
