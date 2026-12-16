# project_dendron

A zero-dependency C++20 (`-fno-rtti`, `-fno-exceptions` compatible) schema-validated flat-arena AST library, 3-tier validator, pass pipeline, and zero-copy execution engine, with a `lite3-cpp` binary/JSON wire codec.

## Architecture & Targets

| CMake Target | Dependencies | Flags | Responsibility |
|---|---|---|---|
| `dendron_core` | None (C++20 STL) | `-fno-rtti -fno-exceptions` | Flat-arena IR (`AstModule`, `AstBuilder`, `NodeView`), `Value`/`Type`, `SchemaRegistry`/`Schema`, 3-tier `Validator`, `PassManager`, `ExecutionEngine` |
| `dendron_dialects` | `dendron_core` | `-fno-rtti -fno-exceptions` | Standard composable dialects (`core.literal`, `core.logic`, `core.cmp`, `core.arith`, `core.control`) + handlers |
| `dendron_codec_lite3` | `dendron_core`, `lite3-cpp` | `-fno-rtti` | Direct binary `lite3cpp::Buffer` & JSON (`lite3_json`) AST/schema codecs with exception-free `Result<T>` boundary |

## Zero-Copy, Zero-Latency Guarantees

- **Zero heap allocations on steady-state evaluation**: verified by `test_zero_alloc` (`0` allocations across 1,000 `exec` + `eval` iterations).
- **Flat-arena IR**: relocatable 32-bit `NodeId` indices, contiguous `std::vector<char>` / `std::vector<uint8_t>` literal pools, 16-byte `NodeView` returning `std::span`s, immutable `std::shared_ptr<const AstModule>` for lock-free hot reload.
- **O(1) dense `OpId` dispatch**: flat function-pointer tables (no `std::function`, no virtuals, no hash maps, no RTTI) + 16-slot stack-allocated `EvalFrame`.
- **Zero-copy borrowed `Value`s**: `std::string_view` and `BytesView` with explicit `materialize()` only at async boundaries (`AsyncScheduler` / `core.control.delay`).

## Build & Test

```bash
cmake -S . -B build_rel -DCMAKE_BUILD_TYPE=Release
cmake --build build_rel -j
ctest --test-dir build_rel --output-on-failure
```

*(Override the `lite3-cpp` path with `-DLITE3CPP_DIR=/path/to/lite3-cpp` if not located at `../lib/lite3-cpp`.)*

## Reference Dialect Demos

- `./build_rel/pep_policy_demo` — Lithos-style PEP rules (JSON decode with `"ui"`, `PassManager`, binary `lite3cpp::Buffer` round-trip, zero-copy request reads, `AsyncScheduler` + `EvalFrame::materialize()`, `export_schema_json`)
- `./build_rel/genquery_demo` — Lithos-style GenQuery AST (Pass 1 index pushdown hint extractor + Pass 2 residual `ExecutionEngine` filter)
- `./build_rel/smt_lowering_demo` — Insight-style branch condition AST (`ConstantFoldPass` + SMT-LIB2 lowering pass)

## Documentation

- **Design Specification**: [docs/superpowers/specs/2026-12-15-project-dendron-design.md](docs/superpowers/specs/2026-12-15-project-dendron-design.md)
- **Implementation Plan**: [docs/superpowers/plans/2026-12-15-project-dendron.md](docs/superpowers/plans/2026-12-15-project-dendron.md)

## License

BSD 3-Clause License. See [LICENSE](LICENSE).
