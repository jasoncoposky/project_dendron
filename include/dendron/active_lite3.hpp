#pragma once

#include "dendron/ast.hpp"
#include "dendron/bytecode.hpp"
#include "dendron/engine.hpp"
#include "dendron/lens_lite3.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"

#include "buffer.hpp"
#include "utils/hash.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace dendron {

namespace detail {

struct TransparentStringHash {
    using is_transparent = void;

    size_t operator()(std::string_view sv) const noexcept {
        return std::hash<std::string_view>{}(sv);
    }

    size_t operator()(const std::string& s) const noexcept {
        return std::hash<std::string_view>{}(s);
    }
};

}  // namespace detail

inline constexpr uint16_t kActiveContextHostSlot = 1;

struct ActiveContext {
    lite3cpp::BufferView old_in;
    lite3cpp::BufferView new_in;
};

struct FieldSpec {
    std::string name;               // Supports dotted paths, e.g. "meta.region"
    TypeId type = kTypeAny;         // kTypeInt64, kTypeFloat64, kTypeBool, kTypeString, kTypeBytes, kTypeMap, kTypeList, kTypeAny
    bool required = false;
    std::vector<std::string> enum_values;  // Non-empty constrains kTypeString values
    std::optional<int64_t> min_i64;
    std::optional<int64_t> max_i64;
    std::optional<double> min_f64;
    std::optional<double> max_f64;
};

struct ActiveMethodDef {
    std::string name;
    std::shared_ptr<const AstModule> precondition;  // Optional Expr over (self, ctx)
    std::shared_ptr<const AstModule> body;          // Required Stmt (lite3.lens@1 transform)
    std::string description;
};

struct ActiveTypeDef {
    std::string name;               // e.g. "lithos.Branch", "clinical.Study"
    std::string version = "1";      // e.g. "1", "2026.1"
    std::string description;
    std::vector<std::string> mixins;  // Optional trait/base type refs ("name@ver") flattened at compile time
    std::vector<FieldSpec> fields;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> invariants;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> properties;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> transition_guards;
    std::optional<ActiveMethodDef> constructor;  // Optional create_object(args_ctx -> out_buf) initializer
    std::vector<ActiveMethodDef> methods;
    std::vector<std::pair<std::string, std::shared_ptr<const AstModule>>> migrations;  // from_version -> lens
};

struct ActiveValidationResult {
    bool ok = true;
    ErrorCode error = ErrorCode::Ok;
    std::string check_name;  // Field name, invariant name, guard name, or method name
    std::string detail;
};

/// Registers `lite3.active@1` ops on top of `SchemaRegistry` (caller also registers `core.*` + `lite3.lens@1`
/// or uses `default_active_schema()`).
void register_lite3_active_dialect(SchemaRegistry& reg);

/// Returns a frozen Schema containing `core.*` + `lite3.lens@1` + `lite3.active@1`.
std::shared_ptr<const Schema> default_active_schema();

/// Binds all `lite3.active.*` handlers onto `ExecutionEngine` (also calls `bind_lite3_lens_handlers`).
void bind_lite3_active_handlers(ExecutionEngine& engine, const Schema& schema);

/// Compile-time pass that inlines `lite3.active.prop`, `lite3.active.old_prop`, and `lite3.active.new_prop`
/// AST subtrees into callers, rewriting `lite3.lens.get`/`has` -> `lite3.active.old_*`/`new_*` as needed.
Result<AstModule> inline_active_properties(
    const AstModule& mod,
    const Schema& schema,
    const std::unordered_map<std::string, std::shared_ptr<const AstModule>>& props);

class ActiveTypeRegistry;

/// Immutable, thread-safe compiled Active Object type with pre-hashed shape specs and BytecodeVM programs.
class ActiveType {
public:
    ActiveType(const ActiveType&) = delete;
    ActiveType& operator=(const ActiveType&) = delete;
    ActiveType(ActiveType&&) = delete;
    ActiveType& operator=(ActiveType&&) = delete;

    static Result<std::shared_ptr<const ActiveType>> compile(
        const ActiveTypeDef& def,
        const ActiveTypeRegistry* mixin_registry = nullptr,
        std::shared_ptr<const Schema> schema = nullptr,
        ExecLimits limits = {});

    static Result<std::shared_ptr<const ActiveType>> compile_json(
        std::string_view json,
        const ActiveTypeRegistry* mixin_registry = nullptr,
        std::shared_ptr<const Schema> schema = nullptr,
        ExecLimits limits = {});

    static Result<std::shared_ptr<const ActiveType>> compile_lite3(
        const lite3cpp::Buffer& buf,
        const ActiveTypeRegistry* mixin_registry = nullptr,
        std::shared_ptr<const Schema> schema = nullptr,
        ExecLimits limits = {});

    Result<std::string> encode_json() const;
    Result<void> encode_lite3(lite3cpp::Buffer& out) const;
    std::string export_schema_json() const;

    const std::string& name() const noexcept { return def_.name; }
    const std::string& version() const noexcept { return def_.version; }
    const std::string& qualified_name() const noexcept { return qualified_name_; }
    const std::string& description() const noexcept { return def_.description; }
    uint64_t type_fingerprint() const noexcept { return type_fingerprint_; }
    const ActiveTypeDef& def() const noexcept { return def_; }
    const ActiveTypeDef& flattened_def() const noexcept { return flattened_def_; }
    const std::shared_ptr<const Schema>& schema() const noexcept { return schema_; }
    const ExecLimits& limits() const noexcept { return limits_; }
    const std::vector<FieldSpec>& fields() const noexcept { return flattened_def_.fields; }
    [[nodiscard]] size_t max_program_bytecode_ops() const noexcept;
    [[nodiscard]] size_t total_bytecode_ops() const noexcept;

    ActiveValidationResult create_object(lite3cpp::Buffer& out,
                                         EvalFrame& frame,
                                         lite3cpp::BufferView args_ctx = {},
                                         bool stamp_type_tags = true) const noexcept;

    ActiveValidationResult validate_shape(lite3cpp::BufferView view) const noexcept;

    ActiveValidationResult validate(lite3cpp::BufferView view,
                                    EvalFrame& frame,
                                    lite3cpp::BufferView ctx = {}) const noexcept;

    ExecResult eval_property(lite3cpp::BufferView view,
                             std::string_view prop_name,
                             EvalFrame& frame,
                             lite3cpp::BufferView ctx = {}) const noexcept;

    ActiveValidationResult can_transition(lite3cpp::BufferView old_view,
                                          lite3cpp::BufferView new_view,
                                          EvalFrame& frame,
                                          lite3cpp::BufferView ctx = {}) const noexcept;

    ActiveValidationResult invoke_method(lite3cpp::BufferView old_view,
                                         std::string_view method_name,
                                         lite3cpp::Buffer& out,
                                         EvalFrame& frame,
                                         lite3cpp::BufferView ctx = {}) const noexcept;

    ActiveValidationResult migrate(lite3cpp::BufferView old_view,
                                   std::string_view from_version,
                                   lite3cpp::Buffer& out,
                                   EvalFrame& frame,
                                   lite3cpp::BufferView ctx = {}) const noexcept;

private:
    struct CompiledFieldSpec {
        FieldSpec spec;
        std::vector<std::string> segments;
        std::vector<lite3cpp::HashedKey> hashed_segments;
    };

    struct CompiledNamedProgram {
        std::string name;
        std::shared_ptr<const AstModule> ast;
        std::shared_ptr<const BytecodeProgram> program;
    };

    struct CompiledMethod {
        std::string name;
        std::string description;
        std::shared_ptr<const AstModule> precondition_ast;
        std::shared_ptr<const BytecodeProgram> precondition;
        std::shared_ptr<const AstModule> body_ast;
        std::shared_ptr<const BytecodeProgram> body;
    };

    ActiveType() = default;

    ActiveTypeDef def_;
    ActiveTypeDef flattened_def_;
    std::string qualified_name_;
    uint64_t type_fingerprint_ = 0;
    std::shared_ptr<const Schema> schema_;
    std::shared_ptr<const ExecutionEngine> engine_;
    ExecLimits limits_{};

    std::vector<CompiledFieldSpec> compiled_fields_;
    std::vector<CompiledNamedProgram> compiled_invariants_;
    std::vector<CompiledNamedProgram> compiled_properties_;
    std::unordered_map<std::string, size_t, detail::TransparentStringHash, std::equal_to<>> property_index_;
    std::vector<CompiledNamedProgram> compiled_guards_;
    std::optional<CompiledMethod> compiled_constructor_;
    std::vector<CompiledMethod> compiled_methods_;
    std::unordered_map<std::string, size_t, detail::TransparentStringHash, std::equal_to<>> method_index_;
    std::vector<CompiledNamedProgram> compiled_migrations_;
    std::unordered_map<std::string, size_t, detail::TransparentStringHash, std::equal_to<>> migration_index_;
};

/// Thread-safe registry mapping name@version, fingerprint, and latest name -> ActiveType.
class ActiveTypeRegistry {
public:
    ActiveTypeRegistry() = default;
    ActiveTypeRegistry(const ActiveTypeRegistry&) = delete;
    ActiveTypeRegistry& operator=(const ActiveTypeRegistry&) = delete;

    bool register_type(std::shared_ptr<const ActiveType> type);
    bool unregister_type(std::string_view name, std::string_view version);

    std::shared_ptr<const ActiveType> find_by_name_version(std::string_view name_version) const;
    std::shared_ptr<const ActiveType> find_by_name_version(std::string_view name,
                                                           std::string_view version) const;
    std::shared_ptr<const ActiveType> find_latest(std::string_view name) const;
    std::shared_ptr<const ActiveType> find_by_fingerprint(uint64_t fp) const;
    std::shared_ptr<const ActiveType> resolve_from_buffer(lite3cpp::BufferView view) const;
    std::vector<std::shared_ptr<const ActiveType>> list_types() const;
    size_t size() const;
    void clear();

private:
    mutable std::shared_mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<const ActiveType>, detail::TransparentStringHash, std::equal_to<>>
        by_name_ver_;
    std::unordered_map<uint64_t, std::shared_ptr<const ActiveType>> by_fp_;
    std::unordered_map<std::string, std::shared_ptr<const ActiveType>, detail::TransparentStringHash, std::equal_to<>>
        latest_by_name_;
};

struct UnpackedEnvelope {
    std::shared_ptr<const ActiveType> type;
    std::vector<lite3cpp::BufferView> items;
};

/// Self-carrying content-addressed wire envelope for cross-zone Active Object transport.
class ActiveEnvelope {
public:
    static Result<void> pack_single(const ActiveType& type,
                                    lite3cpp::BufferView data,
                                    lite3cpp::Buffer& out);

    static Result<void> pack_batch(const ActiveType& type,
                                   std::span<const lite3cpp::BufferView> items,
                                   lite3cpp::Buffer& out);

    static Result<void> unpack(lite3cpp::BufferView env,
                               ActiveTypeRegistry& registry,
                               UnpackedEnvelope& out);
};

}  // namespace dendron
