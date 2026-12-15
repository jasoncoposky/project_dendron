#pragma once

#include "dendron/ast.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace dendron {

struct ChildSlot {
    std::string name;
    NodeCategory category = NodeCategory::Expr;
    TypeId expected_type = kTypeAny;
    bool optional = false;
};

struct ChildSpec {
    enum class Mode : uint8_t {
        Fixed = 0,
        Variadic = 1,
    };

    Mode mode = Mode::Fixed;
    std::vector<ChildSlot> slots;
    uint16_t min_count = 0;
    uint16_t max_count = 0;
    NodeCategory variadic_category = NodeCategory::Expr;
    TypeId variadic_type = kTypeAny;
};

struct AttrSpec {
    std::string name;
    TypeId expected_type = kTypeAny;
    bool required = false;
    std::optional<Value> default_value;
    std::vector<Value> allowed_values;
};

using DiagnosticSink = std::vector<Diagnostic>;
using TypeInferFn = TypeId (*)(NodeView node, std::span<const TypeId> child_types, DiagnosticSink& diags);
using ValidateFn = void (*)(NodeView node, DiagnosticSink& diags);

struct OpDef {
    OpId id = kInvalidOp;
    std::string name;
    std::string dialect_name;
    NodeCategory category = NodeCategory::Expr;
    ChildSpec children;
    std::vector<AttrSpec> attrs;
    TypeId return_type = kTypeVoid;
    TypeInferFn type_infer = nullptr;
    ValidateFn validator = nullptr;
    std::string description;
    std::vector<std::string> tags;

    const AttrSpec* find_attr_spec(std::string_view key) const noexcept;
    std::optional<size_t> find_slot_index(std::string_view slot_name) const noexcept;
};

struct DialectInfo {
    std::string name;
    uint32_t version = 1;
};

struct TypeInfo {
    TypeId id = kTypeVoid;
    std::string name;
    std::string dialect_name;
};

class SchemaRegistry;

class Schema {
private:
    struct PassKey {};

    struct TransparentStringHash {
        using is_transparent = void;

        size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }

        size_t operator()(const std::string& s) const noexcept {
            return std::hash<std::string_view>{}(s);
        }
    };

    using OpIndexMap = std::unordered_map<std::string, OpId, TransparentStringHash, std::equal_to<>>;
    using TypeIndexMap = std::unordered_map<std::string, TypeId, TransparentStringHash, std::equal_to<>>;

public:
    Schema(PassKey,
           std::vector<DialectInfo> dialects,
           std::vector<TypeInfo> custom_types,
           std::vector<OpDef> ops,
           OpIndexMap op_index,
           TypeIndexMap type_index,
           uint64_t fingerprint);

    Schema(const Schema&) = delete;
    Schema& operator=(const Schema&) = delete;
    Schema(Schema&&) = delete;
    Schema& operator=(Schema&&) = delete;

    std::optional<OpId> find_op(std::string_view name) const noexcept;
    const OpDef& op_def(OpId id) const noexcept {
        assert(id < ops_.size());
        return ops_[id];
    }
    size_t op_count() const noexcept { return ops_.size(); }
    const std::vector<OpDef>& ops() const noexcept { return ops_; }

    std::optional<TypeId> find_type(std::string_view name) const noexcept;
    std::string_view type_name(TypeId id) const noexcept;
    const std::vector<TypeInfo>& custom_types() const noexcept { return custom_types_; }
    const std::vector<DialectInfo>& dialects() const noexcept { return dialects_; }

    uint64_t fingerprint() const noexcept { return fingerprint_; }

private:
    friend class SchemaRegistry;

    std::vector<DialectInfo> dialects_;
    std::vector<TypeInfo> custom_types_;
    std::vector<OpDef> ops_;
    OpIndexMap op_index_;
    TypeIndexMap type_index_;
    uint64_t fingerprint_ = 0;
};

class OpBuilder {
public:
    OpBuilder& child(std::string name, NodeCategory cat, TypeId expected_type, bool optional = false);
    OpBuilder& variadic_children(uint16_t min_count, uint16_t max_count, NodeCategory cat, TypeId expected_type);
    OpBuilder& attr(std::string name,
                    TypeId expected_type,
                    bool required = false,
                    std::optional<Value> default_val = std::nullopt,
                    std::vector<Value> allowed_values = {});
    OpBuilder& returns(TypeId type);
    OpBuilder& type_infer(TypeInferFn fn);
    OpBuilder& validator(ValidateFn fn);
    OpBuilder& description(std::string desc);
    OpBuilder& tag(std::string t);

private:
    friend class DialectBuilder;

    OpBuilder(SchemaRegistry* registry, size_t op_index) noexcept
        : registry_(registry), op_index_(op_index) {}

    SchemaRegistry* registry_ = nullptr;
    size_t op_index_ = 0;
};

class DialectBuilder {
public:
    OpBuilder op(std::string name, NodeCategory category);
    TypeId opaque_type(std::string name);

private:
    friend class SchemaRegistry;

    DialectBuilder(SchemaRegistry* registry, std::string dialect_name) noexcept
        : registry_(registry), dialect_name_(std::move(dialect_name)) {}

    SchemaRegistry* registry_ = nullptr;
    std::string dialect_name_;
};

class SchemaRegistry {
public:
    DialectBuilder dialect(std::string name, uint32_t version = 1);
    Result<std::shared_ptr<const Schema>> freeze() const;

private:
    friend class DialectBuilder;
    friend class OpBuilder;

    std::vector<DialectInfo> dialects_;
    std::vector<TypeInfo> custom_types_;
    std::vector<OpDef> ops_;
    uint32_t next_custom_type_id_ = kFirstCustomType;
};

}  // namespace dendron
