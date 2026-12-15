#include "dendron/schema.hpp"
#include "test_main.hpp"

#include <string>
#include <vector>

using namespace dendron;

namespace {

TypeId dummy_infer(NodeView /*node*/, std::span<const TypeId> child_types, DiagnosticSink& /*diags*/) {
    return child_types.empty() ? kTypeVoid : child_types[0];
}

void dummy_validate(NodeView /*node*/, DiagnosticSink& diags) {
    diags.push_back(Diagnostic{Severity::Warning, ErrorCode::Ok, "checked", kInvalidNode, {}});
}

void register_dialect_a(SchemaRegistry& reg) {
    auto a = reg.dialect("alpha", 2);
    TypeId ctx_t = a.opaque_type("alpha.context");

    a.op("alpha.make_ctx", NodeCategory::Expr)
        .attr("mode", kTypeString, true, Value::from_string("fast"),
              {Value::from_string("fast"), Value::from_string("safe")})
        .attr("retries", kTypeInt64, false, Value::from_i64(3))
        .returns(ctx_t)
        .description("Constructs an alpha context")
        .tag("pure")
        .tag("alpha");

    a.op("alpha.select", NodeCategory::Expr)
        .child("cond", NodeCategory::Expr, kTypeBool)
        .child("then_val", NodeCategory::Expr, kTypeAny)
        .child("else_val", NodeCategory::Expr, kTypeAny, true)
        .returns(kTypeAny)
        .type_infer(&dummy_infer)
        .validator(&dummy_validate);
}

void register_dialect_b(SchemaRegistry& reg) {
    auto b = reg.dialect("beta", 1);
    TypeId pkt_t = b.opaque_type("beta.packet");

    b.op("beta.emit", NodeCategory::Stmt)
        .variadic_children(1, 8, NodeCategory::Expr, pkt_t)
        .attr("priority", kTypeInt64, false, Value::from_i64(0))
        .returns(kTypeStmt);
}

}  // namespace

TEST(schema_registration_lookup_and_helpers) {
    SchemaRegistry reg;
    auto core = reg.dialect("core", 1);
    TypeId req_type = core.opaque_type("http.request");
    TypeId resp_type = core.opaque_type("http.response");

    ASSERT_TRUE(req_type >= kFirstCustomType);
    ASSERT_EQ(resp_type, static_cast<TypeId>(req_type + 1));

    // Verify Value materialization in AttrSpec (backing string mutated before freeze)
    std::string transient_default = "GET";
    std::string transient_allowed = "POST";

    core.op("core.fetch", NodeCategory::Expr)
        .child("request", NodeCategory::Expr, req_type)
        .child("fallback", NodeCategory::Expr, resp_type, true)
        .attr("method",
              kTypeString,
              true,
              Value::from_string_view(transient_default),
              {Value::from_string_view(transient_default), Value::from_string_view(transient_allowed)})
        .attr("timeout_ms", kTypeInt64, false, Value::from_i64(5000))
        .returns(resp_type)
        .type_infer(&dummy_infer)
        .validator(&dummy_validate)
        .description("Executes an HTTP request")
        .tag("io")
        .tag("network");

    core.op("core.block", NodeCategory::Stmt)
        .variadic_children(0, 1024, NodeCategory::Stmt, kTypeStmt)
        .returns(kTypeStmt)
        .description("Statement block");

    transient_default = "XXX";
    transient_allowed = "YYYY";

    auto res = reg.freeze();
    ASSERT_TRUE(res.ok());
    const auto& schema = *res.value();

    // Dialects & custom types
    ASSERT_EQ(schema.dialects().size(), size_t{1});
    ASSERT_EQ(schema.dialects()[0].name, "core");
    ASSERT_EQ(schema.dialects()[0].version, 1u);

    ASSERT_EQ(schema.custom_types().size(), size_t{2});
    ASSERT_EQ(schema.custom_types()[0].id, req_type);
    ASSERT_EQ(schema.custom_types()[0].name, "http.request");
    ASSERT_EQ(schema.custom_types()[0].dialect_name, "core");
    ASSERT_EQ(schema.custom_types()[1].id, resp_type);
    ASSERT_EQ(schema.custom_types()[1].name, "http.response");

    // Dense OpIds and op lookup
    ASSERT_EQ(schema.op_count(), size_t{2});
    ASSERT_EQ(schema.ops().size(), size_t{2});
    ASSERT_EQ(schema.ops()[0].id, OpId{0});
    ASSERT_EQ(schema.ops()[1].id, OpId{1});

    auto fetch_id = schema.find_op("core.fetch");
    auto block_id = schema.find_op("core.block");
    ASSERT_TRUE(fetch_id.has_value());
    ASSERT_TRUE(block_id.has_value());
    ASSERT_FALSE(schema.find_op("core.nonexistent").has_value());

    const OpDef& fetch = schema.op_def(*fetch_id);
    ASSERT_EQ(fetch.id, *fetch_id);
    ASSERT_EQ(fetch.name, "core.fetch");
    ASSERT_EQ(fetch.dialect_name, "core");
    ASSERT_EQ(fetch.category, NodeCategory::Expr);
    ASSERT_EQ(fetch.return_type, resp_type);
    ASSERT_EQ(fetch.description, "Executes an HTTP request");
    ASSERT_EQ(fetch.tags.size(), size_t{2});
    ASSERT_EQ(fetch.tags[0], "io");
    ASSERT_EQ(fetch.tags[1], "network");
    ASSERT_EQ(fetch.type_infer, &dummy_infer);
    ASSERT_EQ(fetch.validator, &dummy_validate);

    // Fixed child slots & find_slot_index
    ASSERT_EQ(fetch.children.mode, ChildSpec::Mode::Fixed);
    ASSERT_EQ(fetch.children.slots.size(), size_t{2});
    ASSERT_EQ(fetch.find_slot_index("request"), std::optional<size_t>{0});
    ASSERT_EQ(fetch.find_slot_index("fallback"), std::optional<size_t>{1});
    ASSERT_FALSE(fetch.find_slot_index("missing").has_value());
    ASSERT_FALSE(fetch.children.slots[0].optional);
    ASSERT_TRUE(fetch.children.slots[1].optional);
    ASSERT_EQ(fetch.children.slots[0].expected_type, req_type);
    ASSERT_EQ(fetch.children.slots[1].expected_type, resp_type);

    // Attr specs & find_attr_spec + materialized values
    const AttrSpec* method_attr = fetch.find_attr_spec("method");
    ASSERT_TRUE(method_attr != nullptr);
    ASSERT_EQ(method_attr->expected_type, kTypeString);
    ASSERT_TRUE(method_attr->required);
    ASSERT_TRUE(method_attr->default_value.has_value());
    ASSERT_EQ(method_attr->default_value->as_string_view(), "GET");
    ASSERT_EQ(method_attr->allowed_values.size(), size_t{2});
    ASSERT_EQ(method_attr->allowed_values[0].as_string_view(), "GET");
    ASSERT_EQ(method_attr->allowed_values[1].as_string_view(), "POST");

    const AttrSpec* timeout_attr = fetch.find_attr_spec("timeout_ms");
    ASSERT_TRUE(timeout_attr != nullptr);
    ASSERT_FALSE(timeout_attr->required);
    ASSERT_TRUE(timeout_attr->default_value.has_value());
    ASSERT_EQ(timeout_attr->default_value->as_i64(), 5000);
    ASSERT_TRUE(fetch.find_attr_spec("unknown") == nullptr);

    // Variadic op
    const OpDef& block = schema.op_def(*block_id);
    ASSERT_EQ(block.children.mode, ChildSpec::Mode::Variadic);
    ASSERT_EQ(block.children.min_count, uint16_t{0});
    ASSERT_EQ(block.children.max_count, uint16_t{1024});
    ASSERT_EQ(block.children.variadic_category, NodeCategory::Stmt);
    ASSERT_EQ(block.children.variadic_type, kTypeStmt);
    ASSERT_FALSE(block.find_slot_index("anything").has_value());

    // Built-in and custom type lookup & naming
    ASSERT_EQ(schema.type_name(kTypeVoid), "void");
    ASSERT_EQ(schema.type_name(kTypeAny), "any");
    ASSERT_EQ(schema.type_name(kTypeBool), "bool");
    ASSERT_EQ(schema.type_name(kTypeInt64), "int64");
    ASSERT_EQ(schema.type_name(kTypeFloat64), "float64");
    ASSERT_EQ(schema.type_name(kTypeString), "string");
    ASSERT_EQ(schema.type_name(kTypeBytes), "bytes");
    ASSERT_EQ(schema.type_name(kTypeList), "list");
    ASSERT_EQ(schema.type_name(kTypeMap), "map");
    ASSERT_EQ(schema.type_name(kTypeStmt), "stmt");
    ASSERT_EQ(schema.type_name(req_type), "http.request");
    ASSERT_EQ(schema.type_name(resp_type), "http.response");
    ASSERT_EQ(schema.type_name(static_cast<TypeId>(999)), "unknown");

    ASSERT_EQ(schema.find_type("void"), std::optional<TypeId>{kTypeVoid});
    ASSERT_EQ(schema.find_type("any"), std::optional<TypeId>{kTypeAny});
    ASSERT_EQ(schema.find_type("bool"), std::optional<TypeId>{kTypeBool});
    ASSERT_EQ(schema.find_type("int64"), std::optional<TypeId>{kTypeInt64});
    ASSERT_EQ(schema.find_type("float64"), std::optional<TypeId>{kTypeFloat64});
    ASSERT_EQ(schema.find_type("string"), std::optional<TypeId>{kTypeString});
    ASSERT_EQ(schema.find_type("bytes"), std::optional<TypeId>{kTypeBytes});
    ASSERT_EQ(schema.find_type("list"), std::optional<TypeId>{kTypeList});
    ASSERT_EQ(schema.find_type("map"), std::optional<TypeId>{kTypeMap});
    ASSERT_EQ(schema.find_type("stmt"), std::optional<TypeId>{kTypeStmt});
    ASSERT_EQ(schema.find_type("http.request"), std::optional<TypeId>{req_type});
    ASSERT_EQ(schema.find_type("http.response"), std::optional<TypeId>{resp_type});
    ASSERT_FALSE(schema.find_type("no.such.type").has_value());

    // Verify callbacks work
    DiagnosticSink sink;
    std::vector<TypeId> child_types = {kTypeInt64};
    ASSERT_EQ(fetch.type_infer(NodeView{}, child_types, sink), kTypeInt64);
    fetch.validator(NodeView{}, sink);
    ASSERT_EQ(sink.size(), size_t{1});
}

TEST(schema_fingerprint_order_independence_and_sensitivity) {
    SchemaRegistry reg_ab;
    register_dialect_a(reg_ab);
    register_dialect_b(reg_ab);
    auto schema_ab = reg_ab.freeze();
    ASSERT_TRUE(schema_ab.ok());

    SchemaRegistry reg_ba;
    register_dialect_b(reg_ba);
    register_dialect_a(reg_ba);
    auto schema_ba = reg_ba.freeze();
    ASSERT_TRUE(schema_ba.ok());

    // Registration order (A, B) vs (B, A) produces the exact same fingerprint,
    // even though opaque TypeIds were assigned in opposite numeric order!
    ASSERT_NE(schema_ab.value()->find_type("alpha.context"),
              schema_ba.value()->find_type("alpha.context"));
    ASSERT_NE(schema_ab.value()->fingerprint(), uint64_t{0});
    ASSERT_EQ(schema_ab.value()->fingerprint(), schema_ba.value()->fingerprint());

    // Changing only description or tags does NOT change fingerprint
    {
        SchemaRegistry r1;
        auto d1 = r1.dialect("d", 1);
        d1.op("d.x", NodeCategory::Expr)
            .attr("a", kTypeInt64, true)
            .attr("b", kTypeString, false)
            .returns(kTypeInt64)
            .description("first doc")
            .tag("v1");
        auto s1 = r1.freeze();
        ASSERT_TRUE(s1.ok());

        SchemaRegistry r2;
        auto d2 = r2.dialect("d", 1);
        d2.op("d.x", NodeCategory::Expr)
            .attr("b", kTypeString, false)
            .attr("a", kTypeInt64, true)
            .returns(kTypeInt64)
            .description("completely different doc")
            .tag("v2");
        auto s2 = r2.freeze();
        ASSERT_TRUE(s2.ok());

        ASSERT_EQ(s1.value()->fingerprint(), s2.value()->fingerprint());
    }

    // Changing an op's return type changes fingerprint
    {
        SchemaRegistry r_mod;
        auto a = r_mod.dialect("alpha", 2);
        TypeId ctx_t = a.opaque_type("alpha.context");
        a.op("alpha.make_ctx", NodeCategory::Expr)
            .attr("mode", kTypeString, true, Value::from_string("fast"),
                  {Value::from_string("fast"), Value::from_string("safe")})
            .attr("retries", kTypeInt64, false, Value::from_i64(3))
            .returns(ctx_t);
        a.op("alpha.select", NodeCategory::Expr)
            .child("cond", NodeCategory::Expr, kTypeBool)
            .child("then_val", NodeCategory::Expr, kTypeAny)
            .child("else_val", NodeCategory::Expr, kTypeAny, true)
            .returns(kTypeInt64);  // changed from kTypeAny
        register_dialect_b(r_mod);

        auto s_mod = r_mod.freeze();
        ASSERT_TRUE(s_mod.ok());
        ASSERT_NE(s_mod.value()->fingerprint(), schema_ab.value()->fingerprint());
    }

    // Changing an attr changes fingerprint
    {
        SchemaRegistry r_mod;
        auto a = r_mod.dialect("alpha", 2);
        TypeId ctx_t = a.opaque_type("alpha.context");
        a.op("alpha.make_ctx", NodeCategory::Expr)
            .attr("mode", kTypeString, true, Value::from_string("fast"),
                  {Value::from_string("fast"), Value::from_string("strict")})  // changed enum
            .attr("retries", kTypeInt64, false, Value::from_i64(3))
            .returns(ctx_t);
        a.op("alpha.select", NodeCategory::Expr)
            .child("cond", NodeCategory::Expr, kTypeBool)
            .child("then_val", NodeCategory::Expr, kTypeAny)
            .child("else_val", NodeCategory::Expr, kTypeAny, true)
            .returns(kTypeAny);
        register_dialect_b(r_mod);

        auto s_mod = r_mod.freeze();
        ASSERT_TRUE(s_mod.ok());
        ASSERT_NE(s_mod.value()->fingerprint(), schema_ab.value()->fingerprint());
    }
}

TEST(schema_validation_rejects_errors) {
    // 1. Duplicate dialect name
    {
        SchemaRegistry reg;
        reg.dialect("core", 1);
        reg.dialect("core", 2);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DuplicateDefinition);
    }

    // 2. Duplicate op name (even across different dialects)
    {
        SchemaRegistry reg;
        auto a = reg.dialect("a", 1);
        auto b = reg.dialect("b", 1);
        a.op("shared.op", NodeCategory::Expr).returns(kTypeInt64);
        b.op("shared.op", NodeCategory::Expr).returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DuplicateDefinition);
    }

    // 3. Duplicate custom type name & collision with built-in type name
    {
        SchemaRegistry reg;
        auto a = reg.dialect("a", 1);
        a.opaque_type("a.handle");
        a.opaque_type("a.handle");
        a.opaque_type("int64");
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{2});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DuplicateDefinition);
        ASSERT_EQ(res.diagnostics()[1].code, ErrorCode::DuplicateDefinition);
    }

    // 4. Duplicate attr name within an op
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("key", kTypeString, true)
            .attr("key", kTypeInt64, false)
            .returns(kTypeVoid);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DuplicateDefinition);
    }

    // 5. Duplicate slot name within a fixed op
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .child("arg", NodeCategory::Expr, kTypeInt64)
            .child("arg", NodeCategory::Expr, kTypeInt64)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DuplicateDefinition);
    }

    // 6. Required slot after optional slot
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .child("first", NodeCategory::Expr, kTypeInt64, true)
            .child("second", NodeCategory::Expr, kTypeInt64, false)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::ArityMismatch);
    }

    // 7. Variadic min_count > max_count
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .variadic_children(5, 2, NodeCategory::Expr, kTypeInt64)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::ArityMismatch);
    }
}

TEST(schema_validation_rejects_empty_names) {
    // Empty dialect name
    {
        SchemaRegistry reg;
        reg.dialect("", 1);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // Empty custom type name
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.opaque_type("");
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // Empty op name
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("", NodeCategory::Expr).returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // Empty attr name
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("", kTypeString, true)
            .returns(kTypeVoid);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }

    // Empty fixed child slot name
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .child("", NodeCategory::Expr, kTypeInt64)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::DomainValidationFailed);
    }
}

TEST(schema_validation_rejects_unregistered_types_and_attr_mismatches) {
    constexpr TypeId kBogusType = 999;

    // Unregistered return_type
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr).returns(kBogusType);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::TypeMismatch);
    }

    // Unregistered fixed child slot expected_type
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .child("x", NodeCategory::Expr, kBogusType)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::TypeMismatch);
    }

    // Unregistered variadic_type
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .variadic_children(0, 4, NodeCategory::Expr, kBogusType)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::TypeMismatch);
    }

    // Unregistered attr expected_type
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("a", kBogusType, false)
            .returns(kTypeInt64);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::TypeMismatch);
    }

    // Mismatched attr default_value type
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("count", kTypeInt64, false, Value::from_string("not_an_int"))
            .returns(kTypeVoid);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::AttrTypeMismatch);
    }

    // Mismatched attr allowed_values entry type
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("mode", kTypeString, true, std::nullopt,
                  {Value::from_string("fast"), Value::from_i64(42)})
            .returns(kTypeVoid);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::AttrTypeMismatch);
    }

    // default_value not a member of allowed_values
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("mode", kTypeString, false, Value::from_string("turbo"),
                  {Value::from_string("fast"), Value::from_string("safe")})
            .returns(kTypeVoid);
        auto res = reg.freeze();
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics().size(), size_t{1});
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::EnumConstraintViolation);
    }

    // Valid: null default_value and kTypeAny attr with mixed allowed_values containing default
    {
        SchemaRegistry reg;
        auto d = reg.dialect("d", 1);
        d.op("d.op", NodeCategory::Expr)
            .attr("opt", kTypeInt64, false, Value::null())
            .attr("any_enum", kTypeAny, false, Value::from_i64(1),
                  {Value::from_i64(1), Value::from_string("two")})
            .returns(kTypeVoid);
        auto res = reg.freeze();
        ASSERT_TRUE(res.ok());
    }
}
