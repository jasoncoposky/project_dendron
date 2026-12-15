#include "dendron/ast.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <limits>
#include <string>
#include <type_traits>
#include <vector>

using namespace dendron;

static_assert(!std::is_copy_constructible_v<dendron::AstModule> &&
                  !std::is_copy_assignable_v<dendron::AstModule> &&
                  std::is_move_constructible_v<dendron::AstModule> &&
                  std::is_move_assignable_v<dendron::AstModule>,
              "AstModule must be move-only");

TEST(djb2_hash_constexpr_and_runtime) {
    constexpr uint32_t h_empty = djb2_hash("");
    ASSERT_EQ(h_empty, 5381u);

    constexpr uint32_t h_hello = djb2_hash("hello");
    std::string rt = "hello";
    ASSERT_EQ(h_hello, djb2_hash(rt));
    ASSERT_NE(djb2_hash("foo"), djb2_hash("bar"));
}

TEST(result_value_and_void) {
    auto ok_int = Result<int>::success(42);
    ASSERT_TRUE(ok_int.ok());
    ASSERT_TRUE(static_cast<bool>(ok_int));
    ASSERT_EQ(ok_int.value(), 42);
    ASSERT_TRUE(ok_int.diagnostics().empty());

    Diagnostic d{Severity::Error, ErrorCode::TypeMismatch, "bad type", 7, {10, 2, "a.dn"}};
    auto err_int = Result<int>::failure(d);
    ASSERT_FALSE(err_int.ok());
    ASSERT_EQ(err_int.diagnostics().size(), size_t{1});
    ASSERT_EQ(err_int.diagnostics()[0].code, ErrorCode::TypeMismatch);
    ASSERT_EQ(err_int.diagnostics()[0].node_id, NodeId{7});
    ASSERT_EQ(err_int.diagnostics()[0].span.line, 10u);

    auto ok_void = Result<void>::success();
    ASSERT_TRUE(ok_void.ok());
    ASSERT_TRUE(ok_void.diagnostics().empty());

    std::vector<Diagnostic> diags = {
        Diagnostic{Severity::Warning, ErrorCode::UnknownAttr, "w", 1, {}},
        Diagnostic{Severity::Error, ErrorCode::CycleDetected, "e", 2, {}},
    };
    auto err_void = Result<void>::failure(std::move(diags));
    ASSERT_FALSE(err_void.ok());
    ASSERT_EQ(err_void.diagnostics().size(), size_t{2});
    ASSERT_EQ(err_void.diagnostics()[1].code, ErrorCode::CycleDetected);
}

TEST(value_zero_copy_and_equality) {
    const char buf[] = "hello world";
    Value sv = Value::from_string_view(std::string_view(buf, 11));
    ASSERT_EQ(sv.type_id(), kTypeString);
    ASSERT_EQ(sv.as_string_view().data(), buf);
    ASSERT_EQ(sv.as_string_view(), "hello world");

    Value owned_str = Value::from_string("hello world");
    ASSERT_EQ(owned_str.type_id(), kTypeString);
    ASSERT_EQ(sv, owned_str);
    ASSERT_EQ(Value::compare(sv, owned_str), 0);

    const std::array<uint8_t, 4> raw = {0xDE, 0xAD, 0xBE, 0xEF};
    Value bv = Value::from_bytes_view(BytesView{raw.data(), raw.size()});
    ASSERT_EQ(bv.type_id(), kTypeBytes);
    ASSERT_EQ(bv.as_bytes_view().data, raw.data());
    ASSERT_EQ(bv.as_bytes_view().size, size_t{4});

    Value owned_bytes = Value::from_bytes({0xDE, 0xAD, 0xBE, 0xEF});
    ASSERT_EQ(owned_bytes.type_id(), kTypeBytes);
    ASSERT_EQ(bv, owned_bytes);
    ASSERT_EQ(Value::compare(bv, owned_bytes), 0);

    int dummy = 99;
    Value opq = Value::from_opaque(kFirstCustomType + 1, &dummy);
    ASSERT_EQ(opq.type_id(), static_cast<TypeId>(kFirstCustomType + 1));
    ASSERT_EQ(opq.as_opaque().ptr, static_cast<const void*>(&dummy));
    ASSERT_EQ(opq, Value::from_opaque(kFirstCustomType + 1, &dummy));
    ASSERT_NE(opq, Value::from_opaque(kFirstCustomType + 2, &dummy));
}

TEST(value_materialize_recursive) {
    std::string mutable_str = "transient_string";
    std::vector<uint8_t> mutable_bytes = {1, 2, 3, 4};

    ValueMapEntries map_entries;
    map_entries.emplace_back("s", Value::from_string_view(mutable_str));
    map_entries.emplace_back(
        "b", Value::from_bytes_view(BytesView{mutable_bytes.data(), mutable_bytes.size()}));
    ValueListEntries list_entries;
    list_entries.push_back(Value::from_string_view(mutable_str));
    list_entries.push_back(Value::from_i64(123));
    map_entries.emplace_back("l", Value::from_list(std::move(list_entries)));

    Value borrowed_map = Value::from_map(std::move(map_entries));
    Value mat = borrowed_map.materialize();

    // Mutate original backing storage to prove materialized value owns its copies.
    std::fill(mutable_str.begin(), mutable_str.end(), 'X');
    std::fill(mutable_bytes.begin(), mutable_bytes.end(), uint8_t{0xFF});

    const Value* s_val = mat.map_get("s");
    ASSERT_TRUE(s_val != nullptr);
    ASSERT_TRUE(std::holds_alternative<std::string>(s_val->storage()));
    ASSERT_EQ(s_val->as_string_view(), "transient_string");

    const Value* b_val = mat.map_get("b");
    ASSERT_TRUE(b_val != nullptr);
    ASSERT_TRUE(std::holds_alternative<std::vector<uint8_t>>(b_val->storage()));
    const std::array<uint8_t, 4> expected_bytes = {1, 2, 3, 4};
    ASSERT_EQ(b_val->as_bytes_view(), (BytesView{expected_bytes.data(), expected_bytes.size()}));

    const Value* l_val = mat.map_get("l");
    ASSERT_TRUE(l_val != nullptr);
    ASSERT_EQ(l_val->as_list()->size(), size_t{2});
    ASSERT_TRUE(std::holds_alternative<std::string>((*l_val->as_list())[0].storage()));
    ASSERT_EQ((*l_val->as_list())[0].as_string_view(), "transient_string");
    ASSERT_EQ((*l_val->as_list())[1].as_i64(), 123);
}

TEST(value_map_sorted_lookup) {
    ValueMapEntries entries;
    entries.emplace_back("zebra", Value::from_i64(1));
    entries.emplace_back("alpha", Value::from_i64(2));
    entries.emplace_back("middle", Value::from_i64(3));
    entries.emplace_back("beta", Value::from_i64(4));

    Value m = Value::from_map(std::move(entries));
    ASSERT_EQ(m.type_id(), kTypeMap);
    ASSERT_TRUE(m.as_map() != nullptr);
    ASSERT_EQ(m.as_map()->size(), size_t{4});
    ASSERT_EQ((*m.as_map())[0].first, "alpha");
    ASSERT_EQ((*m.as_map())[1].first, "beta");
    ASSERT_EQ((*m.as_map())[2].first, "middle");
    ASSERT_EQ((*m.as_map())[3].first, "zebra");

    ASSERT_EQ(m.map_get("alpha")->as_i64(), 2);
    ASSERT_EQ(m.map_get("beta")->as_i64(), 4);
    ASSERT_EQ(m.map_get("middle")->as_i64(), 3);
    ASSERT_EQ(m.map_get("zebra")->as_i64(), 1);
    ASSERT_TRUE(m.map_get("missing") == nullptr);
    ASSERT_TRUE(m.map_get("") == nullptr);
    ASSERT_TRUE(Value::from_i64(5).map_get("alpha") == nullptr);
}

TEST(value_compare_total_ordering) {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    std::vector<Value> vals = {
        Value::from_opaque(kFirstCustomType, nullptr),
        Value::from_map({{"a", Value::from_i64(1)}}),
        Value::from_list({Value::from_i64(1)}),
        Value::from_bytes({0x02}),
        Value::from_bytes({0x01, 0x02}),
        Value::from_string("b"),
        Value::from_string_view("a"),
        Value::from_f64(2.5),
        Value::from_f64(nan),
        Value::from_i64(10),
        Value::from_i64(-5),
        Value::from_bool(true),
        Value::from_bool(false),
        Value::null(),
    };

    std::sort(vals.begin(), vals.end(),
              [](const Value& a, const Value& b) { return Value::compare(a, b) < 0; });

    ASSERT_TRUE(vals[0].is_null());
    ASSERT_EQ(vals[1], Value::from_bool(false));
    ASSERT_EQ(vals[2], Value::from_bool(true));
    ASSERT_EQ(vals[3], Value::from_i64(-5));
    ASSERT_EQ(vals[4], Value::from_i64(10));
    ASSERT_TRUE(std::isnan(vals[5].as_f64()));
    ASSERT_EQ(vals[6], Value::from_f64(2.5));
    ASSERT_EQ(vals[7], Value::from_string("a"));
    ASSERT_EQ(vals[8], Value::from_string("b"));
    ASSERT_EQ(vals[9], Value::from_bytes({0x01, 0x02}));
    ASSERT_EQ(vals[10], Value::from_bytes({0x02}));
    ASSERT_EQ(vals[11].type_id(), kTypeList);
    ASSERT_EQ(vals[12].type_id(), kTypeMap);
    ASSERT_EQ(vals[13].type_id(), kFirstCustomType);

    // Verify anti-symmetry and reflexivity for every pair.
    for (size_t i = 0; i < vals.size(); ++i) {
        ASSERT_EQ(Value::compare(vals[i], vals[i]), 0);
        for (size_t j = i + 1; j < vals.size(); ++j) {
            ASSERT_LT(Value::compare(vals[i], vals[j]), 0);
            ASSERT_GT(Value::compare(vals[j], vals[i]), 0);
        }
    }
}

TEST(ast_builder_pool_reallocation_stability) {
    AstBuilder b;
    b.set_schema_fingerprint(0x123456789ABCDEF0ULL);

    constexpr int kCount = 600;
    std::vector<NodeId> ids;
    ids.reserve(kCount);

    for (int i = 0; i < kCount; ++i) {
        std::string key = "attr_key_" + std::to_string(i);
        std::string sval = "string_payload_number_" + std::to_string(i) + "_padding_to_force_realloc";
        std::vector<uint8_t> bval = {
            static_cast<uint8_t>(i & 0xFF),
            static_cast<uint8_t>((i >> 8) & 0xFF),
            0xAA,
            0x55,
        };
        NodeId id = b.node(static_cast<OpId>(i % 32), NodeCategory::Expr)
                        .attr(key, Value::from_string_view(sval))
                        .attr("bytes_payload", Value::from_bytes_view(BytesView{bval.data(), bval.size()}))
                        .attr("idx", Value::from_i64(i))
                        .span(SourceSpan{static_cast<uint32_t>(i + 1), 4, "test.dn"})
                        .build();
        ids.push_back(id);
    }

    NodeId root = b.node(100, NodeCategory::Stmt).child(ids.front()).child(ids.back()).build();
    b.add_root(root);

    auto mod = b.finish();
    ASSERT_EQ(mod->schema_fingerprint, 0x123456789ABCDEF0ULL);
    ASSERT_EQ(mod->roots.size(), size_t{1});
    ASSERT_EQ(mod->roots[0], root);

    const char* str_begin = mod->string_pool.data();
    const char* str_end = str_begin + mod->string_pool.size();
    const uint8_t* byte_begin = mod->byte_pool.data();
    const uint8_t* byte_end = byte_begin + mod->byte_pool.size();

    constexpr uint32_t kBytesHash = djb2_hash("bytes_payload");
    constexpr uint32_t kIdxHash = djb2_hash("idx");

    for (int i = 0; i < kCount; ++i) {
        NodeView nv(mod.get(), ids[static_cast<size_t>(i)]);
        ASSERT_TRUE(nv.valid());
        ASSERT_EQ(nv.op(), static_cast<OpId>(i % 32));
        ASSERT_EQ(nv.category(), NodeCategory::Expr);
        ASSERT_EQ(nv.attrs().size(), size_t{3});

        std::string expected_key = "attr_key_" + std::to_string(i);
        std::string expected_sval =
            "string_payload_number_" + std::to_string(i) + "_padding_to_force_realloc";

        const AttrEntry* a_str = nv.find_attr(expected_key);
        ASSERT_TRUE(a_str != nullptr);
        ASSERT_EQ(a_str->key, expected_key);
        ASSERT_EQ(a_str->key_hash, djb2_hash(expected_key));
        ASSERT_TRUE(a_str->key.data() >= str_begin && a_str->key.data() < str_end);
        ASSERT_TRUE(std::holds_alternative<std::string_view>(a_str->value.storage()));
        ASSERT_EQ(a_str->value.as_string_view(), expected_sval);
        ASSERT_TRUE(a_str->value.as_string_view().data() >= str_begin &&
                    a_str->value.as_string_view().data() < str_end);

        const AttrEntry* a_bytes = nv.find_attr_hashed(kBytesHash, "bytes_payload");
        ASSERT_TRUE(a_bytes != nullptr);
        ASSERT_TRUE(std::holds_alternative<BytesView>(a_bytes->value.storage()));
        BytesView bv = a_bytes->value.as_bytes_view();
        ASSERT_EQ(bv.size, size_t{4});
        ASSERT_TRUE(bv.data >= byte_begin && bv.data < byte_end);
        ASSERT_EQ(bv.data[0], static_cast<uint8_t>(i & 0xFF));
        ASSERT_EQ(bv.data[1], static_cast<uint8_t>((i >> 8) & 0xFF));
        ASSERT_EQ(bv.data[2], uint8_t{0xAA});
        ASSERT_EQ(bv.data[3], uint8_t{0x55});

        const AttrEntry* a_idx = nv.find_attr_hashed(kIdxHash, "idx");
        ASSERT_TRUE(a_idx != nullptr);
        ASSERT_EQ(a_idx->value.as_i64(), i);

        ASSERT_TRUE(nv.span() != nullptr);
        ASSERT_EQ(nv.span()->line, static_cast<uint32_t>(i + 1));
        ASSERT_EQ(nv.span()->col, 4u);
    }

    NodeView root_view(mod.get(), root);
    ASSERT_EQ(root_view.children().size(), size_t{2});
    ASSERT_EQ(root_view.children()[0], ids.front());
    ASSERT_EQ(root_view.children()[1], ids.back());
    ASSERT_TRUE(root_view.span() == nullptr);
}

TEST(ast_builder_small_string_move_safety) {
    AstBuilder b;
    // Tiny strings (would be in SSO if not heap-reserved)
    NodeId id = b.node(1, NodeCategory::Expr).attr("k", Value::from_string_view("v")).build();
    b.add_root(id);

    AstModule mod1 = b.build_mutable();
    AstModule mod2 = std::move(mod1);

    NodeView nv(&mod2, id);
    const AttrEntry* a = nv.find_attr("k");
    ASSERT_TRUE(a != nullptr);
    ASSERT_EQ(a->key, "k");
    ASSERT_EQ(a->value.as_string_view(), "v");
    ASSERT_TRUE(a->key.data() >= mod2.string_pool.data() &&
                a->key.data() < mod2.string_pool.data() + mod2.string_pool.size());
}

TEST(ast_builder_nested_node_builders) {
    AstBuilder b;
    NodeId sum =
        b.node(10, NodeCategory::Expr)
            .child(b.node(1, NodeCategory::Expr).attr("val", Value::from_i64(3)).build())
            .child(b.node(1, NodeCategory::Expr).attr("val", Value::from_i64(4)).build())
            .build();
    b.add_root(sum);

    auto mod = b.finish();
    NodeView sum_v(mod.get(), sum);
    ASSERT_EQ(sum_v.op(), 10);
    ASSERT_EQ(sum_v.children().size(), size_t{2});
    ASSERT_EQ(NodeView(mod.get(), sum_v.children()[0]).find_attr("val")->value.as_i64(), 3);
    ASSERT_EQ(NodeView(mod.get(), sum_v.children()[1]).find_attr("val")->value.as_i64(), 4);
}

TEST(ast_builder_materializes_list_and_map_attrs) {
    std::string borrowed_str = "ephemeral_item";
    std::vector<uint8_t> borrowed_bytes = {0x11, 0x22, 0x33};

    ValueListEntries list_entries;
    list_entries.push_back(Value::from_string_view(borrowed_str));
    list_entries.push_back(
        Value::from_bytes_view(BytesView{borrowed_bytes.data(), borrowed_bytes.size()}));

    ValueMapEntries map_entries;
    map_entries.emplace_back("str", Value::from_string_view(borrowed_str));
    map_entries.emplace_back(
        "bytes", Value::from_bytes_view(BytesView{borrowed_bytes.data(), borrowed_bytes.size()}));

    AstBuilder b;
    NodeId id = b.node(5, NodeCategory::Expr)
                    .attr("list", Value::from_list(std::move(list_entries)))
                    .attr("map", Value::from_map(std::move(map_entries)))
                    .build();
    b.add_root(id);

    auto mod = b.finish();

    // Mutate original backing storage after finish().
    std::fill(borrowed_str.begin(), borrowed_str.end(), 'Z');
    std::fill(borrowed_bytes.begin(), borrowed_bytes.end(), uint8_t{0x00});

    NodeView nv(mod.get(), id);
    const AttrEntry* list_attr = nv.find_attr("list");
    ASSERT_TRUE(list_attr != nullptr);
    ASSERT_EQ(list_attr->value.as_list()->size(), size_t{2});
    ASSERT_EQ((*list_attr->value.as_list())[0].as_string_view(), "ephemeral_item");
    const std::array<uint8_t, 3> expected_bytes = {0x11, 0x22, 0x33};
    ASSERT_EQ((*list_attr->value.as_list())[1].as_bytes_view(),
              (BytesView{expected_bytes.data(), expected_bytes.size()}));

    const AttrEntry* map_attr = nv.find_attr("map");
    ASSERT_TRUE(map_attr != nullptr);
    const Value* ms = map_attr->value.map_get("str");
    ASSERT_TRUE(ms != nullptr);
    ASSERT_EQ(ms->as_string_view(), "ephemeral_item");
    const Value* mb = map_attr->value.map_get("bytes");
    ASSERT_TRUE(mb != nullptr);
    ASSERT_EQ(mb->as_bytes_view(), (BytesView{expected_bytes.data(), expected_bytes.size()}));
}

TEST(ast_builder_empty_string_and_bytes_and_opaque_attrs) {
    int opaque_target = 7;
    AstBuilder b;
    NodeId id = b.node(2, NodeCategory::Expr)
                    .attr("empty_sv", Value::from_string_view(std::string_view{}))
                    .attr("empty_str", Value::from_string(""))
                    .attr("empty_bv", Value::from_bytes_view(BytesView{nullptr, 0}))
                    .attr("null_nonzero_bv", Value::from_bytes_view(BytesView{nullptr, 10}))
                    .attr("empty_bytes", Value::from_bytes({}))
                    .attr("opaque_with_builtin_tid", Value::from_opaque(kTypeString, &opaque_target))
                    .build();
    b.add_root(id);

    auto mod = b.finish();
    NodeView nv(mod.get(), id);

    ASSERT_EQ(nv.find_attr("empty_sv")->value.as_string_view(), "");
    ASSERT_EQ(nv.find_attr("empty_str")->value.as_string_view(), "");
    ASSERT_EQ(nv.find_attr("empty_bv")->value.as_bytes_view().size, size_t{0});
    ASSERT_EQ(nv.find_attr("empty_bv")->value.as_bytes_view().data, nullptr);
    ASSERT_EQ(nv.find_attr("null_nonzero_bv")->value.as_bytes_view().size, size_t{0});
    ASSERT_EQ(nv.find_attr("null_nonzero_bv")->value.as_bytes_view().data, nullptr);
    ASSERT_EQ(nv.find_attr("empty_bytes")->value.as_bytes_view().size, size_t{0});

    const AttrEntry* opq = nv.find_attr("opaque_with_builtin_tid");
    ASSERT_TRUE(opq != nullptr);
    ASSERT_TRUE(std::holds_alternative<OpaqueHandle>(opq->value.storage()));
    ASSERT_EQ(opq->value.as_opaque().ptr, static_cast<const void*>(&opaque_target));
}

TEST(node_view_invalid_states) {
    NodeView default_nv;
    ASSERT_FALSE(default_nv.valid());

    AstBuilder b;
    NodeId id = b.node(1, NodeCategory::Expr).build();
    auto mod = b.finish();

    ASSERT_TRUE(NodeView(mod.get(), id).valid());
    ASSERT_FALSE(NodeView(mod.get(), kInvalidNode).valid());
    ASSERT_FALSE(NodeView(mod.get(), 42).valid());
    ASSERT_FALSE(NodeView(nullptr, id).valid());
}

TEST(value_empty_and_null_list_and_map_compare_and_materialize) {
    Value null_list = Value::from_list(ValueList{});
    Value empty_list = Value::from_list(ValueListEntries{});
    Value nonempty_list = Value::from_list(ValueListEntries{Value::from_i64(1)});

    ASSERT_EQ(Value::compare(null_list, empty_list), 0);
    ASSERT_EQ(null_list, empty_list);
    ASSERT_LT(Value::compare(null_list, nonempty_list), 0);
    ASSERT_GT(Value::compare(nonempty_list, empty_list), 0);

    Value mat_null_list = null_list.materialize();
    ASSERT_EQ(mat_null_list.type_id(), kTypeList);
    ASSERT_EQ(mat_null_list, empty_list);

    Value mat_empty_list = empty_list.materialize();
    ASSERT_EQ(mat_empty_list.type_id(), kTypeList);
    ASSERT_TRUE(mat_empty_list.as_list() != nullptr);
    ASSERT_TRUE(mat_empty_list.as_list()->empty());

    Value null_map = Value::from_map(ValueMap{});
    Value empty_map = Value::from_map(ValueMapEntries{});
    Value nonempty_map = Value::from_map(ValueMapEntries{{"a", Value::from_i64(1)}});

    ASSERT_EQ(Value::compare(null_map, empty_map), 0);
    ASSERT_EQ(null_map, empty_map);
    ASSERT_LT(Value::compare(null_map, nonempty_map), 0);
    ASSERT_GT(Value::compare(nonempty_map, empty_map), 0);
    ASSERT_TRUE(null_map.map_get("a") == nullptr);
    ASSERT_TRUE(empty_map.map_get("a") == nullptr);

    Value mat_null_map = null_map.materialize();
    ASSERT_EQ(mat_null_map.type_id(), kTypeMap);
    ASSERT_EQ(mat_null_map, empty_map);

    Value mat_empty_map = empty_map.materialize();
    ASSERT_EQ(mat_empty_map.type_id(), kTypeMap);
    ASSERT_TRUE(mat_empty_map.as_map() != nullptr);
    ASSERT_TRUE(mat_empty_map.as_map()->empty());
}
