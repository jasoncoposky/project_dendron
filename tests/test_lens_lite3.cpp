#include "test_main.hpp"

#include "dendron/ast.hpp"
#include "dendron/codec_lite3.hpp"
#include "dendron/dialects.hpp"
#include "dendron/lens_lite3.hpp"
#ifdef DENDRON_LENS_HAS_NATIVE
#include "dendron/native.hpp"
#endif
#include "dendron/pass.hpp"

#include "buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace dendron;

namespace {

lite3cpp::HashedKey hk(std::string_view s) { return lite3cpp::HashedKey(s); }

}  // namespace

TEST(lens_projection_and_computed_fields) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Build wide 12-field Lite3 input buffer with nested meta.owner and Bytes digest.
    lite3cpp::Buffer in;
    in.init_object();
    in.set_str(0, hk("id"), "obj-9001");
    in.set_i64(0, hk("size"), 8192);
    in.set_str(0, hk("mime"), "application/octet-stream");
    in.set_bool(0, hk("archived"), false);
    in.set_f64(0, hk("score"), 98.5);
    in.set_str(0, hk("region"), "us-east-1");
    in.set_str(0, hk("bucket"), "genomics-raw");
    in.set_i64(0, hk("replicas"), 3);
    in.set_str(0, hk("storage_class"), "standard");
    in.set_null(0, hk("deleted_at"));

    const std::array<std::byte, 4> digest_bytes = {
        std::byte{0xCA}, std::byte{0xFE}, std::byte{0xBA}, std::byte{0xBE}};
    in.set_bytes(0, hk("digest"), digest_bytes);

    const size_t meta_ofs = in.set_obj(0, hk("meta"));
    in.set_str(meta_ofs, hk("owner"), "dr-smith");
    in.set_str(meta_ofs, hk("project"), "alpha");
    const size_t tags_ofs = in.set_arr(meta_ofs, hk("tags"));
    in.arr_append_str(tags_ofs, "bam");
    in.arr_append_str(tags_ofs, "hg38");

    // Lens:
    //   copy_field("meta.owner", dst="owner_name")
    //   copy_field("digest")                      // defaults dst -> "digest"
    //   copy_field("meta.tags")                   // nested array copy -> "tags"
    //   set("size_kb", div(get("size"), 1024))
    AstBuilder b;
    NodeId c1 = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                    .attr("src", Value::from_string_view("meta.owner"))
                    .attr("dst", Value::from_string_view("owner_name"))
                    .build();
    NodeId c2 = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                    .attr("src", Value::from_string_view("digest"))
                    .build();
    NodeId c3 = b.node(op("lite3.lens.copy_field"), NodeCategory::Stmt)
                    .attr("src", Value::from_string_view("meta.tags"))
                    .build();

    NodeId get_size = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                          .attr("path", Value::from_string_view("size"))
                          .build();
    NodeId lit_1024 = b.node(op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(1024))
                          .build();
    NodeId div_kb = b.node(op("core.arith.div"), NodeCategory::Expr)
                        .child(get_size)
                        .child(lit_1024)
                        .build();
    NodeId s_kb = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                      .attr("key", Value::from_string_view("size_kb"))
                      .child(div_kb)
                      .build();

    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                      .child(c1)
                      .child(c2)
                      .child(c3)
                      .child(s_kb)
                      .build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    lite3cpp::Buffer out;
    ExecResult res = compiled.value()->apply(in, out);
    ASSERT_TRUE(res.ok());

    ASSERT_EQ(*out.try_get_str(0, hk("owner_name")), "dr-smith");
    ASSERT_EQ(*out.try_get_i64(0, hk("size_kb")), 8);

    auto out_digest = out.try_get_bytes(0, hk("digest"));
    ASSERT_TRUE(out_digest.has_value());
    ASSERT_EQ(out_digest->size(), digest_bytes.size());
    ASSERT_EQ(std::memcmp(out_digest->data(), digest_bytes.data(), digest_bytes.size()), 0);

    auto out_tags = out.try_get_arr(0, hk("tags"));
    ASSERT_TRUE(out_tags.has_value());
    ASSERT_EQ(out.view().arr_size(*out_tags), 2u);
    ASSERT_EQ(*out.arr_try_get_str(*out_tags, 0), "bam");
    ASSERT_EQ(*out.arr_try_get_str(*out_tags, 1), "hg38");

    // Unprojected fields must not appear in output.
    ASSERT_EQ(out.get_type_noexcept(0, hk("bucket")), lite3cpp::Type::Invalid);
    ASSERT_EQ(out.get_type_noexcept(0, hk("region")), lite3cpp::Type::Invalid);
    ASSERT_EQ(out.get_type_noexcept(0, hk("size")), lite3cpp::Type::Invalid);
}

TEST(lens_clearance_aware_redaction) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Lens:
    //   if (ctx_get("role") == "admin") {
    //       copy_all();
    //   } else {
    //       copy_all_except(["secret_token"]);
    //       mask("ssn", "***-**-****");
    //       mask("nonexistent_pii", "REDACTED");  // must NOT fabricate missing key!
    //   }
    AstBuilder b;
    NodeId ctx_role = b.node(op("lite3.lens.ctx_get"), NodeCategory::Expr)
                          .attr("path", Value::from_string_view("role"))
                          .build();
    NodeId lit_admin = b.node(op("core.literal.str"), NodeCategory::Expr)
                           .attr("value", Value::from_string_view("admin"))
                           .build();
    NodeId is_admin = b.node(op("core.cmp.eq"), NodeCategory::Expr)
                          .child(ctx_role)
                          .child(lit_admin)
                          .build();

    NodeId admin_branch = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();

    ValueListEntries excl;
    excl.push_back(Value::from_string("secret_token"));
    NodeId copy_exc = b.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                          .attr("keys", Value::from_list(std::move(excl)))
                          .build();

    NodeId mask_val = b.node(op("core.literal.str"), NodeCategory::Expr)
                          .attr("value", Value::from_string_view("***-**-****"))
                          .build();
    NodeId mask_ssn = b.node(op("lite3.lens.mask"), NodeCategory::Stmt)
                          .attr("key", Value::from_string_view("ssn"))
                          .child(mask_val)
                          .build();

    NodeId mask_missing_val = b.node(op("core.literal.str"), NodeCategory::Expr)
                                  .attr("value", Value::from_string_view("REDACTED"))
                                  .build();
    NodeId mask_missing = b.node(op("lite3.lens.mask"), NodeCategory::Stmt)
                              .attr("key", Value::from_string_view("nonexistent_pii"))
                              .child(mask_missing_val)
                              .build();

    NodeId guest_branch = b.node(op("core.control.seq"), NodeCategory::Stmt)
                              .child(copy_exc)
                              .child(mask_ssn)
                              .child(mask_missing)
                              .build();

    NodeId root = b.node(op("core.control.if"), NodeCategory::Stmt)
                      .child(is_admin)
                      .child(admin_branch)
                      .child(guest_branch)
                      .build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    lite3cpp::Buffer in;
    in.init_object();
    in.set_str(0, hk("user"), "alice");
    in.set_str(0, hk("ssn"), "123-45-6789");
    in.set_str(0, hk("secret_token"), "tok_live_999");

    lite3cpp::Buffer guest_ctx;
    guest_ctx.init_object();
    guest_ctx.set_str(0, hk("role"), "guest");

    lite3cpp::Buffer admin_ctx;
    admin_ctx.init_object();
    admin_ctx.set_str(0, hk("role"), "admin");

    lite3cpp::Buffer out;

    // 1. Guest context
    ExecResult r_guest = compiled.value()->apply(in.view(), out, guest_ctx.view());
    ASSERT_TRUE(r_guest.ok());
    ASSERT_EQ(*out.try_get_str(0, hk("user")), "alice");
    ASSERT_EQ(*out.try_get_str(0, hk("ssn")), "***-**-****");
    ASSERT_EQ(out.get_type_noexcept(0, hk("secret_token")), lite3cpp::Type::Invalid);
    ASSERT_EQ(out.get_type_noexcept(0, hk("nonexistent_pii")), lite3cpp::Type::Invalid);

    // 2. Admin context (same compiled lens, same reusable out buffer)
    ExecResult r_admin = compiled.value()->apply(in.view(), out, admin_ctx.view());
    ASSERT_TRUE(r_admin.ok());
    ASSERT_EQ(*out.try_get_str(0, hk("user")), "alice");
    ASSERT_EQ(*out.try_get_str(0, hk("ssn")), "123-45-6789");
    ASSERT_EQ(*out.try_get_str(0, hk("secret_token")), "tok_live_999");
    ASSERT_EQ(out.get_type_noexcept(0, hk("nonexistent_pii")), lite3cpp::Type::Invalid);
}

TEST(lens_schema_migration_v1_to_v2) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Lens:
    //   copy_all();
    //   if (get("schema_version") < 2) {
    //       rename("owner_uid", "principal_id");
    //       rename("bytes", "size_bytes");
    //       set_if_missing("tier", "hot");
    //       set("schema_version", 2);
    //   }
    AstBuilder b;
    NodeId copy_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();

    NodeId get_ver = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                         .attr("path", Value::from_string_view("schema_version"))
                         .build();
    NodeId lit_2_cmp = b.node(op("core.literal.i64"), NodeCategory::Expr)
                           .attr("value", Value::from_i64(2))
                           .build();
    NodeId is_v1 = b.node(op("core.cmp.lt"), NodeCategory::Expr)
                       .child(get_ver)
                       .child(lit_2_cmp)
                       .build();

    NodeId ren_owner = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                           .attr("from", Value::from_string_view("owner_uid"))
                           .attr("to", Value::from_string_view("principal_id"))
                           .build();
    NodeId ren_bytes = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                           .attr("from", Value::from_string_view("bytes"))
                           .attr("to", Value::from_string_view("size_bytes"))
                           .build();
    NodeId lit_hot = b.node(op("core.literal.str"), NodeCategory::Expr)
                         .attr("value", Value::from_string_view("hot"))
                         .build();
    NodeId set_tier = b.node(op("lite3.lens.set_if_missing"), NodeCategory::Stmt)
                          .attr("key", Value::from_string_view("tier"))
                          .child(lit_hot)
                          .build();
    NodeId lit_2_set = b.node(op("core.literal.i64"), NodeCategory::Expr)
                           .attr("value", Value::from_i64(2))
                           .build();
    NodeId set_ver = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                         .attr("key", Value::from_string_view("schema_version"))
                         .child(lit_2_set)
                         .build();

    NodeId migrate_body = b.node(op("core.control.seq"), NodeCategory::Stmt)
                              .child(ren_owner)
                              .child(ren_bytes)
                              .child(set_tier)
                              .child(set_ver)
                              .build();
    NodeId if_v1 = b.node(op("core.control.if"), NodeCategory::Stmt)
                       .child(is_v1)
                       .child(migrate_body)
                       .build();

    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                      .child(copy_all)
                      .child(if_v1)
                      .build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    // v1 record
    lite3cpp::Buffer v1;
    v1.init_object();
    v1.set_i64(0, hk("schema_version"), 1);
    v1.set_str(0, hk("owner_uid"), "alice");
    v1.set_i64(0, hk("bytes"), 2048);

    lite3cpp::Buffer out;
    ASSERT_TRUE(compiled.value()->apply(v1, out).ok());
    ASSERT_EQ(*out.try_get_i64(0, hk("schema_version")), 2);
    ASSERT_EQ(*out.try_get_str(0, hk("principal_id")), "alice");
    ASSERT_EQ(*out.try_get_i64(0, hk("size_bytes")), 2048);
    ASSERT_EQ(*out.try_get_str(0, hk("tier")), "hot");
    ASSERT_EQ(out.get_type_noexcept(0, hk("owner_uid")), lite3cpp::Type::Invalid);
    ASSERT_EQ(out.get_type_noexcept(0, hk("bytes")), lite3cpp::Type::Invalid);

    // v2 record passes through untouched (including existing tier = "cold")
    lite3cpp::Buffer v2;
    v2.init_object();
    v2.set_i64(0, hk("schema_version"), 2);
    v2.set_str(0, hk("principal_id"), "bob");
    v2.set_i64(0, hk("size_bytes"), 4096);
    v2.set_str(0, hk("tier"), "cold");

    ASSERT_TRUE(compiled.value()->apply(v2, out).ok());
    ASSERT_EQ(*out.try_get_i64(0, hk("schema_version")), 2);
    ASSERT_EQ(*out.try_get_str(0, hk("principal_id")), "bob");
    ASSERT_EQ(*out.try_get_i64(0, hk("size_bytes")), 4096);
    ASSERT_EQ(*out.try_get_str(0, hk("tier")), "cold");
}

TEST(lens_wire_roundtrip_json_and_lite3) {
    const std::string_view lens_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.control.seq",
                "children": [
                    {
                        "op": "lite3.lens.copy_field",
                        "attrs": { "src": "user.name", "dst": "name" }
                    },
                    {
                        "op": "lite3.lens.set",
                        "attrs": { "key": "has_email" },
                        "children": {
                            "value": {
                                "op": "lite3.lens.has",
                                "attrs": { "path": "user.email" }
                            }
                        }
                    },
                    {
                        "op": "lite3.lens.copy_field",
                        "attrs": { "src": "temp_flag" }
                    },
                    {
                        "op": "lite3.lens.drop",
                        "attrs": { "key": "temp_flag" }
                    }
                ]
            }
        ]
    })";

    // 1. Compile from canonical JSON
    auto lens_from_json = CompiledLens::compile_json(lens_json);
    ASSERT_TRUE(lens_from_json.ok());

    // 2. Encode AST to Lite3 wire buffer and recompile via compile_lite3
    lite3cpp::Buffer ast_wire;
    auto enc_res = encode_lite3(*lens_from_json.value()->ast(),
                                *lens_from_json.value()->schema(), ast_wire);
    ASSERT_TRUE(enc_res.ok());

    auto lens_from_lite3 = CompiledLens::compile_lite3(ast_wire);
    ASSERT_TRUE(lens_from_lite3.ok());

    // 3. Build input and wrap via Buffer::from_view(...) (zero-copy raw bytes view)
    lite3cpp::Buffer raw_in;
    raw_in.init_object();
    const size_t user_ofs = raw_in.set_obj(0, hk("user"));
    raw_in.set_str(user_ofs, hk("name"), "carol");
    raw_in.set_str(user_ofs, hk("email"), "carol@example.org");
    raw_in.set_bool(0, hk("temp_flag"), true);

    lite3cpp::Buffer ext_view_buf = lite3cpp::Buffer::from_view(raw_in.data(), raw_in.size());
    ASSERT_TRUE(ext_view_buf.is_view());

    lite3cpp::Buffer out1;
    lite3cpp::Buffer out2;
    ASSERT_TRUE(lens_from_json.value()->apply(ext_view_buf, out1).ok());
    ASSERT_TRUE(lens_from_lite3.value()->apply(ext_view_buf, out2).ok());

    ASSERT_EQ(*out1.try_get_str(0, hk("name")), "carol");
    ASSERT_EQ(*out1.try_get_bool(0, hk("has_email")), true);
    ASSERT_EQ(out1.get_type_noexcept(0, hk("temp_flag")), lite3cpp::Type::Invalid);

    ASSERT_EQ(*out2.try_get_str(0, hk("name")), "carol");
    ASSERT_EQ(*out2.try_get_bool(0, hk("has_email")), true);
    ASSERT_EQ(out2.get_type_noexcept(0, hk("temp_flag")), lite3cpp::Type::Invalid);

    // Byte-for-byte identical Lite3 outputs
    ASSERT_EQ(out1.size(), out2.size());
    ASSERT_EQ(std::memcmp(out1.data(), out2.data(), out1.size()), 0);
}

TEST(lens_reusable_output_buffer_and_error_safety) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    AstBuilder b;
    NodeId root = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    lite3cpp::Buffer out;
    out.reserve(512);

    // Reuse a single output buffer across 100 calls with distinct keys; verify no stale keys leak.
    for (int i = 0; i < 100; ++i) {
        lite3cpp::Buffer in;
        in.init_object();
        const std::string cur_key = "k_" + std::to_string(i);
        in.set_i64(0, hk(cur_key), i);

        ExecResult res = compiled.value()->apply(in, out);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(*out.try_get_i64(0, hk(cur_key)), i);

        if (i > 0) {
            const std::string prev_key = "k_" + std::to_string(i - 1);
            ASSERT_EQ(out.get_type_noexcept(0, hk(prev_key)), lite3cpp::Type::Invalid);
        }
    }

    // Empty BufferView fails gracefully and clears `out`.
    {
        ExecResult res = compiled.value()->apply(lite3cpp::BufferView{}, out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(out.size(), 0u);
    }

    // Truncated BufferView fails gracefully without throwing exceptions.
    {
        const std::array<uint8_t, 8> truncated = {1, 2, 3, 4, 5, 6, 7, 8};
        lite3cpp::BufferView bad_view(truncated.data(), truncated.size());
        ExecResult res = compiled.value()->apply(bad_view, out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(out.size(), 0u);
    }

    // Root array (non-object) input fails gracefully.
    {
        lite3cpp::Buffer arr_buf;
        arr_buf.init_array();
        arr_buf.arr_append_i64(0, 42);
        ExecResult res = compiled.value()->apply(arr_buf, out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(out.size(), 0u);
    }
}

TEST(lens_aliasing_rejection) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    AstBuilder b;
    NodeId root = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    // 1. in aliases out: apply(buf, buf) must fail with DomainValidationFailed without wiping buf.
    {
        lite3cpp::Buffer buf;
        buf.init_object();
        buf.set_str(0, hk("keep"), "intact");
        buf.set_i64(0, hk("num"), 42);

        ExecResult res = compiled.value()->apply(buf, buf);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*buf.try_get_str(0, hk("keep")), "intact");
        ASSERT_EQ(*buf.try_get_i64(0, hk("num")), 42);
    }

    // 2. ctx aliases out: apply(in, out, &out) must fail with DomainValidationFailed without wiping out.
    {
        lite3cpp::Buffer in;
        in.init_object();
        in.set_str(0, hk("a"), "b");

        lite3cpp::Buffer out;
        out.init_object();
        out.set_str(0, hk("role"), "admin");

        ExecResult res = compiled.value()->apply(in, out, &out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::DomainValidationFailed);
        ASSERT_EQ(*out.try_get_str(0, hk("role")), "admin");
    }
}

TEST(lens_rename_all_types_and_edge_cases) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    const std::string long_str(512, 'X');
    std::vector<std::byte> long_bytes(512);
    for (size_t i = 0; i < long_bytes.size(); ++i) {
        long_bytes[i] = static_cast<std::byte>(i & 0xFFu);
    }

    lite3cpp::Buffer in;
    in.init_object();
    const size_t obj_ofs = in.set_obj(0, hk("old_obj"));
    in.set_str(obj_ofs, hk("nested_k"), "nested_v");
    const size_t arr_ofs = in.set_arr(0, hk("old_arr"));
    in.arr_append_i64(arr_ofs, 10);
    in.arr_append_i64(arr_ofs, 20);
    in.set_str(0, hk("old_long_str"), long_str);
    in.set_bytes(0, hk("old_long_bytes"), long_bytes);
    in.set_i64(0, hk("same_key"), 77);

    AstBuilder b;
    NodeId c_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
    NodeId r_obj = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                       .attr("from", Value::from_string_view("old_obj"))
                       .attr("to", Value::from_string_view("new_obj"))
                       .build();
    NodeId r_arr = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                       .attr("from", Value::from_string_view("old_arr"))
                       .attr("to", Value::from_string_view("new_arr"))
                       .build();
    NodeId r_str = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                       .attr("from", Value::from_string_view("old_long_str"))
                       .attr("to", Value::from_string_view("new_long_str"))
                       .build();
    NodeId r_bytes = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                         .attr("from", Value::from_string_view("old_long_bytes"))
                         .attr("to", Value::from_string_view("new_long_bytes"))
                         .build();
    NodeId r_missing = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                           .attr("from", Value::from_string_view("does_not_exist"))
                           .attr("to", Value::from_string_view("should_not_appear"))
                           .build();
    NodeId r_noop = b.node(op("lite3.lens.rename"), NodeCategory::Stmt)
                        .attr("from", Value::from_string_view("same_key"))
                        .attr("to", Value::from_string_view("same_key"))
                        .build();

    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                      .child(c_all)
                      .child(r_obj)
                      .child(r_arr)
                      .child(r_str)
                      .child(r_bytes)
                      .child(r_missing)
                      .child(r_noop)
                      .build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    lite3cpp::Buffer out;
    ASSERT_TRUE(compiled.value()->apply(in, out).ok());

    // Nested object renamed
    ASSERT_EQ(out.get_type_noexcept(0, hk("old_obj")), lite3cpp::Type::Invalid);
    auto new_obj = out.try_get_obj(0, hk("new_obj"));
    ASSERT_TRUE(new_obj.has_value());
    ASSERT_EQ(*out.try_get_str(*new_obj, hk("nested_k")), "nested_v");

    // Nested array renamed
    ASSERT_EQ(out.get_type_noexcept(0, hk("old_arr")), lite3cpp::Type::Invalid);
    auto new_arr = out.try_get_arr(0, hk("new_arr"));
    ASSERT_TRUE(new_arr.has_value());
    ASSERT_EQ(out.view().arr_size(*new_arr), 2u);
    ASSERT_EQ(*out.arr_try_get_i64(*new_arr, 0), 10);
    ASSERT_EQ(*out.arr_try_get_i64(*new_arr, 1), 20);

    // >256B string renamed
    ASSERT_EQ(out.get_type_noexcept(0, hk("old_long_str")), lite3cpp::Type::Invalid);
    ASSERT_EQ(*out.try_get_str(0, hk("new_long_str")), long_str);

    // >256B bytes renamed
    ASSERT_EQ(out.get_type_noexcept(0, hk("old_long_bytes")), lite3cpp::Type::Invalid);
    auto out_bytes = out.try_get_bytes(0, hk("new_long_bytes"));
    ASSERT_TRUE(out_bytes.has_value());
    ASSERT_EQ(out_bytes->size(), long_bytes.size());
    ASSERT_EQ(std::memcmp(out_bytes->data(), long_bytes.data(), long_bytes.size()), 0);

    // Missing key & from == to no-ops
    ASSERT_EQ(out.get_type_noexcept(0, hk("should_not_appear")), lite3cpp::Type::Invalid);
    ASSERT_EQ(*out.try_get_i64(0, hk("same_key")), 77);
}

TEST(lens_copy_all_except_validation_rejects_non_string) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    ValueListEntries bad_keys;
    bad_keys.push_back(Value::from_string("ok_key"));
    bad_keys.push_back(Value::from_i64(123));

    AstBuilder b;
    NodeId root = b.node(op("lite3.lens.copy_all_except"), NodeCategory::Stmt)
                      .attr("keys", Value::from_list(std::move(bad_keys)))
                      .build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_FALSE(compiled.ok());
    ASSERT_FALSE(compiled.diagnostics().empty());
    ASSERT_EQ(compiled.diagnostics()[0].code, ErrorCode::AttrTypeMismatch);
}

TEST(lens_invalid_ctx_buffer_fails_cleanly) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    AstBuilder b;
    NodeId root = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    lite3cpp::Buffer in;
    in.init_object();
    in.set_str(0, hk("k"), "v");

    lite3cpp::Buffer out;
    out.init_object();
    out.set_str(0, hk("stale"), "data");

    // 1. Truncated non-empty ctx fails cleanly and clears out.
    {
        const std::array<uint8_t, 8> truncated = {1, 2, 3, 4, 5, 6, 7, 8};
        lite3cpp::BufferView bad_ctx(truncated.data(), truncated.size());
        ExecResult res = compiled.value()->apply(in.view(), out, bad_ctx);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);
    }

    // 2. Array-root ctx fails cleanly and clears out.
    {
        out.init_object();
        out.set_str(0, hk("stale"), "data");

        lite3cpp::Buffer arr_ctx;
        arr_ctx.init_array();
        arr_ctx.arr_append_str(0, "admin");

        ExecResult res = compiled.value()->apply(in, out, &arr_ctx);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.error, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), 0u);
    }
}

TEST(lens_set_and_mask_containers_and_opaque_type_mismatch) {
    // 1. set with ValueList and ValueMap, mask with ValueMap
    {
        auto schema = default_lens_schema();
        const auto op = [&](std::string_view name) { return *schema->find_op(name); };

        ValueListEntries list_entries;
        list_entries.push_back(Value::from_i64(1));
        list_entries.push_back(Value::from_string("two"));

        ValueMapEntries map_entries;
        map_entries.emplace_back("flag", Value::from_bool(true));
        map_entries.emplace_back("count", Value::from_i64(7));

        ValueMapEntries mask_map;
        mask_map.emplace_back("redacted", Value::from_bool(true));

        AstBuilder b;
        NodeId c_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
        NodeId lit_list = b.node(op("core.literal.list"), NodeCategory::Expr)
                              .attr("value", Value::from_list(std::move(list_entries)))
                              .build();
        NodeId set_list = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                              .attr("key", Value::from_string_view("items"))
                              .child(lit_list)
                              .build();
        NodeId lit_map = b.node(op("core.literal.map"), NodeCategory::Expr)
                             .attr("value", Value::from_map(std::move(map_entries)))
                             .build();
        NodeId set_map = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string_view("cfg"))
                             .child(lit_map)
                             .build();
        NodeId lit_mask_map = b.node(op("core.literal.map"), NodeCategory::Expr)
                                  .attr("value", Value::from_map(std::move(mask_map)))
                                  .build();
        NodeId mask_secret = b.node(op("lite3.lens.mask"), NodeCategory::Stmt)
                                 .attr("key", Value::from_string_view("secret"))
                                 .child(lit_mask_map)
                                 .build();

        NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                          .child(c_all)
                          .child(set_list)
                          .child(set_map)
                          .child(mask_secret)
                          .build();
        b.add_root(root);

        auto compiled = CompiledLens::compile(b.build_mutable(), schema);
        ASSERT_TRUE(compiled.ok());

        lite3cpp::Buffer in;
        in.init_object();
        in.set_str(0, hk("secret"), "top-secret");

        lite3cpp::Buffer out;
        ASSERT_TRUE(compiled.value()->apply(in, out).ok());

        auto items_ofs = out.try_get_arr(0, hk("items"));
        ASSERT_TRUE(items_ofs.has_value());
        ASSERT_EQ(out.view().arr_size(*items_ofs), 2u);
        ASSERT_EQ(*out.arr_try_get_i64(*items_ofs, 0), 1);
        ASSERT_EQ(*out.arr_try_get_str(*items_ofs, 1), "two");

        auto cfg_ofs = out.try_get_obj(0, hk("cfg"));
        ASSERT_TRUE(cfg_ofs.has_value());
        ASSERT_EQ(*out.try_get_bool(*cfg_ofs, hk("flag")), true);
        ASSERT_EQ(*out.try_get_i64(*cfg_ofs, hk("count")), 7);

        auto sec_ofs = out.try_get_obj(0, hk("secret"));
        ASSERT_TRUE(sec_ofs.has_value());
        ASSERT_EQ(*out.try_get_bool(*sec_ofs, hk("redacted")), true);
    }

    // 2. Opaque value written via lite3.lens.set returns ErrorCode::TypeMismatch.
    {
        SchemaRegistry reg;
        register_all_core_dialects(reg);
        register_lite3_lens_dialect(reg);
        auto td = reg.dialect("test.opaque", 1);
        const TypeId handle_type = td.opaque_type("test.opaque.handle");
        td.op("test.opaque.make", NodeCategory::Expr).returns(kTypeAny);
        auto schema = reg.freeze().value();
        const auto op = [&](std::string_view name) { return *schema->find_op(name); };

        AstBuilder b;
        NodeId mk = b.node(op("test.opaque.make"), NodeCategory::Expr).build();
        NodeId root = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                          .attr("key", Value::from_string_view("bad"))
                          .child(mk)
                          .build();
        b.add_root(root);

        PassManager pm;
        auto mod = pm.run(b.build_mutable(), *schema).value();

        ExecutionEngine engine(*schema);
        bind_lite3_lens_handlers(engine, *schema);
        static const int dummy_handle = 1;
        static TypeId g_handle_type = kTypeVoid;
        g_handle_type = handle_type;
        engine.bind_expr(op("test.opaque.make"),
                         [](ExecContext&, NodeView) -> Value {
                             return Value::from_opaque(g_handle_type, &dummy_handle);
                         });

        auto prog = compile_bytecode(mod, mod->roots[0], *schema, engine);
        ASSERT_TRUE(prog.ok());

        lite3cpp::Buffer in;
        in.init_object();
        lite3cpp::Buffer out;
        out.init_object();

        LensContext lctx{in.view(), &out, {}};
        HostContext host;
        host.set(kLensContextHostSlot, &lctx);
        EvalFrame frame;

        ExecResult res = BytecodeVM::run(*prog.value(), frame, host);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.signal, ExecSignal::Error);
        ASSERT_EQ(res.error, ErrorCode::TypeMismatch);
    }
}

TEST(lens_caller_frame_reuse_and_single_probe_types) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Copy all and compute clamped_score = ite(score > 100, 100, score) plus check bool/f64/str/null.
    AstBuilder b;
    NodeId c_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
    NodeId get_score = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                           .attr("path", Value::from_string_view("score"))
                           .build();
    NodeId lit_100a = b.node(op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(100))
                          .build();
    NodeId gt_100 = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(get_score)
                        .child(lit_100a)
                        .build();
    NodeId lit_100b = b.node(op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(100))
                          .build();
    NodeId get_score2 = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                            .attr("path", Value::from_string_view("score"))
                            .build();
    NodeId ite = b.node(op("core.logic.ite"), NodeCategory::Expr)
                     .child(gt_100)
                     .child(lit_100b)
                     .child(get_score2)
                     .build();
    NodeId set_clamped = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string_view("clamped"))
                             .child(ite)
                             .build();
    NodeId get_ratio = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                           .attr("path", Value::from_string_view("ratio"))
                           .build();
    NodeId set_ratio2 = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                            .attr("key", Value::from_string_view("ratio_copy"))
                            .child(get_ratio)
                            .build();
    NodeId get_flag = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                          .attr("path", Value::from_string_view("flag"))
                          .build();
    NodeId set_flag2 = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                           .attr("key", Value::from_string_view("flag_copy"))
                           .child(get_flag)
                           .build();
    NodeId get_tag = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                         .attr("path", Value::from_string_view("tag"))
                         .build();
    NodeId set_tag2 = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                          .attr("key", Value::from_string_view("tag_copy"))
                          .child(get_tag)
                          .build();
    NodeId get_nil = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                         .attr("path", Value::from_string_view("nil"))
                         .build();
    NodeId set_nil2 = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                          .attr("key", Value::from_string_view("nil_copy"))
                          .child(get_nil)
                          .build();

    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                      .child(c_all)
                      .child(set_clamped)
                      .child(set_ratio2)
                      .child(set_flag2)
                      .child(set_tag2)
                      .child(set_nil2)
                      .build();
    b.add_root(root);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema);
    ASSERT_TRUE(compiled.ok());

    EvalFrame reusable_frame;
    lite3cpp::Buffer out;

    for (int i = 0; i < 64; ++i) {
        lite3cpp::Buffer in;
        in.init_object();
        in.set_i64(0, hk("score"), 80 + i);
        in.set_f64(0, hk("ratio"), 1.5 + static_cast<double>(i));
        in.set_bool(0, hk("flag"), (i & 1) == 0);
        in.set_str(0, hk("tag"), i % 2 == 0 ? "even" : "odd");
        in.set_null(0, hk("nil"));

        ExecResult res = compiled.value()->apply(in.view(), out, reusable_frame);
        ASSERT_TRUE(res.ok());
        ASSERT_EQ(*out.try_get_i64(0, hk("clamped")), (80 + i > 100) ? 100 : (80 + i));
        ASSERT_EQ(*out.try_get_f64(0, hk("ratio_copy")), 1.5 + static_cast<double>(i));
        ASSERT_EQ(*out.try_get_bool(0, hk("flag_copy")), (i & 1) == 0);
        ASSERT_EQ(*out.try_get_str(0, hk("tag_copy")), (i % 2 == 0 ? "even" : "odd"));
        ASSERT_EQ(out.get_type_noexcept(0, hk("nil_copy")), lite3cpp::Type::Null);
    }
}

#ifdef DENDRON_LENS_HAS_NATIVE
TEST(lens_native_async_hotswap_matches_vm) {
    auto schema = default_lens_schema();
    const auto op = [&](std::string_view name) { return *schema->find_op(name); };

    // Redact SSN and clamp score via CompiledLens with NativeCompiler.
    AstBuilder b;
    NodeId c_all = b.node(op("lite3.lens.copy_all"), NodeCategory::Stmt).build();
    NodeId del_ssn = b.node(op("lite3.lens.drop"), NodeCategory::Stmt)
                         .attr("key", Value::from_string_view("ssn"))
                         .build();
    NodeId get_score = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                           .attr("path", Value::from_string_view("score"))
                           .build();
    NodeId lit_100a = b.node(op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(100))
                          .build();
    NodeId gt_100 = b.node(op("core.cmp.gt"), NodeCategory::Expr)
                        .child(get_score)
                        .child(lit_100a)
                        .build();
    NodeId lit_100b = b.node(op("core.literal.i64"), NodeCategory::Expr)
                          .attr("value", Value::from_i64(100))
                          .build();
    NodeId get_score2 = b.node(op("lite3.lens.get"), NodeCategory::Expr)
                            .attr("path", Value::from_string_view("score"))
                            .build();
    NodeId ite = b.node(op("core.logic.ite"), NodeCategory::Expr)
                     .child(gt_100)
                     .child(lit_100b)
                     .child(get_score2)
                     .build();
    NodeId set_clamped = b.node(op("lite3.lens.set"), NodeCategory::Stmt)
                             .attr("key", Value::from_string_view("clamped"))
                             .child(ite)
                             .build();
    NodeId root = b.node(op("core.control.seq"), NodeCategory::Stmt)
                      .child(c_all)
                      .child(del_ssn)
                      .child(set_clamped)
                      .build();
    b.add_root(root);

    NativeCompilerOptions opts;
    opts.allow_vm_fallback = true;
    NativeCompiler compiler(opts);

    auto compiled = CompiledLens::compile(b.build_mutable(), schema, {}, &compiler);
    ASSERT_TRUE(compiled.ok());
    ASSERT_TRUE(compiled.value()->native_handle() != nullptr);
    const bool ready = compiled.value()->native_handle()->wait_for_native(std::chrono::seconds(20));
    if (!ready) {
        std::fprintf(stderr, "native lens fallback_reason: %s\n",
                     compiled.value()->native_handle()->fallback_reason().c_str());
    }
    ASSERT_TRUE(ready);
    ASSERT_TRUE(compiled.value()->native_handle()->active_backend() == NativeBackend::NativeSo);

    lite3cpp::Buffer in;
    in.init_object();
    in.set_str(0, hk("ssn"), "123-45-6789");
    in.set_i64(0, hk("score"), 142);

    lite3cpp::Buffer out;
    EvalFrame frame;
    ExecResult res = compiled.value()->apply(in.view(), out, frame);
    ASSERT_TRUE(res.ok());
    ASSERT_FALSE(out.try_get_str(0, hk("ssn")).has_value());
    ASSERT_EQ(*out.try_get_i64(0, hk("clamped")), 100);
}
#endif
