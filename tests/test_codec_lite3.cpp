#include "test_main.hpp"

#include "dendron/ast.hpp"
#include "dendron/codec_lite3.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include "buffer.hpp"
#include "json.hpp"

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <string>
#include <vector>

namespace {

using namespace dendron;

std::shared_ptr<const Schema> build_core_schema() {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto res = reg.freeze();
    return res.value();
}

std::string format_fp(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

TEST(binary_lite3_round_trip_all_types_and_ui) {
    auto schema = build_core_schema();

    AstBuilder b;
    b.set_schema_fingerprint(schema->fingerprint());

    const OpId op_seq = *schema->find_op("core.control.seq");
    const OpId op_if = *schema->find_op("core.control.if");
    const OpId op_ret = *schema->find_op("core.control.return");
    const OpId op_bool = *schema->find_op("core.literal.bool");
    const OpId op_i64 = *schema->find_op("core.literal.i64");
    const OpId op_f64 = *schema->find_op("core.literal.f64");
    const OpId op_str = *schema->find_op("core.literal.str");
    const OpId op_bytes = *schema->find_op("core.literal.bytes");
    const OpId op_list = *schema->find_op("core.literal.list");
    const OpId op_map = *schema->find_op("core.literal.map");
    const OpId op_let = *schema->find_op("core.control.let");

    // Scalar + bytes + list + map literals
    const NodeId n_bool = b.node(op_bool, NodeCategory::Expr)
                              .attr("value", Value::from_bool(true))
                              .build();
    const NodeId n_i64 = b.node(op_i64, NodeCategory::Expr)
                             .attr("value", Value::from_i64(42))
                             .attr("ui", Value::from_map({{"color", Value::from_string("blue")}}))
                             .build();
    const NodeId n_f64 = b.node(op_f64, NodeCategory::Expr)
                             .attr("value", Value::from_f64(3.25))
                             .build();
    const NodeId n_str = b.node(op_str, NodeCategory::Expr)
                             .attr("value", Value::from_string("hello-dendron"))
                             .build();
    const std::vector<uint8_t> raw_bytes = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x7F};
    const NodeId n_bytes = b.node(op_bytes, NodeCategory::Expr)
                               .attr("value", Value::from_bytes(raw_bytes))
                               .build();

    ValueListEntries list_entries;
    list_entries.push_back(Value::from_i64(1));
    list_entries.push_back(Value::from_string("two"));
    list_entries.push_back(Value::null());
    list_entries.push_back(Value::from_bytes({0x01, 0x02}));
    const NodeId n_list = b.node(op_list, NodeCategory::Expr)
                              .attr("value", Value::from_list(std::move(list_entries)))
                              .build();

    ValueMapEntries map_entries;
    map_entries.emplace_back("k_int", Value::from_i64(-99));
    map_entries.emplace_back("k_bool", Value::from_bool(false));
    map_entries.emplace_back("k_str", Value::from_string("val"));
    const NodeId n_map = b.node(op_map, NodeCategory::Expr)
                             .attr("value", Value::from_map(std::move(map_entries)))
                             .build();

    const NodeId s1 = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("a")).child(n_i64).build();
    const NodeId s2 = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("b")).child(n_f64).build();
    const NodeId s3 = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("c")).child(n_str).build();
    const NodeId s4 = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("d")).child(n_bytes).build();
    const NodeId s5 = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("e")).child(n_list).build();
    const NodeId s6 = b.node(op_let, NodeCategory::Stmt).attr("name", Value::from_string("f")).child(n_map).build();

    const NodeId ret_then = b.node(op_ret, NodeCategory::Stmt).child(n_i64).build();
    const NodeId ret_else = b.node(op_ret, NodeCategory::Stmt).child(n_f64).build();

    ValueMapEntries ui_meta;
    ui_meta.emplace_back("x", Value::from_i64(120));
    ui_meta.emplace_back("y", Value::from_i64(240));
    ui_meta.emplace_back("label", Value::from_string("Main Branch"));

    const NodeId n_if = b.node(op_if, NodeCategory::Stmt)
                            .attr("ui", Value::from_map(std::move(ui_meta)))
                            .child(n_bool)
                            .child(ret_then)
                            .child(ret_else)
                            .build();

    const NodeId root = b.node(op_seq, NodeCategory::Stmt)
                            .child(s1)
                            .child(s2)
                            .child(s3)
                            .child(s4)
                            .child(s5)
                            .child(s6)
                            .child(n_if)
                            .build();
    b.add_root(root);

    AstModule orig = b.build_mutable();

    // Encode directly into reusable lite3cpp::Buffer.
    lite3cpp::Buffer buf;
    auto enc_res = encode_lite3(orig, *schema, buf);
    ASSERT_TRUE(enc_res.ok());
    ASSERT_GT(buf.size(), static_cast<size_t>(0));

    // Verify wire structure: "ui" is emitted at top level and NOT duplicated inside "attrs".
    auto roots_ofs = buf.try_get_arr(0, lite3cpp::HashedKey("roots"));
    ASSERT_TRUE(roots_ofs.has_value());
    auto root_ofs = buf.arr_try_get_obj(*roots_ofs, 0);
    ASSERT_TRUE(root_ofs.has_value());
    auto seq_children = buf.try_get_arr(*root_ofs, lite3cpp::HashedKey("children"));
    ASSERT_TRUE(seq_children.has_value());

    // On s1 -> n_i64 (which has BOTH "value" attr and "ui"), "attrs" has "value" and NOT "ui".
    auto s1_ofs = buf.arr_try_get_obj(*seq_children, 0);
    ASSERT_TRUE(s1_ofs.has_value());
    auto s1_children = buf.try_get_obj(*s1_ofs, lite3cpp::HashedKey("children"));
    ASSERT_TRUE(s1_children.has_value());
    auto i64_ofs = buf.try_get_obj(*s1_children, lite3cpp::HashedKey("init"));
    ASSERT_TRUE(i64_ofs.has_value());
    auto i64_attrs = buf.try_get_obj(*i64_ofs, lite3cpp::HashedKey("attrs"));
    ASSERT_TRUE(i64_attrs.has_value());
    ASSERT_EQ(*buf.try_get_i64(*i64_attrs, lite3cpp::HashedKey("value")), 42);
    ASSERT_EQ(buf.get_type_noexcept(*i64_attrs, lite3cpp::HashedKey("ui")), lite3cpp::Type::Invalid);
    auto i64_ui = buf.try_get_obj(*i64_ofs, lite3cpp::HashedKey("ui"));
    ASSERT_TRUE(i64_ui.has_value());
    ASSERT_EQ(*buf.try_get_str(*i64_ui, lite3cpp::HashedKey("color")), "blue");

    auto if_ofs = buf.arr_try_get_obj(*seq_children, 6);
    ASSERT_TRUE(if_ofs.has_value());
    ASSERT_EQ(buf.get_type_noexcept(*if_ofs, lite3cpp::HashedKey("ui")), lite3cpp::Type::Object);
    // "if" has no regular attrs, so "attrs" should not be present at all.
    ASSERT_EQ(buf.get_type_noexcept(*if_ofs, lite3cpp::HashedKey("attrs")), lite3cpp::Type::Invalid);
    // Fixed op "if" emits named-object "children".
    ASSERT_EQ(buf.get_type_noexcept(*if_ofs, lite3cpp::HashedKey("children")), lite3cpp::Type::Object);

    // Decode back with fingerprint verification & validation enabled.
    DecodeOptions opts;
    opts.verify_fingerprint = true;
    opts.validate_on_decode = true;

    auto dec_res = decode_lite3(buf, *schema, opts);
    ASSERT_TRUE(dec_res.ok());
    const AstModule& decoded = dec_res.value();
    ASSERT_EQ(decoded.roots.size(), static_cast<size_t>(1));
    ASSERT_EQ(decoded.schema_fingerprint, schema->fingerprint());

    NodeView dec_root(&decoded, decoded.roots[0]);
    ASSERT_EQ(dec_root.op(), op_seq);
    ASSERT_EQ(dec_root.children().size(), static_cast<size_t>(7));

    // Verify bytes literal preserved natively.
    NodeView dec_let_d(&decoded, dec_root.children()[3]);
    NodeView dec_bytes(&decoded, dec_let_d.children()[0]);
    ASSERT_EQ(dec_bytes.op(), op_bytes);
    const AttrEntry* bytes_attr = dec_bytes.find_attr("value");
    ASSERT_TRUE(bytes_attr != nullptr);
    ASSERT_EQ(bytes_attr->value.type_id(), kTypeBytes);
    ASSERT_EQ(bytes_attr->value.as_bytes_view().size, raw_bytes.size());
    ASSERT_EQ(std::memcmp(bytes_attr->value.as_bytes_view().data, raw_bytes.data(), raw_bytes.size()), 0);

    // Verify list literal preserved (including nested bytes and null).
    NodeView dec_let_e(&decoded, dec_root.children()[4]);
    NodeView dec_list(&decoded, dec_let_e.children()[0]);
    const AttrEntry* list_attr = dec_list.find_attr("value");
    ASSERT_TRUE(list_attr != nullptr);
    ASSERT_EQ(list_attr->value.type_id(), kTypeList);
    ASSERT_EQ(list_attr->value.as_list()->size(), static_cast<size_t>(4));
    ASSERT_EQ((*list_attr->value.as_list())[0].as_i64(), 1);
    ASSERT_EQ((*list_attr->value.as_list())[1].as_string_view(), "two");
    ASSERT_TRUE((*list_attr->value.as_list())[2].is_null());
    ASSERT_EQ((*list_attr->value.as_list())[3].type_id(), kTypeBytes);

    // Verify map literal preserved.
    NodeView dec_let_f(&decoded, dec_root.children()[5]);
    NodeView dec_map(&decoded, dec_let_f.children()[0]);
    const AttrEntry* map_attr = dec_map.find_attr("value");
    ASSERT_TRUE(map_attr != nullptr);
    ASSERT_EQ(map_attr->value.type_id(), kTypeMap);
    ASSERT_EQ(map_attr->value.map_get("k_int")->as_i64(), -99);
    ASSERT_EQ(map_attr->value.map_get("k_bool")->as_bool(), false);
    ASSERT_EQ(map_attr->value.map_get("k_str")->as_string_view(), "val");

    // Verify "ui" attr preserved on the "if" node, and JSON pointer span recorded.
    NodeView dec_if(&decoded, dec_root.children()[6]);
    ASSERT_EQ(dec_if.op(), op_if);
    const AttrEntry* ui_attr = dec_if.find_attr("ui");
    ASSERT_TRUE(ui_attr != nullptr);
    ASSERT_EQ(ui_attr->value.type_id(), kTypeMap);
    ASSERT_EQ(ui_attr->value.map_get("x")->as_i64(), 120);
    ASSERT_EQ(ui_attr->value.map_get("y")->as_i64(), 240);
    ASSERT_EQ(ui_attr->value.map_get("label")->as_string_view(), "Main Branch");
    ASSERT_TRUE(dec_if.span() != nullptr);
    ASSERT_EQ(dec_if.span()->path, "/roots/0/children/6");

    // Verify child of named-object fixed op got named JSON pointer path.
    NodeView dec_cond(&decoded, dec_if.children()[0]);
    ASSERT_TRUE(dec_cond.span() != nullptr);
    ASSERT_EQ(dec_cond.span()->path, "/roots/0/children/6/children/cond");

    // Re-encoding into the SAME buffer works cleanly (buffer reuse).
    auto enc_res2 = encode_lite3(decoded, *schema, buf);
    ASSERT_TRUE(enc_res2.ok());
    auto dec_res2 = decode_lite3(buf, *schema, opts);
    ASSERT_TRUE(dec_res2.ok());
}

TEST(json_round_trip_and_execution_equivalence) {
    auto schema = build_core_schema();

    // Compute: if ((10 + 20) > 25) return (10 + 20) * 2; else return 0;
    const std::string input_json = R"({
        "version": 1,
        "schema_fingerprint": ")" + format_fp(schema->fingerprint()) + R"(",
        "dialects": ["core.literal@1", "core.arith@1", "core.cmp@1", "core.control@1"],
        "roots": [
            {
                "op": "core.control.if",
                "ui": {"node_id": "if_1", "collapsed": false},
                "children": {
                    "cond": {
                        "op": "core.cmp.gt",
                        "children": {
                            "lhs": {
                                "op": "core.arith.add",
                                "children": {
                                    "lhs": {"op": "core.literal.i64", "attrs": {"value": 10}},
                                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 20}}
                                }
                            },
                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 25}}
                        }
                    },
                    "then": {
                        "op": "core.control.return",
                        "children": {
                            "value": {
                                "op": "core.arith.mul",
                                "children": {
                                    "lhs": {
                                        "op": "core.arith.add",
                                        "children": {
                                            "lhs": {"op": "core.literal.i64", "attrs": {"value": 10}},
                                            "rhs": {"op": "core.literal.i64", "attrs": {"value": 20}}
                                        }
                                    },
                                    "rhs": {"op": "core.literal.i64", "attrs": {"value": 2}}
                                }
                            }
                        }
                    },
                    "else": {
                        "op": "core.control.return",
                        "children": {
                            "value": {"op": "core.literal.i64", "attrs": {"value": 0}}
                        }
                    }
                }
            }
        ]
    })";

    DecodeOptions opts;
    opts.verify_fingerprint = true;
    opts.validate_on_decode = true;

    auto dec1 = decode_json(input_json, *schema, opts);
    ASSERT_TRUE(dec1.ok());

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    EvalFrame frame1;
    HostContext host1;
    ExecResult r1 = engine.exec(dec1.value(), dec1.value().roots[0], frame1, host1);
    ASSERT_TRUE(r1.ok());
    ASSERT_EQ(r1.signal, ExecSignal::Return);
    ASSERT_EQ(r1.value.as_i64(), 60);

    // Encode back to JSON and decode again.
    auto enc_json = encode_json(dec1.value(), *schema);
    ASSERT_TRUE(enc_json.ok());

    auto dec2 = decode_json(enc_json.value(), *schema, opts);
    ASSERT_TRUE(dec2.ok());

    EvalFrame frame2;
    HostContext host2;
    ExecResult r2 = engine.exec(dec2.value(), dec2.value().roots[0], frame2, host2);
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(r2.signal, ExecSignal::Return);
    ASSERT_EQ(r2.value.as_i64(), r1.value.as_i64());
    ASSERT_EQ(r2.value.as_i64(), 60);
}

TEST(fixed_op_named_and_positional_children) {
    auto schema = build_core_schema();

    const std::string named_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.control.if",
                "children": {
                    "else": {"op": "core.control.return", "children": {"value": {"op": "core.literal.i64", "attrs": {"value": 2}}}},
                    "cond": {"op": "core.literal.bool", "attrs": {"value": false}},
                    "then": {"op": "core.control.return", "children": {"value": {"op": "core.literal.i64", "attrs": {"value": 1}}}}
                }
            }
        ]
    })";

    const std::string positional_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.control.if",
                "children": [
                    {"op": "core.literal.bool", "attrs": {"value": false}},
                    {"op": "core.control.return", "children": [{"op": "core.literal.i64", "attrs": {"value": 1}}]},
                    {"op": "core.control.return", "children": [{"op": "core.literal.i64", "attrs": {"value": 2}}]}
                ]
            }
        ]
    })";

    auto dec_named = decode_json(named_json, *schema);
    ASSERT_TRUE(dec_named.ok());

    auto dec_pos = decode_json(positional_json, *schema);
    ASSERT_TRUE(dec_pos.ok());

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);

    EvalFrame f1, f2;
    HostContext h1, h2;
    ExecResult r1 = engine.exec(dec_named.value(), dec_named.value().roots[0], f1, h1);
    ExecResult r2 = engine.exec(dec_pos.value(), dec_pos.value().roots[0], f2, h2);
    ASSERT_TRUE(r1.ok());
    ASSERT_TRUE(r2.ok());
    ASSERT_EQ(r1.value.as_i64(), 2);
    ASSERT_EQ(r2.value.as_i64(), 2);

    // Reject unknown slot name on fixed op.
    const std::string bad_slot_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.control.if",
                "children": {
                    "cond": {"op": "core.literal.bool", "attrs": {"value": true}},
                    "then": {"op": "core.control.halt"},
                    "bogus": {"op": "core.control.halt"}
                }
            }
        ]
    })";
    auto bad_slot = decode_json(bad_slot_json, *schema);
    ASSERT_FALSE(bad_slot.ok());
    ASSERT_EQ(bad_slot.diagnostics()[0].code, ErrorCode::WireDecodeError);
    ASSERT_EQ(bad_slot.diagnostics()[0].span.path, "/roots/0/children/bogus");

    // Reject gap where an earlier slot ("then") is omitted while a later slot ("else") is provided.
    const std::string gap_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.control.if",
                "children": {
                    "cond": {"op": "core.literal.bool", "attrs": {"value": true}},
                    "else": {"op": "core.control.halt"}
                }
            }
        ]
    })";
    auto gap_res = decode_json(gap_json, *schema);
    ASSERT_FALSE(gap_res.ok());
    ASSERT_EQ(gap_res.diagnostics()[0].code, ErrorCode::WireDecodeError);
}

TEST(fingerprint_verification) {
    auto schema = build_core_schema();

    const std::string matching_json = R"({
        "version": 1,
        "schema_fingerprint": ")" + format_fp(schema->fingerprint()) + R"(",
        "roots": [{"op": "core.literal.i64", "attrs": {"value": 7}}]
    })";

    const std::string mismatched_json = R"({
        "version": 1,
        "schema_fingerprint": "0x000000000000dead",
        "roots": [{"op": "core.literal.i64", "attrs": {"value": 7}}]
    })";

    DecodeOptions strict_opts;
    strict_opts.verify_fingerprint = true;

    auto ok_res = decode_json(matching_json, *schema, strict_opts);
    ASSERT_TRUE(ok_res.ok());

    auto mismatch_res = decode_json(mismatched_json, *schema, strict_opts);
    ASSERT_FALSE(mismatch_res.ok());
    ASSERT_EQ(mismatch_res.diagnostics()[0].code, ErrorCode::SchemaFingerprintMismatch);
    ASSERT_EQ(mismatch_res.diagnostics()[0].span.path, "/schema_fingerprint");

    // Without verify_fingerprint, mismatched fingerprint is allowed.
    DecodeOptions lax_opts;
    lax_opts.verify_fingerprint = false;
    auto lax_res = decode_json(mismatched_json, *schema, lax_opts);
    ASSERT_TRUE(lax_res.ok());

    // Also verify int64 fingerprint accepted on binary decode.
    lite3cpp::Buffer buf;
    buf.init_object();
    buf.set_i64(0, lite3cpp::HashedKey("version"), 1);
    buf.set_i64(0, lite3cpp::HashedKey("schema_fingerprint"),
                static_cast<int64_t>(schema->fingerprint()));
    size_t roots = buf.set_arr(0, lite3cpp::HashedKey("roots"));
    size_t n0 = buf.arr_append_obj(roots);
    buf.set_str(n0, lite3cpp::HashedKey("op"), "core.literal.null");

    auto int_fp_res = decode_lite3(buf, *schema, strict_opts);
    ASSERT_TRUE(int_fp_res.ok());
}

TEST(error_handling_no_exceptions) {
    auto schema = build_core_schema();

    // 1. Malformed JSON -> WireDecodeError (no uncaught exception)
    auto malformed = decode_json("{ this is not valid json", *schema);
    ASSERT_FALSE(malformed.ok());
    ASSERT_EQ(malformed.diagnostics()[0].code, ErrorCode::WireDecodeError);

    // 2. Unknown op -> UnknownOp with JSON pointer SourceSpan
    const std::string unknown_op_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.control.if",
                "children": {
                    "cond": {"op": "custom.does_not_exist"},
                    "then": {"op": "core.control.halt"}
                }
            }
        ]
    })";
    auto unknown_res = decode_json(unknown_op_json, *schema);
    ASSERT_FALSE(unknown_res.ok());
    ASSERT_EQ(unknown_res.diagnostics()[0].code, ErrorCode::UnknownOp);
    ASSERT_EQ(unknown_res.diagnostics()[0].span.path, "/roots/0/children/cond");

    // 3. Depth limit exceeded during decode -> DepthLimitExceeded
    const std::string deep_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.logic.not",
                "children": {
                    "operand": {
                        "op": "core.logic.not",
                        "children": {
                            "operand": {
                                "op": "core.literal.bool",
                                "attrs": {"value": true}
                            }
                        }
                    }
                }
            }
        ]
    })";
    DecodeOptions depth_opts;
    depth_opts.limits.max_depth = 2;
    depth_opts.validate_on_decode = false;  // Prove depth is enforced DURING decode!
    auto depth_res = decode_json(deep_json, *schema, depth_opts);
    ASSERT_FALSE(depth_res.ok());
    ASSERT_EQ(depth_res.diagnostics()[0].code, ErrorCode::DepthLimitExceeded);
    ASSERT_EQ(depth_res.diagnostics()[0].span.path, "/roots/0/children/operand/children/operand");

    // 4. Node limit exceeded during decode -> NodeLimitExceeded
    DecodeOptions node_opts;
    node_opts.limits.max_nodes = 2;
    node_opts.validate_on_decode = false;
    auto node_res = decode_json(deep_json, *schema, node_opts);
    ASSERT_FALSE(node_res.ok());
    ASSERT_EQ(node_res.diagnostics()[0].code, ErrorCode::NodeLimitExceeded);

    // 5. Unsupported version -> WireDecodeError
    const std::string bad_ver_json = R"({
        "version": 99,
        "roots": []
    })";
    auto ver_res = decode_json(bad_ver_json, *schema);
    ASSERT_FALSE(ver_res.ok());
    ASSERT_EQ(ver_res.diagnostics()[0].code, ErrorCode::WireDecodeError);
    ASSERT_EQ(ver_res.diagnostics()[0].span.path, "/version");
}

TEST(export_schema_lite3_and_json) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto domain = reg.dialect("demo.domain", 2);
    const TypeId player_t = domain.opaque_type("demo.Player");
    domain.op("demo.heal", NodeCategory::Stmt)
        .child("target", NodeCategory::Expr, player_t)
        .attr("amount", kTypeInt64, true, Value::from_i64(10))
        .attr("mode", kTypeString, false, Value::from_string("instant"),
              {Value::from_string("instant"), Value::from_string("over_time")})
        .returns(kTypeStmt)
        .description("Heals the target player")
        .tag("combat")
        .tag("action");

    auto schema_res = reg.freeze();
    ASSERT_TRUE(schema_res.ok());
    const Schema& schema = *schema_res.value();

    // Export as JSON and parse back via lite3_json::from_json_string.
    auto json_res = export_schema_json(schema);
    ASSERT_TRUE(json_res.ok());
    ASSERT_FALSE(json_res.value().empty());

    lite3cpp::Buffer parsed = lite3cpp::lite3_json::from_json_string(json_res.value());
    lite3cpp::BufferView view = parsed.view();

    ASSERT_EQ(*parsed.try_get_i64(0, lite3cpp::HashedKey("version")), 1);
    ASSERT_EQ(*parsed.try_get_str(0, lite3cpp::HashedKey("schema_fingerprint")),
              format_fp(schema.fingerprint()));

    // Verify dialects present
    auto dialects_ofs = parsed.try_get_arr(0, lite3cpp::HashedKey("dialects"));
    ASSERT_TRUE(dialects_ofs.has_value());
    ASSERT_EQ(view.arr_size(*dialects_ofs), static_cast<uint32_t>(schema.dialects().size()));

    // Verify custom_types present
    auto types_ofs = parsed.try_get_arr(0, lite3cpp::HashedKey("custom_types"));
    ASSERT_TRUE(types_ofs.has_value());
    ASSERT_EQ(view.arr_size(*types_ofs), static_cast<uint32_t>(1));
    auto t0 = parsed.arr_try_get_obj(*types_ofs, 0);
    ASSERT_TRUE(t0.has_value());
    ASSERT_EQ(*parsed.try_get_str(*t0, lite3cpp::HashedKey("name")), "demo.Player");
    ASSERT_EQ(*parsed.try_get_str(*t0, lite3cpp::HashedKey("dialect")), "demo.domain");

    // Verify ops present and inspect demo.heal
    auto ops_ofs = parsed.try_get_arr(0, lite3cpp::HashedKey("ops"));
    ASSERT_TRUE(ops_ofs.has_value());
    ASSERT_EQ(view.arr_size(*ops_ofs), static_cast<uint32_t>(schema.op_count()));

    bool found_heal = false;
    bool found_variadic = false;
    const uint32_t op_count = view.arr_size(*ops_ofs);
    for (uint32_t i = 0; i < op_count; ++i) {
        auto op_ofs = parsed.arr_try_get_obj(*ops_ofs, i);
        ASSERT_TRUE(op_ofs.has_value());
        auto name = parsed.try_get_str(*op_ofs, lite3cpp::HashedKey("name"));
        ASSERT_TRUE(name.has_value());

        if (*name == "demo.heal") {
            found_heal = true;
            ASSERT_EQ(*parsed.try_get_str(*op_ofs, lite3cpp::HashedKey("dialect")), "demo.domain");
            ASSERT_EQ(*parsed.try_get_str(*op_ofs, lite3cpp::HashedKey("category")), "stmt");
            ASSERT_EQ(*parsed.try_get_str(*op_ofs, lite3cpp::HashedKey("return_type")), "stmt");
            ASSERT_EQ(*parsed.try_get_str(*op_ofs, lite3cpp::HashedKey("description")),
                      "Heals the target player");

            auto children_ofs = parsed.try_get_obj(*op_ofs, lite3cpp::HashedKey("children"));
            ASSERT_TRUE(children_ofs.has_value());
            ASSERT_EQ(*parsed.try_get_str(*children_ofs, lite3cpp::HashedKey("mode")), "fixed");
            auto slots_ofs = parsed.try_get_arr(*children_ofs, lite3cpp::HashedKey("slots"));
            ASSERT_TRUE(slots_ofs.has_value());
            ASSERT_EQ(view.arr_size(*slots_ofs), static_cast<uint32_t>(1));
            auto s0 = parsed.arr_try_get_obj(*slots_ofs, 0);
            ASSERT_EQ(*parsed.try_get_str(*s0, lite3cpp::HashedKey("name")), "target");
            ASSERT_EQ(*parsed.try_get_str(*s0, lite3cpp::HashedKey("expected_type")), "demo.Player");

            auto attrs_ofs = parsed.try_get_arr(*op_ofs, lite3cpp::HashedKey("attrs"));
            ASSERT_TRUE(attrs_ofs.has_value());
            ASSERT_EQ(view.arr_size(*attrs_ofs), static_cast<uint32_t>(2));
            auto a1 = parsed.arr_try_get_obj(*attrs_ofs, 1);
            ASSERT_EQ(*parsed.try_get_str(*a1, lite3cpp::HashedKey("name")), "mode");
            ASSERT_EQ(*parsed.try_get_str(*a1, lite3cpp::HashedKey("default_value")), "instant");
            auto allowed = parsed.try_get_arr(*a1, lite3cpp::HashedKey("allowed_values"));
            ASSERT_TRUE(allowed.has_value());
            ASSERT_EQ(view.arr_size(*allowed), static_cast<uint32_t>(2));

            auto tags_ofs = parsed.try_get_arr(*op_ofs, lite3cpp::HashedKey("tags"));
            ASSERT_TRUE(tags_ofs.has_value());
            ASSERT_EQ(view.arr_size(*tags_ofs), static_cast<uint32_t>(2));
            ASSERT_EQ(*parsed.arr_try_get_str(*tags_ofs, 0), "combat");
            ASSERT_EQ(*parsed.arr_try_get_str(*tags_ofs, 1), "action");
        } else if (*name == "core.logic.all_of") {
            found_variadic = true;
            auto children_ofs = parsed.try_get_obj(*op_ofs, lite3cpp::HashedKey("children"));
            ASSERT_TRUE(children_ofs.has_value());
            ASSERT_EQ(*parsed.try_get_str(*children_ofs, lite3cpp::HashedKey("mode")), "variadic");
            ASSERT_EQ(*parsed.try_get_i64(*children_ofs, lite3cpp::HashedKey("min_count")), 1);
            ASSERT_EQ(*parsed.try_get_i64(*children_ofs, lite3cpp::HashedKey("max_count")), 256);
        }
    }
    ASSERT_TRUE(found_heal);
    ASSERT_TRUE(found_variadic);

    // Also verify export_schema_lite3 directly into a Buffer.
    lite3cpp::Buffer direct_buf;
    auto direct_res = export_schema_lite3(schema, direct_buf);
    ASSERT_TRUE(direct_res.ok());
    ASSERT_EQ(*direct_buf.try_get_i64(0, lite3cpp::HashedKey("version")), 1);
}

TEST(corrupt_binary_and_forged_arr_size) {
    auto schema = build_core_schema();

    // 1. Empty buffer -> WireDecodeError
    lite3cpp::Buffer empty_buf;
    auto empty_res = decode_lite3(empty_buf, *schema);
    ASSERT_FALSE(empty_res.ok());
    ASSERT_EQ(empty_res.diagnostics()[0].code, ErrorCode::WireDecodeError);

    // 2. Truncated 4-byte buffer -> WireDecodeError
    const uint8_t tiny[4] = {0x01, 0x02, 0x03, 0x04};
    lite3cpp::Buffer trunc_buf(tiny, sizeof(tiny));
    auto trunc_res = decode_lite3(trunc_buf, *schema);
    ASSERT_FALSE(trunc_res.ok());
    ASSERT_EQ(trunc_res.diagnostics()[0].code, ErrorCode::WireDecodeError);

    // 3. Array-rooted buffer (non-object root) -> WireDecodeError
    lite3cpp::Buffer arr_root;
    arr_root.init_array();
    arr_root.arr_append_i64(0, 1);
    auto arr_root_res = decode_lite3(arr_root, *schema);
    ASSERT_FALSE(arr_root_res.ok());
    ASSERT_EQ(arr_root_res.diagnostics()[0].code, ErrorCode::WireDecodeError);

    // 4. Forged huge arr_size() header on "roots" -> fast WireDecodeError (no OOM/hang)
    {
        lite3cpp::Buffer buf;
        buf.init_object();
        buf.set_i64(0, lite3cpp::HashedKey("version"), 1);
        const size_t roots_ofs = buf.set_arr(0, lite3cpp::HashedKey("roots"));
        std::vector<uint8_t> raw(buf.data(), buf.data() + buf.size());
        auto* packed = reinterpret_cast<lite3cpp::PackedNodeLayout*>(raw.data() + roots_ofs);
        lite3cpp::MutableNodeView(packed).set_size(0x00FFFFFFu);
        lite3cpp::Buffer forged(std::move(raw));

        auto forged_res = decode_lite3(forged, *schema);
        ASSERT_FALSE(forged_res.ok());
        ASSERT_EQ(forged_res.diagnostics()[0].code, ErrorCode::WireDecodeError);
    }

    // 5. Forged huge arr_size() header on a list attribute -> fast WireDecodeError (no OOM/hang)
    {
        lite3cpp::Buffer buf;
        buf.init_object();
        buf.set_i64(0, lite3cpp::HashedKey("version"), 1);
        const size_t roots_ofs = buf.set_arr(0, lite3cpp::HashedKey("roots"));
        const size_t n0 = buf.arr_append_obj(roots_ofs);
        buf.set_str(n0, lite3cpp::HashedKey("op"), "core.literal.list");
        const size_t attrs_ofs = buf.set_obj(n0, lite3cpp::HashedKey("attrs"));
        const size_t list_ofs = buf.set_arr(attrs_ofs, lite3cpp::HashedKey("value"));

        std::vector<uint8_t> raw(buf.data(), buf.data() + buf.size());
        auto* packed = reinterpret_cast<lite3cpp::PackedNodeLayout*>(raw.data() + list_ofs);
        lite3cpp::MutableNodeView(packed).set_size(0x00FFFFFFu);
        lite3cpp::Buffer forged(std::move(raw));

        auto forged_res = decode_lite3(forged, *schema);
        ASSERT_FALSE(forged_res.ok());
        ASSERT_EQ(forged_res.diagnostics()[0].code, ErrorCode::WireDecodeError);
    }
}

TEST(zero_copy_buffer_from_view_decode) {
    auto schema = build_core_schema();
    const OpId op_add = *schema->find_op("core.arith.add");
    const OpId op_i64 = *schema->find_op("core.literal.i64");

    AstBuilder b;
    b.set_schema_fingerprint(schema->fingerprint());
    const NodeId lhs = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(19)).build();
    const NodeId rhs = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(23)).build();
    const NodeId root = b.node(op_add, NodeCategory::Expr).child(lhs).child(rhs).build();
    b.add_root(root);
    AstModule mod = b.build_mutable();

    lite3cpp::Buffer encoded;
    ASSERT_TRUE(encode_lite3(mod, *schema, encoded).ok());

    lite3cpp::Buffer view_buf = lite3cpp::Buffer::from_view(encoded.data(), encoded.size());
    ASSERT_TRUE(view_buf.is_view());

    DecodeOptions opts;
    opts.verify_fingerprint = true;
    auto dec = decode_lite3(view_buf, *schema, opts);
    ASSERT_TRUE(dec.ok());

    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    EvalFrame frame;
    HostContext host;
    ExecResult res = engine.eval(dec.value(), dec.value().roots[0], frame, host);
    ASSERT_TRUE(res.ok());
    ASSERT_EQ(res.value.as_i64(), 42);
}

TEST(reject_ui_inside_attrs) {
    auto schema = build_core_schema();

    const std::string bad_ui_json = R"({
        "version": 1,
        "roots": [
            {
                "op": "core.literal.i64",
                "attrs": {
                    "value": 123,
                    "ui": {"x": 10, "y": 20}
                }
            }
        ]
    })";

    auto res = decode_json(bad_ui_json, *schema);
    ASSERT_FALSE(res.ok());
    ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::WireDecodeError);
    ASSERT_EQ(res.diagnostics()[0].span.path, "/roots/0/attrs/ui");
}

TEST(encode_lite3_error_paths_clear_output) {
    auto schema = build_core_schema();
    const OpId op_not = *schema->find_op("core.logic.not");
    const OpId op_i64 = *schema->find_op("core.literal.i64");

    // Helper to pre-populate `out` with non-empty data before each error check.
    auto make_populated_buffer = []() {
        lite3cpp::Buffer out;
        out.init_object();
        out.set_i64(0, lite3cpp::HashedKey("sentinel"), 12345);
        return out;
    };

    // 1. Cycle detection -> ErrorCode::CycleDetected and out.size() == 0
    {
        AstModule cyclic;
        Node n;
        n.op = op_not;
        n.category = NodeCategory::Expr;
        n.child_offset = 0;
        n.child_count = 1;
        cyclic.nodes.push_back(n);
        cyclic.children.push_back(0);  // self-cycle
        cyclic.roots.push_back(0);

        lite3cpp::Buffer out = make_populated_buffer();
        ASSERT_GT(out.size(), static_cast<size_t>(0));
        auto res = encode_lite3(cyclic, *schema, out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::CycleDetected);
        ASSERT_EQ(out.size(), static_cast<size_t>(0));
    }

    // 2. Invalid NodeId -> ErrorCode::InvalidNodeId and out.size() == 0
    {
        AstModule bad_id;
        bad_id.roots.push_back(999);

        lite3cpp::Buffer out = make_populated_buffer();
        ASSERT_GT(out.size(), static_cast<size_t>(0));
        auto res = encode_lite3(bad_id, *schema, out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::InvalidNodeId);
        ASSERT_EQ(out.size(), static_cast<size_t>(0));
    }

    // 3. Opaque handle attr rejection -> ErrorCode::WireDecodeError and out.size() == 0
    {
        AstBuilder b;
        int dummy = 7;
        const NodeId n0 = b.node(op_i64, NodeCategory::Expr)
                              .attr("value", Value::from_opaque(kFirstCustomType, &dummy))
                              .build();
        b.add_root(n0);
        AstModule opaque_mod = b.build_mutable();

        lite3cpp::Buffer out = make_populated_buffer();
        ASSERT_GT(out.size(), static_cast<size_t>(0));
        auto res = encode_lite3(opaque_mod, *schema, out);
        ASSERT_FALSE(res.ok());
        ASSERT_EQ(res.diagnostics()[0].code, ErrorCode::WireDecodeError);
        ASSERT_EQ(out.size(), static_cast<size_t>(0));
    }
}

}  // namespace
