#include "dendron/ast.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"
#include "test_main.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <string_view>

namespace {

std::atomic<bool> g_counting{false};
std::atomic<size_t> g_allocs{0};

}  // namespace

void* operator new(std::size_t size) {
    if (g_counting.load(std::memory_order_relaxed)) {
        g_allocs.fetch_add(1, std::memory_order_relaxed);
    }
    void* p = std::malloc(size == 0 ? 1 : size);
    if (!p) {
        std::abort();
    }
    return p;
}

void* operator new[](std::size_t size) {
    return ::operator new(size);
}

void operator delete(void* p) noexcept {
    std::free(p);
}

void operator delete(void* p, std::size_t) noexcept {
    std::free(p);
}

void operator delete[](void* p) noexcept {
    std::free(p);
}

void operator delete[](void* p, std::size_t) noexcept {
    std::free(p);
}

using namespace dendron;

namespace {

struct MockRequest {
    std::string_view country;
    std::string_view path;
    int64_t score = 0;
};

constexpr uint32_t kHashField = djb2_hash("field");
constexpr uint32_t kHashCountry = djb2_hash("country");
constexpr uint32_t kHashPath = djb2_hash("path");

Value handle_host_req_str(ExecContext& ctx, NodeView node) {
    const auto* req = ctx.host().get<const MockRequest>(0);
    if (req == nullptr) {
        return Value::from_string_view({});
    }
    const AttrEntry* field_attr = node.find_attr_hashed(kHashField, "field");
    if (field_attr == nullptr) {
        return Value::from_string_view({});
    }
    const std::string_view field = field_attr->value.as_string_view();
    const uint32_t fh = djb2_hash(field);
    if (fh == kHashCountry && field == "country") {
        return Value::from_string_view(req->country);
    }
    if (fh == kHashPath && field == "path") {
        return Value::from_string_view(req->path);
    }
    return Value::from_string_view({});
}

OpId op_of(const Schema& schema, std::string_view name) {
    auto id = schema.find_op(name);
    assert(id.has_value());
    return *id;
}

}  // namespace

TEST(hot_path_exec_and_eval_zero_allocations) {
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    auto hd = reg.dialect("host", 1);
    hd.op("host.req_str", NodeCategory::Expr)
        .attr("field", kTypeString, true)
        .returns(kTypeString);
    auto schema_res = reg.freeze();
    ASSERT_TRUE(schema_res.ok());
    const Schema& schema = *schema_res.value();

    ExecutionEngine engine(schema);
    register_core_handlers(engine, schema);
    engine.bind_expr(op_of(schema, "host.req_str"), &handle_host_req_str);

    const OpId op_i64 = op_of(schema, "core.literal.i64");
    const OpId op_str = op_of(schema, "core.literal.str");
    const OpId op_add = op_of(schema, "core.arith.add");
    const OpId op_all = op_of(schema, "core.logic.all_of");
    const OpId op_in = op_of(schema, "core.cmp.in");
    const OpId op_prefix = op_of(schema, "core.cmp.prefix");
    const OpId op_seq = op_of(schema, "core.control.seq");
    const OpId op_if = op_of(schema, "core.control.if");
    const OpId op_let = op_of(schema, "core.control.let");
    const OpId op_var = op_of(schema, "core.control.var");
    const OpId op_ret = op_of(schema, "core.control.return");
    const OpId op_req_str = op_of(schema, "host.req_str");

    // Program:
    // seq {
    //   let country = host.req_str(field="country")
    //   let path = host.req_str(field="path")
    //   if (all_of(country in ["US", "GB", "DE", "FR", "JP", "CA", "AU", "NL", "SE", "CH"],
    //              prefix(path, "/api/v1/"))) {
    //     return 200 + 0  // folded by constant_fold to 200
    //   } else {
    //     return 403
    //   }
    // }
    AstBuilder b;
    NodeId req_country = b.node(op_req_str, NodeCategory::Expr)
                             .attr("field", Value::from_string("country"))
                             .build();
    NodeId let_country = b.node(op_let, NodeCategory::Stmt)
                             .attr("name", Value::from_string("country"))
                             .child(req_country)
                             .build();

    NodeId req_path = b.node(op_req_str, NodeCategory::Expr)
                          .attr("field", Value::from_string("path"))
                          .build();
    NodeId let_path = b.node(op_let, NodeCategory::Stmt)
                          .attr("name", Value::from_string("path"))
                          .child(req_path)
                          .build();

    NodeId var_country = b.node(op_var, NodeCategory::Expr)
                             .attr("name", Value::from_string("country"))
                             .build();
    Value countries = Value::from_list({
        Value::from_string("US"), Value::from_string("GB"),
        Value::from_string("DE"), Value::from_string("FR"),
        Value::from_string("JP"), Value::from_string("CA"),
        Value::from_string("AU"), Value::from_string("NL"),
        Value::from_string("SE"), Value::from_string("CH"),
    });
    NodeId in_country = b.node(op_in, NodeCategory::Expr)
                            .child(var_country)
                            .attr("set", countries)
                            .build();

    NodeId var_path = b.node(op_var, NodeCategory::Expr)
                          .attr("name", Value::from_string("path"))
                          .build();
    NodeId lit_prefix = b.node(op_str, NodeCategory::Expr)
                            .attr("value", Value::from_string("/api/v1/"))
                            .build();
    NodeId has_prefix = b.node(op_prefix, NodeCategory::Expr)
                            .child(var_path)
                            .child(lit_prefix)
                            .build();

    NodeId cond = b.node(op_all, NodeCategory::Expr)
                      .child(in_country)
                      .child(has_prefix)
                      .build();

    NodeId n200 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(200)).build();
    NodeId n0 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(0)).build();
    NodeId add200 = b.node(op_add, NodeCategory::Expr).child(n200).child(n0).build();
    NodeId ret_ok = b.node(op_ret, NodeCategory::Stmt).child(add200).build();

    NodeId n403 = b.node(op_i64, NodeCategory::Expr).attr("value", Value::from_i64(403)).build();
    NodeId ret_deny = b.node(op_ret, NodeCategory::Stmt).child(n403).build();

    NodeId if_stmt = b.node(op_if, NodeCategory::Stmt)
                         .child(cond)
                         .child(ret_ok)
                         .child(ret_deny)
                         .build();

    NodeId root_stmt = b.node(op_seq, NodeCategory::Stmt)
                           .child(let_country)
                           .child(let_path)
                           .child(if_stmt)
                           .build();
    b.add_root(root_stmt);

    // Also add a pure expression root for engine.eval(...)
    NodeId eval_country = b.node(op_req_str, NodeCategory::Expr)
                              .attr("field", Value::from_string("country"))
                              .build();
    NodeId eval_in = b.node(op_in, NodeCategory::Expr)
                         .child(eval_country)
                         .attr("set", countries)
                         .build();
    b.add_root(eval_in);

    AstModule raw = b.build_mutable();

    PassManager pm;
    pm.add_transform(&constant_fold);
    pm.add_transform(&normalize_in_sets);
    pm.enable_bind_locals(true);
    auto sealed_res = pm.run(raw, schema);
    ASSERT_TRUE(sealed_res.ok());
    std::shared_ptr<const AstModule> sealed = sealed_res.value();

    EvalFrame frame;
    HostContext host;
    const MockRequest req_allow{"JP", "/api/v1/orders", 10};
    const MockRequest req_deny{"ZZ", "/admin/root", 0};

    // Enable allocation counting across 1,000 exec + eval iterations
    g_allocs.store(0, std::memory_order_relaxed);
    g_counting.store(true, std::memory_order_release);

    int allow_count = 0;
    int deny_count = 0;
    int eval_true_count = 0;

    for (int i = 0; i < 1000; ++i) {
        const MockRequest& req = (i & 1) == 0 ? req_allow : req_deny;
        frame.reset();
        host.set(0, &req);

        ExecResult exec_res = engine.exec(*sealed, sealed->roots[0], frame, host);
        if (exec_res.ok() && exec_res.signal == ExecSignal::Return) {
            if (exec_res.value.as_i64() == 200) {
                ++allow_count;
            } else if (exec_res.value.as_i64() == 403) {
                ++deny_count;
            }
        }

        ExecResult eval_res = engine.eval(*sealed, sealed->roots[1], frame, host);
        if (eval_res.ok() && eval_res.value.as_bool()) {
            ++eval_true_count;
        }
    }

    g_counting.store(false, std::memory_order_release);
    const size_t allocs = g_allocs.load(std::memory_order_relaxed);

    ASSERT_EQ(allocs, 0u);
    ASSERT_EQ(allow_count, 500);
    ASSERT_EQ(deny_count, 500);
    ASSERT_EQ(eval_true_count, 500);
}
