#include "dendron/ast.hpp"
#include "dendron/codec_lite3.hpp"
#include "dendron/dialects.hpp"
#include "dendron/engine.hpp"
#include "dendron/pass.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include "buffer.hpp"

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace dendron;

#define DEMO_CHECK(cond)                                                             \
    do {                                                                             \
        if (!(cond)) {                                                               \
            std::fprintf(stderr, "PEP demo check failed at %s:%d: %s\n", __FILE__,   \
                         __LINE__, #cond);                                           \
            std::exit(1);                                                            \
        }                                                                            \
    } while (0)

constexpr uint16_t kHostSlotRequest = 0;
constexpr uint16_t kHostSlotPrincipal = 1;
constexpr uint16_t kHostSlotPolicyCtx = 2;

constexpr uint32_t kHashKeyAttr = djb2_hash("key");
constexpr uint32_t kHashAttrAttr = djb2_hash("attr");
constexpr uint32_t kHashReasonAttr = djb2_hash("reason");

struct PolicyContext {
    bool allowed = false;
    std::string reason;
    std::vector<std::string> audit_log;

    void reset() {
        allowed = false;
        reason.clear();
        audit_log.clear();
    }
};

struct ScheduledEntry {
    uint64_t delay_ms = 0;
    AsyncTask task;
};

struct DemoAsyncQueue {
    std::vector<ScheduledEntry> tasks;

    static void schedule_cb(void* user_data, uint64_t delay_ms, AsyncTask task) {
        auto* self = static_cast<DemoAsyncQueue*>(user_data);
        self->tasks.push_back(ScheduledEntry{delay_ms, std::move(task)});
    }
};

void register_lithos_pep_dialect(SchemaRegistry& reg) {
    auto d = reg.dialect("lithos.pep", 1);

    d.op("lithos.pep.req_str", NodeCategory::Expr)
        .attr("key", kTypeString, true)
        .returns(kTypeString)
        .description("Zero-copy lookup of a string field from the Lite3 request buffer")
        .tag("pep");

    d.op("lithos.pep.principal_avu", NodeCategory::Expr)
        .attr("attr", kTypeString, true)
        .returns(kTypeAny)
        .description("Zero-copy lookup of an AVU attribute from the Lite3 principal buffer")
        .tag("pep");

    d.op("lithos.pep.allow", NodeCategory::Stmt)
        .returns(kTypeStmt)
        .description("Allow the request and halt policy evaluation")
        .tag("pep");

    d.op("lithos.pep.deny", NodeCategory::Stmt)
        .attr("reason", kTypeString, true)
        .returns(kTypeStmt)
        .description("Deny the request with a reason and halt policy evaluation")
        .tag("pep");

    d.op("lithos.pep.audit", NodeCategory::Stmt)
        .child("msg", NodeCategory::Expr, kTypeAny)
        .returns(kTypeStmt)
        .description("Record an audit log message")
        .tag("pep");
}

Value handle_req_str(ExecContext& ctx, NodeView node) {
    const AttrEntry* key_attr = node.find_attr_hashed(kHashKeyAttr, "key");
    if (key_attr == nullptr || key_attr->value.type_id() != kTypeString) {
        ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
        return Value::null();
    }
    const auto* req_buf = ctx.host().get<const lite3cpp::Buffer>(kHostSlotRequest);
    if (req_buf == nullptr) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return Value::null();
    }

    const std::string_view field = key_attr->value.as_string_view();
    const lite3cpp::HashedKey hk(field, djb2_hash(field));
    if (auto sv = req_buf->try_get_str(0, hk)) {
        return Value::from_string_view(*sv);
    }
    return Value::from_string_view(std::string_view{});
}

Value handle_principal_avu(ExecContext& ctx, NodeView node) {
    const AttrEntry* attr_entry = node.find_attr_hashed(kHashAttrAttr, "attr");
    if (attr_entry == nullptr || attr_entry->value.type_id() != kTypeString) {
        ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
        return Value::null();
    }
    const auto* principal_buf = ctx.host().get<const lite3cpp::Buffer>(kHostSlotPrincipal);
    if (principal_buf == nullptr) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return Value::null();
    }

    const std::string_view avu_name = attr_entry->value.as_string_view();
    const lite3cpp::HashedKey hk(avu_name, djb2_hash(avu_name));
    if (auto sv = principal_buf->try_get_str(0, hk)) {
        return Value::from_string_view(*sv);
    }
    return Value::null();
}

ExecSignal handle_allow(ExecContext& ctx, NodeView node) {
    auto* policy_ctx = ctx.host().get<PolicyContext>(kHostSlotPolicyCtx);
    if (policy_ctx == nullptr) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return ExecSignal::Error;
    }
    policy_ctx->allowed = true;
    return ExecSignal::Halt;
}

ExecSignal handle_deny(ExecContext& ctx, NodeView node) {
    auto* policy_ctx = ctx.host().get<PolicyContext>(kHostSlotPolicyCtx);
    if (policy_ctx == nullptr) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return ExecSignal::Error;
    }
    const AttrEntry* reason_attr = node.find_attr_hashed(kHashReasonAttr, "reason");
    if (reason_attr == nullptr || reason_attr->value.type_id() != kTypeString) {
        ctx.set_error(ErrorCode::MissingRequiredAttr, node.id());
        return ExecSignal::Error;
    }
    policy_ctx->allowed = false;
    const std::string_view reason_sv = reason_attr->value.as_string_view();
    policy_ctx->reason.assign(reason_sv.data(), reason_sv.size());
    return ExecSignal::Halt;
}

ExecSignal handle_audit(ExecContext& ctx, NodeView node) {
    auto* policy_ctx = ctx.host().get<PolicyContext>(kHostSlotPolicyCtx);
    if (policy_ctx == nullptr) {
        ctx.set_error(ErrorCode::DomainValidationFailed, node.id());
        return ExecSignal::Error;
    }
    const auto children = node.children();
    if (children.empty()) {
        ctx.set_error(ErrorCode::ArityMismatch, node.id());
        return ExecSignal::Error;
    }
    Value msg = ctx.eval_expr(children[0]);
    if (ctx.has_error()) {
        return ExecSignal::Error;
    }
    if (msg.type_id() == kTypeString) {
        const std::string_view sv = msg.as_string_view();
        policy_ctx->audit_log.emplace_back(sv.data(), sv.size());
    } else if (msg.type_id() == kTypeInt64) {
        policy_ctx->audit_log.push_back(std::to_string(msg.as_i64()));
    } else if (msg.type_id() == kTypeBool) {
        policy_ctx->audit_log.push_back(msg.as_bool() ? "true" : "false");
    } else {
        policy_ctx->audit_log.push_back("<null>");
    }
    return ExecSignal::Continue;
}

void register_pep_handlers(ExecutionEngine& engine, const Schema& schema) {
    engine.bind_expr(*schema.find_op("lithos.pep.req_str"), &handle_req_str);
    engine.bind_expr(*schema.find_op("lithos.pep.principal_avu"), &handle_principal_avu);
    engine.bind_stmt(*schema.find_op("lithos.pep.allow"), &handle_allow);
    engine.bind_stmt(*schema.find_op("lithos.pep.deny"), &handle_deny);
    engine.bind_stmt(*schema.find_op("lithos.pep.audit"), &handle_audit);
}

std::string format_fingerprint(uint64_t fp) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "0x%016" PRIx64, fp);
    return std::string(buf);
}

}  // namespace

int main() {
    // 1. Register core dialects + lithos.pep@1 and freeze schema.
    SchemaRegistry reg;
    register_all_core_dialects(reg);
    register_lithos_pep_dialect(reg);

    auto schema_res = reg.freeze();
    DEMO_CHECK(schema_res.ok());
    const std::shared_ptr<const Schema> schema = schema_res.value();

    // 2. Decode a JSON policy (with UI metadata, let, all_of, unsorted core.cmp.in,
    //    if, delay -> audit, allow/deny).
    const std::string policy_json = R"({
        "version": 1,
        "schema_fingerprint": ")" + format_fingerprint(schema->fingerprint()) + R"(",
        "dialects": [
            "core.literal@1", "core.logic@1", "core.cmp@1",
            "core.arith@1", "core.control@1", "lithos.pep@1"
        ],
        "roots": [
            {
                "op": "core.control.seq",
                "ui": {"label": "Genomics PEP Policy", "x": 40, "y": 20},
                "children": [
                    {
                        "op": "core.control.let",
                        "attrs": {"name": "req_path"},
                        "children": {
                            "init": {
                                "op": "lithos.pep.req_str",
                                "attrs": {"key": "path"}
                            }
                        }
                    },
                    {
                        "op": "core.control.let",
                        "attrs": {"name": "req_action"},
                        "children": {
                            "init": {
                                "op": "lithos.pep.req_str",
                                "attrs": {"key": "action"}
                            }
                        }
                    },
                    {
                        "op": "core.control.if",
                        "ui": {"label": "Allow Researcher Read/Write", "collapsed": false},
                        "children": {
                            "cond": {
                                "op": "core.logic.all_of",
                                "children": [
                                    {
                                        "op": "core.cmp.in",
                                        "attrs": {"set": ["write", "read", "stat"]},
                                        "children": {
                                            "lhs": {
                                                "op": "core.control.var",
                                                "attrs": {"name": "req_action"}
                                            }
                                        }
                                    },
                                    {
                                        "op": "core.cmp.eq",
                                        "children": {
                                            "lhs": {
                                                "op": "lithos.pep.principal_avu",
                                                "attrs": {"attr": "role"}
                                            },
                                            "rhs": {
                                                "op": "core.literal.str",
                                                "attrs": {"value": "researcher"}
                                            }
                                        }
                                    },
                                    {
                                        "op": "core.cmp.prefix",
                                        "children": {
                                            "str": {
                                                "op": "core.control.var",
                                                "attrs": {"name": "req_path"}
                                            },
                                            "prefix": {
                                                "op": "core.literal.str",
                                                "attrs": {"value": "/zone/projects/"}
                                            }
                                        }
                                    }
                                ]
                            },
                            "then": {
                                "op": "core.control.seq",
                                "children": [
                                    {
                                        "op": "core.control.delay",
                                        "attrs": {"delay_ms": 250},
                                        "children": {
                                            "body": {
                                                "op": "lithos.pep.audit",
                                                "children": {
                                                    "msg": {
                                                        "op": "core.control.var",
                                                        "attrs": {"name": "req_path"}
                                                    }
                                                }
                                            }
                                        }
                                    },
                                    {
                                        "op": "lithos.pep.allow"
                                    }
                                ]
                            },
                            "else": {
                                "op": "lithos.pep.deny",
                                "attrs": {"reason": "unauthorized_access"}
                            }
                        }
                    }
                ]
            }
        ]
    })";

    DecodeOptions dec_opts;
    dec_opts.verify_fingerprint = true;
    dec_opts.validate_on_decode = true;

    auto decoded_json_res = decode_json(policy_json, *schema, dec_opts);
    DEMO_CHECK(decoded_json_res.ok());

    // Verify UI metadata survived JSON decode.
    {
        const AstModule& raw_mod = decoded_json_res.value();
        DEMO_CHECK(raw_mod.roots.size() == 1);
        NodeView root_view(&raw_mod, raw_mod.roots[0]);
        const AttrEntry* ui = root_view.find_attr("ui");
        DEMO_CHECK(ui != nullptr);
        DEMO_CHECK(ui->value.map_get("label")->as_string_view() == "Genomics PEP Policy");
    }

    // 3. Run PassManager (constant_fold, normalize_in_sets, bind_locals) -> sealed AstModule.
    PassManager pm;
    pm.add_transform(&constant_fold);
    pm.add_transform(&normalize_in_sets);
    pm.enable_bind_locals(true);

    auto sealed_res = pm.run(decoded_json_res.value(), *schema);
    DEMO_CHECK(sealed_res.ok());
    const std::shared_ptr<const AstModule> sealed_mod = sealed_res.value();

    // Verify normalize_in_sets sorted ["write", "read", "stat"] -> ["read", "stat", "write"].
    {
        const OpId op_cmp_in = *schema->find_op("core.cmp.in");
        bool checked_in_set = false;
        for (NodeId id = 0; id < sealed_mod->nodes.size(); ++id) {
            NodeView nv(sealed_mod.get(), id);
            if (nv.op() == op_cmp_in) {
                const AttrEntry* set_attr = nv.find_attr("set");
                DEMO_CHECK(set_attr != nullptr);
                const auto& list = *set_attr->value.as_list();
                DEMO_CHECK(list.size() == 3);
                DEMO_CHECK(list[0].as_string_view() == "read");
                DEMO_CHECK(list[1].as_string_view() == "stat");
                DEMO_CHECK(list[2].as_string_view() == "write");
                checked_in_set = true;
            }
        }
        DEMO_CHECK(checked_in_set);
    }

    // 4. Transport sealed AST over binary lite3cpp::Buffer and re-run PassManager.
    lite3cpp::Buffer wire_buf;
    auto enc_res = encode_lite3(*sealed_mod, *schema, wire_buf);
    DEMO_CHECK(enc_res.ok());
    DEMO_CHECK(wire_buf.size() > 0);

    auto wire_dec_res = decode_lite3(wire_buf, *schema, dec_opts);
    DEMO_CHECK(wire_dec_res.ok());
    DEMO_CHECK(wire_dec_res.value().schema_fingerprint == schema->fingerprint());

    auto transported_res = pm.run(wire_dec_res.value(), *schema);
    DEMO_CHECK(transported_res.ok());
    const std::shared_ptr<const AstModule> transported_mod = transported_res.value();

    // 5. Bind handlers on ExecutionEngine.
    ExecutionEngine engine(*schema);
    register_core_handlers(engine, *schema);
    register_pep_handlers(engine, *schema);

    // 6. Case 1: Allowed request + deferred audit surviving request buffer mutation.
    lite3cpp::Buffer req_buf;
    req_buf.init_object();
    req_buf.set_str(0, lite3cpp::HashedKey("action"), "read");
    req_buf.set_str(0, lite3cpp::HashedKey("path"), "/zone/projects/genomics/sample.bam");

    lite3cpp::Buffer principal_buf;
    principal_buf.init_object();
    principal_buf.set_str(0, lite3cpp::HashedKey("role"), "researcher");

    PolicyContext policy_ctx;
    DemoAsyncQueue async_queue;
    AsyncScheduler scheduler{&DemoAsyncQueue::schedule_cb, &async_queue};

    HostContext host;
    host.set(kHostSlotRequest, &req_buf);
    host.set(kHostSlotPrincipal, &principal_buf);
    host.set(kHostSlotPolicyCtx, &policy_ctx);

    EvalFrame frame;
    ExecResult r1 = engine.exec(transported_mod, transported_mod->roots[0], frame, host,
                                ExecLimits{}, &scheduler);
    DEMO_CHECK(r1.ok());
    DEMO_CHECK(r1.signal == ExecSignal::Halt);
    DEMO_CHECK(policy_ctx.allowed);
    DEMO_CHECK(policy_ctx.reason.empty());
    DEMO_CHECK(policy_ctx.audit_log.empty());
    DEMO_CHECK(async_queue.tasks.size() == 1);
    DEMO_CHECK(async_queue.tasks[0].delay_ms == 250);

    // Confirm req_path in the live EvalFrame is a zero-copy string_view pointing into req_buf.
    {
        const Value& slot0 = frame.slot(0);
        DEMO_CHECK(std::holds_alternative<std::string_view>(slot0.storage()));
        const char* sv_ptr = slot0.as_string_view().data();
        const auto* buf_begin = reinterpret_cast<const char*>(req_buf.data());
        const auto* buf_end = buf_begin + req_buf.size();
        DEMO_CHECK(sv_ptr >= buf_begin && sv_ptr < buf_end);
    }

    // Mutate the original request buffer before executing the deferred AsyncTask.
    req_buf.init_object();
    req_buf.set_str(0, lite3cpp::HashedKey("action"), "MUTATED");
    req_buf.set_str(0, lite3cpp::HashedKey("path"), "/corrupted/overwritten/buffer/data!!");

    // Execute the deferred AsyncTask: its materialized EvalFrame must still hold the original path.
    {
        AsyncTask& deferred = async_queue.tasks[0].task;
        ExecResult r_async = engine.exec(deferred.module, deferred.body, deferred.frame, host);
        DEMO_CHECK(r_async.ok());
        DEMO_CHECK(policy_ctx.audit_log.size() == 1);
        DEMO_CHECK(policy_ctx.audit_log[0] == "/zone/projects/genomics/sample.bam");
    }

    // 7. Case 2: Denied request.
    lite3cpp::Buffer req_buf2;
    req_buf2.init_object();
    req_buf2.set_str(0, lite3cpp::HashedKey("action"), "drop_table");
    req_buf2.set_str(0, lite3cpp::HashedKey("path"), "/zone/projects/genomics/sample.bam");

    lite3cpp::Buffer principal_buf2;
    principal_buf2.init_object();
    principal_buf2.set_str(0, lite3cpp::HashedKey("role"), "guest");

    policy_ctx.reset();
    async_queue.tasks.clear();
    frame.reset();
    host.set(kHostSlotRequest, &req_buf2);
    host.set(kHostSlotPrincipal, &principal_buf2);

    ExecResult r2 = engine.exec(transported_mod, transported_mod->roots[0], frame, host,
                                ExecLimits{}, &scheduler);
    DEMO_CHECK(r2.ok());
    DEMO_CHECK(r2.signal == ExecSignal::Halt);
    DEMO_CHECK(!policy_ctx.allowed);
    DEMO_CHECK(policy_ctx.reason == "unauthorized_access");
    DEMO_CHECK(async_queue.tasks.empty());

    // 8. Export schema JSON and verify lithos.pep.req_str is present.
    auto schema_json_res = export_schema_json(*schema);
    DEMO_CHECK(schema_json_res.ok());
    DEMO_CHECK(schema_json_res.value().find("lithos.pep.req_str") != std::string::npos);

    std::printf("pep_policy_demo: PASS (wire=%zu bytes, audit='%s')\n",
                wire_buf.size(), "/zone/projects/genomics/sample.bam");
    return 0;
}
