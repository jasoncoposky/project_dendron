#include "dendron/ast.hpp"

#include <algorithm>
#include <cassert>

namespace dendron {

AstBuilder::NodeBuilder& AstBuilder::NodeBuilder::attr(std::string_view key, Value val) {
    PendingAttr pa;
    pa.key_hash = djb2_hash(key);
    pa.key_slice = owner_.intern_string(key);

    const TypeId tid = val.type_id();
    if (tid == kTypeString) {
        pa.patch_kind = ValuePatchKind::StringPool;
        pa.value_slice = owner_.intern_string(val.as_string_view());
    } else if (tid == kTypeBytes) {
        pa.patch_kind = ValuePatchKind::BytePool;
        pa.value_slice = owner_.intern_bytes(val.as_bytes_view());
    } else if (tid == kTypeList || tid == kTypeMap) {
        pa.value = val.materialize();
    } else {
        pa.value = std::move(val);
    }

    attrs_.push_back(std::move(pa));
    return *this;
}

AstBuilder::NodeBuilder& AstBuilder::NodeBuilder::child(NodeId id) {
    children_.push_back(id);
    return *this;
}

AstBuilder::NodeBuilder& AstBuilder::NodeBuilder::span(SourceSpan s) {
    span_.emplace(std::move(s));
    return *this;
}

NodeId AstBuilder::NodeBuilder::build() {
    return owner_.commit_node(op_, category_, children_, attrs_, span_);
}

AstBuilder::PoolSlice AstBuilder::intern_string(std::string_view s) {
    const auto offset = static_cast<uint32_t>(string_pool_.size());
    const auto length = static_cast<uint32_t>(s.size());
    string_pool_.append(s.data(), s.size());
    return PoolSlice{offset, length};
}

AstBuilder::PoolSlice AstBuilder::intern_bytes(BytesView b) {
    const auto offset = static_cast<uint32_t>(byte_pool_.size());
    const auto length = static_cast<uint32_t>(b.size);
    if (b.size > 0 && b.data != nullptr) {
        byte_pool_.insert(byte_pool_.end(), b.data, b.data + b.size);
    }
    return PoolSlice{offset, length};
}

NodeId AstBuilder::commit_node(OpId op,
                               NodeCategory cat,
                               std::vector<NodeId>& node_children,
                               std::vector<PendingAttr>& node_attrs,
                               std::optional<SourceSpan>& node_span) {
    Node n;
    n.op = op;
    n.category = cat;
    n.child_offset = static_cast<uint32_t>(children_.size());
    n.child_count = static_cast<uint16_t>(node_children.size());
    children_.insert(children_.end(), node_children.begin(), node_children.end());

    n.attr_offset = static_cast<uint32_t>(pending_attrs_.size());
    n.attr_count = static_cast<uint16_t>(node_attrs.size());
    for (auto& pa : node_attrs) {
        pending_attrs_.push_back(std::move(pa));
    }

    if (node_span.has_value()) {
        n.span_idx = static_cast<uint32_t>(spans_.size());
        spans_.push_back(std::move(*node_span));
    } else {
        n.span_idx = kInvalidSpan;
    }

    const auto id = static_cast<NodeId>(nodes_.size());
    nodes_.push_back(n);
    return id;
}

void AstBuilder::build_into(AstModule& mod) {
    mod.nodes = std::move(nodes_);
    mod.children = std::move(children_);
    mod.string_pool = std::move(string_pool_);
    mod.byte_pool = std::move(byte_pool_);
    mod.spans = std::move(spans_);
    mod.roots = std::move(roots_);
    mod.schema_fingerprint = schema_fingerprint_;

    // Ensure string_pool is heap-allocated (outside SSO) before taking string_views,
    // so moving AstModule preserves all string_view pointers into string_pool.
    if (!mod.string_pool.empty()) {
        constexpr size_t kMinHeapCapacity = 64;
        if (mod.string_pool.capacity() < kMinHeapCapacity) {
            mod.string_pool.reserve(kMinHeapCapacity);
        }
    }

    mod.attrs.clear();
    mod.attrs.reserve(pending_attrs_.size());
    const char* const str_base = mod.string_pool.data();
    const uint8_t* const byte_base = mod.byte_pool.data();

    for (auto& pa : pending_attrs_) {
        AttrEntry entry;
        entry.key_id = pa.key_id;
        entry.key_hash = pa.key_hash;
        entry.key = pa.key_slice.length > 0
                        ? std::string_view(str_base + pa.key_slice.offset, pa.key_slice.length)
                        : std::string_view{};

        if (pa.patch_kind == ValuePatchKind::StringPool) {
            const std::string_view sv =
                pa.value_slice.length > 0
                    ? std::string_view(str_base + pa.value_slice.offset, pa.value_slice.length)
                    : std::string_view{};
            entry.value = Value::from_string_view(sv);
        } else if (pa.patch_kind == ValuePatchKind::BytePool) {
            const BytesView bv =
                pa.value_slice.length > 0
                    ? BytesView{byte_base + pa.value_slice.offset, pa.value_slice.length}
                    : BytesView{};
            entry.value = Value::from_bytes_view(bv);
        } else {
            entry.value = std::move(pa.value);
        }

        mod.attrs.push_back(std::move(entry));
    }

    pending_attrs_.clear();
    schema_fingerprint_ = 0;
}

AstModule AstBuilder::build_mutable() {
    AstModule mod;
    build_into(mod);
    return mod;
}

std::shared_ptr<const AstModule> AstBuilder::finish() {
    auto mod = std::make_shared<AstModule>();
    build_into(*mod);
    return mod;
}

}  // namespace dendron
