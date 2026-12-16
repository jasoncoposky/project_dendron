#include "dendron/ast.hpp"

#include <cassert>
#include <limits>

namespace dendron {

AstBuilder::NodeBuilder& AstBuilder::NodeBuilder::attr(std::string_view key, Value val) {
    PendingAttr pa;
    pa.key_hash = djb2_hash(key);
    pa.key_slice = owner_.intern_string(key);

    const ValueTag tag = val.tag();
    if (tag == ValueTag::StringView || tag == ValueTag::OwnedString) {
        pa.patch_kind = ValuePatchKind::StringPool;
        pa.value_slice = owner_.intern_string(val.as_string_view());
    } else if (tag == ValueTag::BytesView || tag == ValueTag::OwnedBytes) {
        pa.patch_kind = ValuePatchKind::BytePool;
        pa.value_slice = owner_.intern_bytes(val.as_bytes_view());
    } else if (tag == ValueTag::List || tag == ValueTag::Map) {
        pa.value = val.materialize();
    } else {
        pa.value = std::move(val);
    }

    if (inline_attr_count_ < kInlineAttrs) [[likely]] {
        inline_attrs_[inline_attr_count_++] = std::move(pa);
    } else {
        overflow_attrs_.push_back(std::move(pa));
    }
    return *this;
}

AstBuilder::NodeBuilder& AstBuilder::NodeBuilder::child(NodeId id) {
    if (inline_child_count_ < kInlineChildren) [[likely]] {
        inline_children_[inline_child_count_++] = id;
    } else {
        overflow_children_.push_back(id);
    }
    return *this;
}

AstBuilder::NodeBuilder& AstBuilder::NodeBuilder::span(SourceSpan s) {
    span_.emplace(std::move(s));
    return *this;
}

NodeId AstBuilder::NodeBuilder::build() {
    return owner_.commit_node(*this);
}

void AstBuilder::reserve(size_t est_nodes,
                         size_t est_children,
                         size_t est_attrs,
                         size_t est_string_bytes) {
    nodes_.reserve(est_nodes);
    children_.reserve(est_children);
    pending_attrs_.reserve(est_attrs);
    string_pool_.reserve(est_string_bytes);
}

AstBuilder::PoolSlice AstBuilder::intern_string(std::string_view s) {
    assert(string_pool_.size() <= std::numeric_limits<uint32_t>::max());
    const auto offset = static_cast<uint32_t>(string_pool_.size());
    if (s.empty() || s.data() == nullptr) {
        return PoolSlice{offset, 0};
    }
    assert(s.size() <= std::numeric_limits<uint32_t>::max() - string_pool_.size());
    const auto length = static_cast<uint32_t>(s.size());
    string_pool_.insert(string_pool_.end(), s.data(), s.data() + s.size());
    return PoolSlice{offset, length};
}

AstBuilder::PoolSlice AstBuilder::intern_bytes(BytesView b) {
    assert(byte_pool_.size() <= std::numeric_limits<uint32_t>::max());
    const auto offset = static_cast<uint32_t>(byte_pool_.size());
    if (b.size == 0 || b.data == nullptr) {
        return PoolSlice{offset, 0};
    }
    assert(b.size <= std::numeric_limits<uint32_t>::max() - byte_pool_.size());
    const auto length = static_cast<uint32_t>(b.size);
    byte_pool_.insert(byte_pool_.end(), b.data, b.data + b.size);
    return PoolSlice{offset, length};
}

NodeId AstBuilder::commit_node(NodeBuilder& nb) {
    const size_t total_children = nb.inline_child_count_ + nb.overflow_children_.size();
    const size_t total_attrs = nb.inline_attr_count_ + nb.overflow_attrs_.size();
    assert(children_.size() <= std::numeric_limits<uint32_t>::max());
    assert(total_children <= std::numeric_limits<uint16_t>::max());
    assert(pending_attrs_.size() <= std::numeric_limits<uint32_t>::max());
    assert(total_attrs <= std::numeric_limits<uint16_t>::max());
    assert(nodes_.size() < kInvalidNode);

    Node n;
    n.op = nb.op_;
    n.category = nb.category_;
    n.child_offset = static_cast<uint32_t>(children_.size());
    n.child_count = static_cast<uint16_t>(total_children);
    if (nb.inline_child_count_ > 0) {
        children_.insert(children_.end(),
                         nb.inline_children_.begin(),
                         nb.inline_children_.begin() + nb.inline_child_count_);
    }
    if (!nb.overflow_children_.empty()) [[unlikely]] {
        children_.insert(children_.end(),
                         nb.overflow_children_.begin(),
                         nb.overflow_children_.end());
    }

    n.attr_offset = static_cast<uint32_t>(pending_attrs_.size());
    n.attr_count = static_cast<uint16_t>(total_attrs);
    for (uint16_t i = 0; i < nb.inline_attr_count_; ++i) {
        pending_attrs_.push_back(std::move(nb.inline_attrs_[i]));
    }
    if (!nb.overflow_attrs_.empty()) [[unlikely]] {
        for (auto& pa : nb.overflow_attrs_) {
            pending_attrs_.push_back(std::move(pa));
        }
    }

    if (nb.span_.has_value()) {
        assert(spans_.size() < kInvalidSpan);
        n.span_idx = static_cast<uint32_t>(spans_.size());
        spans_.push_back(std::move(*nb.span_));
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
