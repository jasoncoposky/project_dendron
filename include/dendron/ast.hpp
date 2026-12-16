#pragma once

#include "dendron/types.hpp"
#include "dendron/value.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron {

struct Node {
    OpId op = kInvalidOp;
    NodeCategory category = NodeCategory::Expr;
    TypeId resolved_type = kTypeVoid;
    uint16_t local_slot = kInvalidSlot;
    uint32_t child_offset = 0;
    uint16_t child_count = 0;
    uint16_t attr_count = 0;
    uint32_t attr_offset = 0;
    uint32_t span_idx = kInvalidSpan;
};

struct AttrEntry {
    AttrKeyId key_id = 0;
    uint32_t key_hash = 0;
    std::string_view key;
    Value value;
};

struct AstModule {
    AstModule() = default;
    AstModule(const AstModule&) = delete;
    AstModule& operator=(const AstModule&) = delete;
    AstModule(AstModule&&) noexcept = default;
    AstModule& operator=(AstModule&&) noexcept = default;

    std::vector<Node> nodes;
    std::vector<NodeId> children;
    std::vector<AttrEntry> attrs;
    std::vector<char> string_pool;
    std::vector<uint8_t> byte_pool;
    std::vector<SourceSpan> spans;
    std::vector<NodeId> roots;
    uint64_t schema_fingerprint = 0;
};

class NodeView {
public:
    constexpr NodeView() noexcept = default;
    constexpr NodeView(const AstModule* mod, NodeId id) noexcept : mod_(mod), id_(id) {}

    bool valid() const noexcept { return mod_ != nullptr && id_ < mod_->nodes.size(); }
    NodeId id() const noexcept { return id_; }
    const Node& node() const noexcept { return mod_->nodes[id_]; }
    OpId op() const noexcept { return node().op; }
    NodeCategory category() const noexcept { return node().category; }
    TypeId resolved_type() const noexcept { return node().resolved_type; }
    uint16_t local_slot() const noexcept { return node().local_slot; }

    std::span<const NodeId> children() const noexcept {
        const auto& n = node();
        if (n.child_count == 0) {
            return {};
        }
        return {mod_->children.data() + n.child_offset, n.child_count};
    }

    std::span<const AttrEntry> attrs() const noexcept {
        const auto& n = node();
        if (n.attr_count == 0) {
            return {};
        }
        return {mod_->attrs.data() + n.attr_offset, n.attr_count};
    }

    const AttrEntry* find_attr(std::string_view key) const noexcept {
        return find_attr_hashed(djb2_hash(key), key);
    }

    const AttrEntry* find_attr_hashed(uint32_t hash, std::string_view key) const noexcept {
        for (const auto& entry : attrs()) {
            if (entry.key_hash == hash && entry.key == key) {
                return &entry;
            }
        }
        return nullptr;
    }

    const SourceSpan* span() const noexcept {
        const auto& n = node();
        if (n.span_idx == kInvalidSpan || n.span_idx >= mod_->spans.size()) {
            return nullptr;
        }
        return &mod_->spans[n.span_idx];
    }

private:
    const AstModule* mod_ = nullptr;
    NodeId id_ = kInvalidNode;
};

static_assert(sizeof(NodeView) == 16, "NodeView must remain a 16-byte lightweight value");

class AstBuilder {
private:
    struct PoolSlice {
        uint32_t offset = 0;
        uint32_t length = 0;
    };

    enum class ValuePatchKind : uint8_t {
        None = 0,
        StringPool = 1,
        BytePool = 2,
    };

    struct PendingAttr {
        AttrKeyId key_id = 0;
        uint32_t key_hash = 0;
        PoolSlice key_slice{};
        Value value;
        ValuePatchKind patch_kind = ValuePatchKind::None;
        PoolSlice value_slice{};
    };

public:
    class NodeBuilder {
    public:
        static constexpr uint16_t kInlineChildren = 4;
        static constexpr uint16_t kInlineAttrs = 4;

        NodeBuilder& attr(std::string_view key, Value val);
        NodeBuilder& child(NodeId id);
        NodeBuilder& span(SourceSpan s);
        NodeId build();

    private:
        friend class AstBuilder;
        NodeBuilder(AstBuilder& owner, OpId op, NodeCategory cat) noexcept
            : owner_(owner), op_(op), category_(cat) {}

        AstBuilder& owner_;
        OpId op_;
        NodeCategory category_;
        uint16_t inline_child_count_ = 0;
        uint16_t inline_attr_count_ = 0;
        std::array<NodeId, kInlineChildren> inline_children_{};
        std::array<PendingAttr, kInlineAttrs> inline_attrs_{};
        std::vector<NodeId> overflow_children_;
        std::vector<PendingAttr> overflow_attrs_;
        std::optional<SourceSpan> span_;
    };

    NodeBuilder node(OpId op, NodeCategory cat) noexcept {
        return NodeBuilder(*this, op, cat);
    }

    void reserve(size_t est_nodes,
                 size_t est_children,
                 size_t est_attrs,
                 size_t est_string_bytes);
    void add_root(NodeId id) { roots_.push_back(id); }
    void set_schema_fingerprint(uint64_t fp) noexcept { schema_fingerprint_ = fp; }

    AstModule build_mutable();
    std::shared_ptr<const AstModule> finish();

private:
    PoolSlice intern_string(std::string_view s);
    PoolSlice intern_bytes(BytesView b);
    NodeId commit_node(NodeBuilder& nb);
    void build_into(AstModule& mod);

    std::vector<Node> nodes_;
    std::vector<NodeId> children_;
    std::vector<PendingAttr> pending_attrs_;
    std::vector<char> string_pool_;
    std::vector<uint8_t> byte_pool_;
    std::vector<SourceSpan> spans_;
    std::vector<NodeId> roots_;
    uint64_t schema_fingerprint_ = 0;
};

}  // namespace dendron
