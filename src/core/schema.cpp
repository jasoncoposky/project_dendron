#include "dendron/schema.hpp"
#ifdef DENDRON_USE_TELOS
#include "dendron_telos.h"
#endif

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <unordered_set>
#include <utility>

namespace dendron {

namespace {

struct BuiltinTypeEntry {
    TypeId id;
    std::string_view name;
};

constexpr std::array<BuiltinTypeEntry, 10> kBuiltinTypes = {{
    {kTypeVoid, "void"},
    {kTypeAny, "any"},
    {kTypeBool, "bool"},
    {kTypeInt64, "int64"},
    {kTypeFloat64, "float64"},
    {kTypeString, "string"},
    {kTypeBytes, "bytes"},
    {kTypeList, "list"},
    {kTypeMap, "map"},
    {kTypeStmt, "stmt"},
}};

std::string_view builtin_type_name(TypeId id) noexcept {
    switch (id) {
        case kTypeVoid: return "void";
        case kTypeAny: return "any";
        case kTypeBool: return "bool";
        case kTypeInt64: return "int64";
        case kTypeFloat64: return "float64";
        case kTypeString: return "string";
        case kTypeBytes: return "bytes";
        case kTypeList: return "list";
        case kTypeMap: return "map";
        case kTypeStmt: return "stmt";
        default: return {};
    }
}

bool is_builtin_type_name(std::string_view name) noexcept {
    for (const auto& entry : kBuiltinTypes) {
        if (entry.name == name) {
            return true;
        }
    }
    return false;
}

std::string_view resolve_type_name(TypeId id, const std::vector<TypeInfo>& custom_types) noexcept {
    if (std::string_view builtin = builtin_type_name(id); !builtin.empty()) {
        return builtin;
    }
    if (id >= kFirstCustomType) {
        const size_t idx = static_cast<size_t>(id - kFirstCustomType);
        if (idx < custom_types.size() && custom_types[idx].id == id) {
            return custom_types[idx].name;
        }
        for (const auto& t : custom_types) {
            if (t.id == id) {
                return t.name;
            }
        }
    }
    return {};
}

class Fnv1a64 {
public:
    static constexpr uint64_t kOffsetBasis = 14695981039346656037ULL;
    static constexpr uint64_t kPrime = 1099511628211ULL;

    void update_bytes(const void* data, size_t len) noexcept {
        if (len == 0) return;
#ifdef DENDRON_USE_TELOS
        telos_slice_u8 sl{static_cast<const uint8_t*>(data), static_cast<int64_t>(len)};
        hash_ = dendron_fnv1a_64_bytes(hash_, sl);
#else
        const auto* bytes = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i) {
            hash_ ^= static_cast<uint64_t>(bytes[i]);
            hash_ *= kPrime;
        }
#endif
    }

    void update_u8(uint8_t v) noexcept {
#ifdef DENDRON_USE_TELOS
        hash_ = dendron_fnv1a_64_step(hash_, static_cast<uint32_t>(v));
#else
        hash_ ^= static_cast<uint64_t>(v);
        hash_ *= kPrime;
#endif
    }

    void update_u16(uint16_t v) noexcept {
        uint8_t buf[2] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8u) & 0xFFu),
        };
        update_bytes(buf, sizeof(buf));
    }

    void update_u32(uint32_t v) noexcept {
        uint8_t buf[4] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8u) & 0xFFu),
            static_cast<uint8_t>((v >> 16u) & 0xFFu),
            static_cast<uint8_t>((v >> 24u) & 0xFFu),
        };
        update_bytes(buf, sizeof(buf));
    }

    void update_u64(uint64_t v) noexcept {
        uint8_t buf[8] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8u) & 0xFFu),
            static_cast<uint8_t>((v >> 16u) & 0xFFu),
            static_cast<uint8_t>((v >> 24u) & 0xFFu),
            static_cast<uint8_t>((v >> 32u) & 0xFFu),
            static_cast<uint8_t>((v >> 40u) & 0xFFu),
            static_cast<uint8_t>((v >> 48u) & 0xFFu),
            static_cast<uint8_t>((v >> 56u) & 0xFFu),
        };
        update_bytes(buf, sizeof(buf));
    }

    void update_string(std::string_view s) noexcept {
        update_u64(static_cast<uint64_t>(s.size()));
        if (!s.empty()) {
            update_bytes(s.data(), s.size());
        }
    }

    uint64_t finish() const noexcept { return hash_; }

private:
    uint64_t hash_ = kOffsetBasis;
};

void hash_type_id(Fnv1a64& h, TypeId id, const std::vector<TypeInfo>& custom_types) noexcept {
    std::string_view name = resolve_type_name(id, custom_types);
    if (!name.empty()) {
        h.update_u8(1);
        h.update_string(name);
    } else {
        h.update_u8(0);
        h.update_u16(id);
    }
}

void hash_value(Fnv1a64& h, const Value& v, const std::vector<TypeInfo>& custom_types) noexcept {
    const TypeId tid = v.type_id();
    hash_type_id(h, tid, custom_types);

    if (v.is_null()) {
        return;
    }

    switch (tid) {
        case kTypeBool:
            h.update_u8(v.as_bool() ? 1 : 0);
            break;
        case kTypeInt64:
            h.update_u64(static_cast<uint64_t>(v.as_i64()));
            break;
        case kTypeFloat64: {
            double d = v.as_f64();
            if (d == 0.0) {
                d = 0.0;  // normalize -0.0 to +0.0
            }
            h.update_u64(std::bit_cast<uint64_t>(d));
            break;
        }
        case kTypeString:
            h.update_string(v.as_string_view());
            break;
        case kTypeBytes: {
            const BytesView bv = v.as_bytes_view();
            h.update_u64(static_cast<uint64_t>(bv.size));
            if (bv.size > 0) {
                h.update_bytes(bv.data, bv.size);
            }
            break;
        }
        case kTypeList: {
            const ValueList& list = v.as_list();
            const size_t count = list ? list->size() : 0;
            h.update_u64(static_cast<uint64_t>(count));
            if (list) {
                for (const auto& elem : *list) {
                    hash_value(h, elem, custom_types);
                }
            }
            break;
        }
        case kTypeMap: {
            const ValueMap& map = v.as_map();
            const size_t count = map ? map->size() : 0;
            h.update_u64(static_cast<uint64_t>(count));
            if (map) {
                for (const auto& [k, val] : *map) {
                    h.update_string(k);
                    hash_value(h, val, custom_types);
                }
            }
            break;
        }
        default: {
            // Opaque handle: type_id was already hashed canonically above.
            // Do not hash runtime pointer addresses into a deterministic schema fingerprint.
            h.update_u8(0xFFu);
            break;
        }
    }
}

uint64_t compute_fingerprint(const std::vector<DialectInfo>& dialects,
                             const std::vector<TypeInfo>& custom_types,
                             const std::vector<OpDef>& ops) {
    Fnv1a64 h;
    h.update_string("dendron.schema.v1");

    // 1. Sorted dialects
    std::vector<const DialectInfo*> sorted_dialects;
    sorted_dialects.reserve(dialects.size());
    for (const auto& d : dialects) {
        sorted_dialects.push_back(&d);
    }
    std::sort(sorted_dialects.begin(), sorted_dialects.end(),
              [](const DialectInfo* a, const DialectInfo* b) { return a->name < b->name; });

    h.update_u64(static_cast<uint64_t>(sorted_dialects.size()));
    for (const DialectInfo* d : sorted_dialects) {
        h.update_string(d->name);
        h.update_u32(d->version);
    }

    // 2. Sorted custom types
    std::vector<const TypeInfo*> sorted_types;
    sorted_types.reserve(custom_types.size());
    for (const auto& t : custom_types) {
        sorted_types.push_back(&t);
    }
    std::sort(sorted_types.begin(), sorted_types.end(),
              [](const TypeInfo* a, const TypeInfo* b) { return a->name < b->name; });

    h.update_u64(static_cast<uint64_t>(sorted_types.size()));
    for (const TypeInfo* t : sorted_types) {
        h.update_string(t->name);
        h.update_string(t->dialect_name);
    }

    // 3. Sorted ops
    std::vector<const OpDef*> sorted_ops;
    sorted_ops.reserve(ops.size());
    for (const auto& op : ops) {
        sorted_ops.push_back(&op);
    }
    std::sort(sorted_ops.begin(), sorted_ops.end(),
              [](const OpDef* a, const OpDef* b) { return a->name < b->name; });

    h.update_u64(static_cast<uint64_t>(sorted_ops.size()));
    for (const OpDef* op : sorted_ops) {
        h.update_string(op->name);
        h.update_string(op->dialect_name);
        h.update_u8(static_cast<uint8_t>(op->category));
        hash_type_id(h, op->return_type, custom_types);

        h.update_u8(static_cast<uint8_t>(op->children.mode));
        if (op->children.mode == ChildSpec::Mode::Fixed) {
            h.update_u64(static_cast<uint64_t>(op->children.slots.size()));
            for (const auto& slot : op->children.slots) {
                h.update_string(slot.name);
                h.update_u8(static_cast<uint8_t>(slot.category));
                hash_type_id(h, slot.expected_type, custom_types);
                h.update_u8(slot.optional ? 1 : 0);
            }
        } else {
            h.update_u16(op->children.min_count);
            h.update_u16(op->children.max_count);
            h.update_u8(static_cast<uint8_t>(op->children.variadic_category));
            hash_type_id(h, op->children.variadic_type, custom_types);
        }

        // Sort attrs by name for order-independence within an op
        std::vector<const AttrSpec*> sorted_attrs;
        sorted_attrs.reserve(op->attrs.size());
        for (const auto& attr : op->attrs) {
            sorted_attrs.push_back(&attr);
        }
        std::sort(sorted_attrs.begin(), sorted_attrs.end(),
                  [](const AttrSpec* a, const AttrSpec* b) { return a->name < b->name; });

        h.update_u64(static_cast<uint64_t>(sorted_attrs.size()));
        for (const AttrSpec* attr : sorted_attrs) {
            h.update_string(attr->name);
            hash_type_id(h, attr->expected_type, custom_types);
            h.update_u8(attr->required ? 1 : 0);
            h.update_u8(attr->default_value.has_value() ? 1 : 0);
            if (attr->default_value.has_value()) {
                hash_value(h, *attr->default_value, custom_types);
            }
            h.update_u64(static_cast<uint64_t>(attr->allowed_values.size()));
            for (const auto& allowed : attr->allowed_values) {
                hash_value(h, allowed, custom_types);
            }
        }
    }

    return h.finish();
}

}  // namespace

const AttrSpec* OpDef::find_attr_spec(std::string_view key) const noexcept {
    for (const auto& attr : attrs) {
        if (attr.name == key) {
            return &attr;
        }
    }
    return nullptr;
}

std::optional<size_t> OpDef::find_slot_index(std::string_view slot_name) const noexcept {
    if (children.mode != ChildSpec::Mode::Fixed) {
        return std::nullopt;
    }
    for (size_t i = 0; i < children.slots.size(); ++i) {
        if (children.slots[i].name == slot_name) {
            return i;
        }
    }
    return std::nullopt;
}

Schema::Schema(PassKey,
               std::vector<DialectInfo> dialects,
               std::vector<TypeInfo> custom_types,
               std::vector<OpDef> ops,
               OpIndexMap op_index,
               TypeIndexMap type_index,
               uint64_t fingerprint)
    : dialects_(std::move(dialects)),
      custom_types_(std::move(custom_types)),
      ops_(std::move(ops)),
      op_index_(std::move(op_index)),
      type_index_(std::move(type_index)),
      fingerprint_(fingerprint) {}

std::optional<OpId> Schema::find_op(std::string_view name) const noexcept {
    auto it = op_index_.find(name);
    if (it == op_index_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::optional<TypeId> Schema::find_type(std::string_view name) const noexcept {
    auto it = type_index_.find(name);
    if (it == type_index_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::string_view Schema::type_name(TypeId id) const noexcept {
    std::string_view resolved = resolve_type_name(id, custom_types_);
    return resolved.empty() ? std::string_view("unknown") : resolved;
}

OpBuilder& OpBuilder::child(std::string name, NodeCategory cat, TypeId expected_type, bool optional) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    auto& spec = registry_->ops_[op_index_].children;
    spec.mode = ChildSpec::Mode::Fixed;
    spec.slots.push_back(ChildSlot{std::move(name), cat, expected_type, optional});
    return *this;
}

OpBuilder& OpBuilder::variadic_children(uint16_t min_count,
                                        uint16_t max_count,
                                        NodeCategory cat,
                                        TypeId expected_type) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    auto& spec = registry_->ops_[op_index_].children;
    spec.mode = ChildSpec::Mode::Variadic;
    spec.slots.clear();
    spec.min_count = min_count;
    spec.max_count = max_count;
    spec.variadic_category = cat;
    spec.variadic_type = expected_type;
    return *this;
}

OpBuilder& OpBuilder::attr(std::string name,
                           TypeId expected_type,
                           bool required,
                           std::optional<Value> default_val,
                           std::vector<Value> allowed_values) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    AttrSpec spec;
    spec.name = std::move(name);
    spec.expected_type = expected_type;
    spec.required = required;
    if (default_val.has_value()) {
        spec.default_value = default_val->materialize();
    }
    spec.allowed_values.reserve(allowed_values.size());
    for (const auto& v : allowed_values) {
        spec.allowed_values.push_back(v.materialize());
    }
    registry_->ops_[op_index_].attrs.push_back(std::move(spec));
    return *this;
}

OpBuilder& OpBuilder::returns(TypeId type) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    registry_->ops_[op_index_].return_type = type;
    return *this;
}

OpBuilder& OpBuilder::type_infer(TypeInferFn fn) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    registry_->ops_[op_index_].type_infer = fn;
    return *this;
}

OpBuilder& OpBuilder::validator(ValidateFn fn) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    registry_->ops_[op_index_].validator = fn;
    return *this;
}

OpBuilder& OpBuilder::description(std::string desc) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    registry_->ops_[op_index_].description = std::move(desc);
    return *this;
}

OpBuilder& OpBuilder::tag(std::string t) {
    assert(registry_ != nullptr && op_index_ < registry_->ops_.size());
    registry_->ops_[op_index_].tags.push_back(std::move(t));
    return *this;
}

OpBuilder DialectBuilder::op(std::string name, NodeCategory category) {
    assert(registry_ != nullptr);
    OpDef def;
    def.name = std::move(name);
    def.dialect_name = dialect_name_;
    def.category = category;
    const size_t idx = registry_->ops_.size();
    registry_->ops_.push_back(std::move(def));
    return OpBuilder(registry_, idx);
}

TypeId DialectBuilder::opaque_type(std::string name) {
    assert(registry_ != nullptr);
    const uint32_t raw_id = registry_->next_custom_type_id_++;
    const TypeId id = raw_id <= 0xFFFFu ? static_cast<TypeId>(raw_id) : static_cast<TypeId>(0xFFFFu);
    registry_->custom_types_.push_back(TypeInfo{id, std::move(name), dialect_name_});
    return id;
}

DialectBuilder SchemaRegistry::dialect(std::string name, uint32_t version) {
    std::string dialect_name = name;
    dialects_.push_back(DialectInfo{std::move(name), version});
    return DialectBuilder(this, std::move(dialect_name));
}

Result<std::shared_ptr<const Schema>> SchemaRegistry::freeze() const {
    std::vector<Diagnostic> diags;

    // 1. Validate dialect names are non-empty and unique
    {
        std::unordered_set<std::string_view> seen_dialects;
        seen_dialects.reserve(dialects_.size());
        for (const auto& d : dialects_) {
            if (d.name.empty()) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DomainValidationFailed,
                    "Dialect name must not be empty",
                    kInvalidNode,
                    {},
                });
            } else if (!seen_dialects.insert(d.name).second) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DuplicateDefinition,
                    "Duplicate dialect name: " + d.name,
                    kInvalidNode,
                    {},
                });
            }
        }
    }

    // 2. Validate custom type count, non-empty names, and uniqueness (including vs built-ins)
    if (next_custom_type_id_ > 0x10000u) {
        diags.push_back(Diagnostic{
            Severity::Error,
            ErrorCode::DomainValidationFailed,
            "Exceeded maximum number of custom opaque types",
            kInvalidNode,
            {},
        });
    }
    {
        std::unordered_set<std::string_view> seen_types;
        seen_types.reserve(custom_types_.size());
        for (const auto& t : custom_types_) {
            if (t.name.empty()) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DomainValidationFailed,
                    "Custom type name must not be empty",
                    kInvalidNode,
                    {},
                });
            } else if (is_builtin_type_name(t.name)) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DuplicateDefinition,
                    "Custom type name collides with built-in type: " + t.name,
                    kInvalidNode,
                    {},
                });
            } else if (!seen_types.insert(t.name).second) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DuplicateDefinition,
                    "Duplicate custom type name: " + t.name,
                    kInvalidNode,
                    {},
                });
            }
        }
    }

    // 3. Validate op count
    if (ops_.size() >= static_cast<size_t>(kInvalidOp)) {
        diags.push_back(Diagnostic{
            Severity::Error,
            ErrorCode::DomainValidationFailed,
            "Exceeded maximum number of operations",
            kInvalidNode,
            {},
        });
    }

    // 4. Validate ops: non-empty unique names, valid TypeIds, attrs, and child specs
    {
        std::unordered_set<std::string_view> seen_ops;
        seen_ops.reserve(ops_.size());
        for (const auto& op : ops_) {
            if (op.name.empty()) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DomainValidationFailed,
                    "Op name must not be empty",
                    kInvalidNode,
                    {},
                });
            } else if (!seen_ops.insert(op.name).second) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::DuplicateDefinition,
                    "Duplicate op name: " + op.name,
                    kInvalidNode,
                    {},
                });
            }

            if (resolve_type_name(op.return_type, custom_types_).empty()) {
                diags.push_back(Diagnostic{
                    Severity::Error,
                    ErrorCode::TypeMismatch,
                    "Unregistered return TypeId in op: " + op.name,
                    kInvalidNode,
                    {},
                });
            }

            // Attr validation: non-empty unique names, registered TypeId, value/type consistency
            std::unordered_set<std::string_view> seen_attrs;
            seen_attrs.reserve(op.attrs.size());
            for (const auto& attr : op.attrs) {
                if (attr.name.empty()) {
                    diags.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::DomainValidationFailed,
                        "Attr name must not be empty in op: " + op.name,
                        kInvalidNode,
                        {},
                    });
                } else if (!seen_attrs.insert(attr.name).second) {
                    diags.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::DuplicateDefinition,
                        "Duplicate attr name '" + attr.name + "' in op: " + op.name,
                        kInvalidNode,
                        {},
                    });
                }

                if (resolve_type_name(attr.expected_type, custom_types_).empty()) {
                    diags.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::TypeMismatch,
                        "Unregistered expected TypeId for attr '" + attr.name + "' in op: " + op.name,
                        kInvalidNode,
                        {},
                    });
                }

                if (attr.expected_type != kTypeAny) {
                    if (attr.default_value.has_value() && !attr.default_value->is_null() &&
                        attr.default_value->type_id() != attr.expected_type) {
                        diags.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::AttrTypeMismatch,
                            "Default value type mismatch for attr '" + attr.name + "' in op: " + op.name,
                            kInvalidNode,
                            {},
                        });
                    }
                    for (const auto& allowed : attr.allowed_values) {
                        if (!allowed.is_null() && allowed.type_id() != attr.expected_type) {
                            diags.push_back(Diagnostic{
                                Severity::Error,
                                ErrorCode::AttrTypeMismatch,
                                "Allowed value type mismatch for attr '" + attr.name + "' in op: " + op.name,
                                kInvalidNode,
                                {},
                            });
                        }
                    }
                }

                if (attr.default_value.has_value() && !attr.allowed_values.empty()) {
                    const bool in_allowed = std::find(attr.allowed_values.begin(),
                                                      attr.allowed_values.end(),
                                                      *attr.default_value) != attr.allowed_values.end();
                    if (!in_allowed) {
                        diags.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::EnumConstraintViolation,
                            "Default value is not in allowed_values for attr '" + attr.name + "' in op: " + op.name,
                            kInvalidNode,
                            {},
                        });
                    }
                }
            }

            // Child spec validation
            if (op.children.mode == ChildSpec::Mode::Fixed) {
                std::unordered_set<std::string_view> seen_slots;
                seen_slots.reserve(op.children.slots.size());
                bool saw_optional = false;
                for (const auto& slot : op.children.slots) {
                    if (slot.name.empty()) {
                        diags.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::DomainValidationFailed,
                            "Child slot name must not be empty in op: " + op.name,
                            kInvalidNode,
                            {},
                        });
                    } else if (!seen_slots.insert(slot.name).second) {
                        diags.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::DuplicateDefinition,
                            "Duplicate child slot name '" + slot.name + "' in op: " + op.name,
                            kInvalidNode,
                            {},
                        });
                    }
                    if (resolve_type_name(slot.expected_type, custom_types_).empty()) {
                        diags.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::TypeMismatch,
                            "Unregistered expected TypeId for child slot '" + slot.name + "' in op: " + op.name,
                            kInvalidNode,
                            {},
                        });
                    }
                    if (slot.optional) {
                        saw_optional = true;
                    } else if (saw_optional) {
                        diags.push_back(Diagnostic{
                            Severity::Error,
                            ErrorCode::ArityMismatch,
                            "Required child slot '" + slot.name + "' after optional slot in op: " + op.name,
                            kInvalidNode,
                            {},
                        });
                    }
                }
            } else {
                if (op.children.min_count > op.children.max_count) {
                    diags.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::ArityMismatch,
                        "Variadic min_count exceeds max_count in op: " + op.name,
                        kInvalidNode,
                        {},
                    });
                }
                if (resolve_type_name(op.children.variadic_type, custom_types_).empty()) {
                    diags.push_back(Diagnostic{
                        Severity::Error,
                        ErrorCode::TypeMismatch,
                        "Unregistered variadic TypeId in op: " + op.name,
                        kInvalidNode,
                        {},
                    });
                }
            }
        }
    }

    if (!diags.empty()) {
        return Result<std::shared_ptr<const Schema>>::failure(std::move(diags));
    }

    // Build frozen copies & assign dense OpIds (0..N-1)
    std::vector<DialectInfo> frozen_dialects = dialects_;
    std::vector<TypeInfo> frozen_types = custom_types_;
    std::vector<OpDef> frozen_ops = ops_;

    Schema::OpIndexMap op_index;
    op_index.reserve(frozen_ops.size());
    for (size_t i = 0; i < frozen_ops.size(); ++i) {
        frozen_ops[i].id = static_cast<OpId>(i);
        op_index.emplace(frozen_ops[i].name, frozen_ops[i].id);
    }

    Schema::TypeIndexMap type_index;
    type_index.reserve(kBuiltinTypes.size() + frozen_types.size());
    for (const auto& entry : kBuiltinTypes) {
        type_index.emplace(std::string(entry.name), entry.id);
    }
    for (const auto& t : frozen_types) {
        type_index.emplace(t.name, t.id);
    }

    const uint64_t fp = compute_fingerprint(frozen_dialects, frozen_types, frozen_ops);

    auto schema = std::make_shared<Schema>(
        Schema::PassKey{},
        std::move(frozen_dialects),
        std::move(frozen_types),
        std::move(frozen_ops),
        std::move(op_index),
        std::move(type_index),
        fp);

    return Result<std::shared_ptr<const Schema>>::success(std::move(schema));
}

}  // namespace dendron
