#pragma once

#include "dendron/types.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace dendron {

struct BytesView {
    const uint8_t* data = nullptr;
    size_t size = 0;

    bool operator==(const BytesView& o) const noexcept {
        if (size != o.size) {
            return false;
        }
        if (size == 0) {
            return true;
        }
        return std::memcmp(data, o.data, size) == 0;
    }
};

struct OpaqueHandle {
    TypeId type_id = kTypeVoid;
    const void* ptr = nullptr;

    bool operator==(const OpaqueHandle&) const noexcept = default;
};

class Value;

using ValueListEntries = std::vector<Value>;
using ValueList = std::shared_ptr<const ValueListEntries>;
using ValueMapEntries = std::vector<std::pair<std::string, Value>>;
using ValueMap = std::shared_ptr<const ValueMapEntries>;
using OwnedString = std::shared_ptr<const std::string>;
using OwnedBytes = std::shared_ptr<const std::vector<uint8_t>>;

class Value {
public:
    using Storage = std::variant<
        std::monostate,
        bool,
        int64_t,
        double,
        std::string_view,
        OwnedString,
        BytesView,
        OwnedBytes,
        ValueList,
        ValueMap,
        OpaqueHandle>;

    Value() noexcept = default;

    static Value null() noexcept { return Value{}; }
    static Value from_bool(bool v) noexcept { return Value(Storage(std::in_place_type<bool>, v)); }
    static Value from_i64(int64_t v) noexcept { return Value(Storage(std::in_place_type<int64_t>, v)); }
    static Value from_f64(double v) noexcept { return Value(Storage(std::in_place_type<double>, v)); }
    static Value from_string_view(std::string_view v) noexcept {
        return Value(Storage(std::in_place_type<std::string_view>, v));
    }
    static Value from_string(std::string v) {
        return Value(Storage(std::in_place_type<OwnedString>,
                             std::make_shared<const std::string>(std::move(v))));
    }
    static Value from_bytes_view(BytesView v) noexcept {
        return Value(Storage(std::in_place_type<BytesView>, v));
    }
    static Value from_bytes(std::vector<uint8_t> v) {
        return Value(Storage(std::in_place_type<OwnedBytes>,
                             std::make_shared<const std::vector<uint8_t>>(std::move(v))));
    }
    static Value from_list(ValueListEntries entries);
    static Value from_list(ValueList list) noexcept {
        return Value(Storage(std::in_place_type<ValueList>, std::move(list)));
    }
    static Value from_map(ValueMapEntries entries);
    static Value from_map(ValueMap map) noexcept {
        return Value(Storage(std::in_place_type<ValueMap>, std::move(map)));
    }
    static Value from_opaque(TypeId type_id, const void* ptr) noexcept {
        return Value(Storage(std::in_place_type<OpaqueHandle>, OpaqueHandle{type_id, ptr}));
    }

    inline TypeId type_id() const noexcept {
        static constexpr TypeId kIndexToType[10] = {
            kTypeVoid,    // 0: monostate
            kTypeBool,    // 1: bool
            kTypeInt64,   // 2: int64_t
            kTypeFloat64, // 3: double
            kTypeString,  // 4: string_view
            kTypeString,  // 5: string
            kTypeBytes,   // 6: BytesView
            kTypeBytes,   // 7: vector<uint8_t>
            kTypeList,    // 8: ValueList
            kTypeMap,     // 9: ValueMap
        };
        const size_t idx = storage_.index();
        if (idx < 10) [[likely]] {
            return kIndexToType[idx];
        }
        if (const auto* h = std::get_if<OpaqueHandle>(&storage_)) {
            return h->type_id;
        }
        return kTypeVoid;
    }

    bool is_null() const noexcept { return storage_.index() == 0; }

    inline bool as_bool() const noexcept {
        if (const auto* v = std::get_if<bool>(&storage_)) return *v;
        return false;
    }

    inline int64_t as_i64() const noexcept {
        if (const auto* v = std::get_if<int64_t>(&storage_)) return *v;
        return 0;
    }

    inline double as_f64() const noexcept {
        if (const auto* v = std::get_if<double>(&storage_)) return *v;
        return 0.0;
    }

    inline std::string_view as_string_view() const noexcept {
        if (const auto* sv = std::get_if<std::string_view>(&storage_)) [[likely]] return *sv;
        if (const auto* s = std::get_if<OwnedString>(&storage_)) {
            return *s ? std::string_view(**s) : std::string_view{};
        }
        return {};
    }

    inline BytesView as_bytes_view() const noexcept {
        if (const auto* bv = std::get_if<BytesView>(&storage_)) [[likely]] return *bv;
        if (const auto* v = std::get_if<OwnedBytes>(&storage_)) {
            if (*v && !(*v)->empty()) {
                return BytesView{(*v)->data(), (*v)->size()};
            }
        }
        return {};
    }

    inline const ValueList& as_list() const noexcept {
        if (const auto* l = std::get_if<ValueList>(&storage_)) [[likely]] return *l;
        static const ValueList kEmptyList{};
        return kEmptyList;
    }

    inline const ValueMap& as_map() const noexcept {
        if (const auto* m = std::get_if<ValueMap>(&storage_)) [[likely]] return *m;
        static const ValueMap kEmptyMap{};
        return kEmptyMap;
    }

    inline OpaqueHandle as_opaque() const noexcept {
        if (const auto* h = std::get_if<OpaqueHandle>(&storage_)) return *h;
        return {};
    }

    const Value* map_get(std::string_view key) const noexcept;

    Value materialize() const;

    bool operator==(const Value& o) const noexcept;
    static int compare(const Value& a, const Value& b) noexcept;

    const Storage& storage() const noexcept { return storage_; }

private:
    explicit Value(Storage s) noexcept : storage_(std::move(s)) {}

    Storage storage_{};
};

static_assert(sizeof(Value) == 24, "Value must remain compact (24 bytes)");

}  // namespace dendron
