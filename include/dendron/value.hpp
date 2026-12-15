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

class Value {
public:
    using Storage = std::variant<
        std::monostate,
        bool,
        int64_t,
        double,
        std::string_view,
        std::string,
        BytesView,
        std::vector<uint8_t>,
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
        return Value(Storage(std::in_place_type<std::string>, std::move(v)));
    }
    static Value from_bytes_view(BytesView v) noexcept {
        return Value(Storage(std::in_place_type<BytesView>, v));
    }
    static Value from_bytes(std::vector<uint8_t> v) {
        return Value(Storage(std::in_place_type<std::vector<uint8_t>>, std::move(v)));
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

    TypeId type_id() const noexcept;
    bool is_null() const noexcept { return std::holds_alternative<std::monostate>(storage_); }
    bool as_bool() const noexcept;
    int64_t as_i64() const noexcept;
    double as_f64() const noexcept;
    std::string_view as_string_view() const noexcept;
    BytesView as_bytes_view() const noexcept;
    const ValueList& as_list() const noexcept;
    const ValueMap& as_map() const noexcept;
    OpaqueHandle as_opaque() const noexcept;

    const Value* map_get(std::string_view key) const noexcept;

    Value materialize() const;

    bool operator==(const Value& o) const noexcept;
    static int compare(const Value& a, const Value& b) noexcept;

    const Storage& storage() const noexcept { return storage_; }

private:
    explicit Value(Storage s) noexcept : storage_(std::move(s)) {}

    Storage storage_{};
};

}  // namespace dendron
