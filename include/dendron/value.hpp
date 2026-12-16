#pragma once

#include "dendron/types.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <utility>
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

enum class ValueTag : uint8_t {
    Null = 0,
    Bool = 1,
    Int64 = 2,
    Float64 = 3,
    StringView = 4,
    BytesView = 5,
    Opaque = 6,
    // Managed (ref-counted shared_ptr) tags >= kFirstManagedTag:
    OwnedString = 7,
    OwnedBytes = 8,
    List = 9,
    Map = 10,
};

inline constexpr uint8_t kFirstManagedTag = static_cast<uint8_t>(ValueTag::OwnedString);

class Value {
public:
    Value() noexcept : tag_(ValueTag::Null) {}

    ~Value() noexcept {
        if (static_cast<uint8_t>(tag_) >= kFirstManagedTag) [[unlikely]] {
            destroy_managed();
        }
    }

    Value(const Value& o) noexcept : tag_(o.tag_) {
        if (static_cast<uint8_t>(tag_) < kFirstManagedTag) [[likely]] {
            std::memcpy(data_.raw, o.data_.raw, sizeof(data_.raw));
        } else {
            copy_managed(o);
        }
    }

    Value(Value&& o) noexcept : tag_(o.tag_) {
        if (static_cast<uint8_t>(tag_) < kFirstManagedTag) [[likely]] {
            std::memcpy(data_.raw, o.data_.raw, sizeof(data_.raw));
        } else {
            move_managed(o);
        }
    }

    Value& operator=(const Value& o) noexcept {
        if (static_cast<uint8_t>(tag_) < kFirstManagedTag &&
            static_cast<uint8_t>(o.tag_) < kFirstManagedTag) [[likely]] {
            tag_ = o.tag_;
            copy_raw_payload(o);
            return *this;
        }
        return copy_assign_slow(o);
    }

    Value& operator=(Value&& o) noexcept {
        if (static_cast<uint8_t>(tag_) < kFirstManagedTag &&
            static_cast<uint8_t>(o.tag_) < kFirstManagedTag) [[likely]] {
            tag_ = o.tag_;
            copy_raw_payload(o);
            return *this;
        }
        return move_assign_slow(o);
    }

    static Value null() noexcept { return Value{}; }
    static Value from_bool(bool v) noexcept {
        Value out;
        out.data_.b = v;
        out.tag_ = ValueTag::Bool;
        return out;
    }
    static Value from_i64(int64_t v) noexcept {
        Value out;
        out.data_.i64 = v;
        out.tag_ = ValueTag::Int64;
        return out;
    }
    static Value from_f64(double v) noexcept {
        Value out;
        out.data_.f64 = v;
        out.tag_ = ValueTag::Float64;
        return out;
    }
    static Value from_string_view(std::string_view v) noexcept {
        Value out;
        out.data_.sv = v;
        out.tag_ = ValueTag::StringView;
        return out;
    }
    static Value from_string(std::string v) {
        Value out;
        new (&out.data_.owned_str) OwnedString(std::make_shared<const std::string>(std::move(v)));
        out.tag_ = ValueTag::OwnedString;
        return out;
    }
    static Value from_bytes_view(BytesView v) noexcept {
        Value out;
        out.data_.bv = v;
        out.tag_ = ValueTag::BytesView;
        return out;
    }
    static Value from_bytes(std::vector<uint8_t> v) {
        Value out;
        new (&out.data_.owned_bytes)
            OwnedBytes(std::make_shared<const std::vector<uint8_t>>(std::move(v)));
        out.tag_ = ValueTag::OwnedBytes;
        return out;
    }
    static Value from_list(ValueListEntries entries);
    static Value from_list(ValueList list) noexcept {
        Value out;
        new (&out.data_.list) ValueList(std::move(list));
        out.tag_ = ValueTag::List;
        return out;
    }
    static Value from_map(ValueMapEntries entries);
    static Value from_map(ValueMap map) noexcept {
        Value out;
        new (&out.data_.map) ValueMap(std::move(map));
        out.tag_ = ValueTag::Map;
        return out;
    }
    static Value from_opaque(TypeId type_id, const void* ptr) noexcept {
        Value out;
        out.data_.opaque = OpaqueHandle{type_id, ptr};
        out.tag_ = ValueTag::Opaque;
        return out;
    }

    ValueTag tag() const noexcept { return tag_; }

    inline TypeId type_id() const noexcept {
        if (tag_ == ValueTag::Opaque) [[unlikely]] {
            return data_.opaque.type_id;
        }
        static constexpr TypeId kTagToType[11] = {
            kTypeVoid,    // 0: Null
            kTypeBool,    // 1: Bool
            kTypeInt64,   // 2: Int64
            kTypeFloat64, // 3: Float64
            kTypeString,  // 4: StringView
            kTypeBytes,   // 5: BytesView
            kTypeVoid,    // 6: Opaque (handled above)
            kTypeString,  // 7: OwnedString
            kTypeBytes,   // 8: OwnedBytes
            kTypeList,    // 9: List
            kTypeMap,     // 10: Map
        };
        return kTagToType[static_cast<uint8_t>(tag_)];
    }

    bool is_null() const noexcept { return tag_ == ValueTag::Null; }
    bool is_string_view() const noexcept { return tag_ == ValueTag::StringView; }
    bool is_owned_string() const noexcept { return tag_ == ValueTag::OwnedString; }
    bool is_bytes_view() const noexcept { return tag_ == ValueTag::BytesView; }
    bool is_owned_bytes() const noexcept { return tag_ == ValueTag::OwnedBytes; }
    bool is_opaque() const noexcept { return tag_ == ValueTag::Opaque; }
    bool is_list() const noexcept { return tag_ == ValueTag::List; }
    bool is_map() const noexcept { return tag_ == ValueTag::Map; }

    inline bool as_bool() const noexcept {
        return tag_ == ValueTag::Bool ? data_.b : false;
    }

    inline int64_t as_i64() const noexcept {
        return tag_ == ValueTag::Int64 ? data_.i64 : 0;
    }

    inline double as_f64() const noexcept {
        return tag_ == ValueTag::Float64 ? data_.f64 : 0.0;
    }

    inline std::string_view as_string_view() const noexcept {
        if (tag_ == ValueTag::StringView) [[likely]] return data_.sv;
        if (tag_ == ValueTag::OwnedString) {
            return data_.owned_str ? std::string_view(*data_.owned_str) : std::string_view{};
        }
        return {};
    }

    inline BytesView as_bytes_view() const noexcept {
        if (tag_ == ValueTag::BytesView) [[likely]] return data_.bv;
        if (tag_ == ValueTag::OwnedBytes) {
            if (data_.owned_bytes && !data_.owned_bytes->empty()) {
                return BytesView{data_.owned_bytes->data(), data_.owned_bytes->size()};
            }
        }
        return {};
    }

    inline const ValueList& as_list() const noexcept {
        if (tag_ == ValueTag::List) [[likely]] return data_.list;
        static const ValueList kEmptyList{};
        return kEmptyList;
    }

    inline const ValueMap& as_map() const noexcept {
        if (tag_ == ValueTag::Map) [[likely]] return data_.map;
        static const ValueMap kEmptyMap{};
        return kEmptyMap;
    }

    inline OpaqueHandle as_opaque() const noexcept {
        if (tag_ == ValueTag::Opaque) return data_.opaque;
        return {};
    }

    const Value* map_get(std::string_view key) const noexcept;

    Value materialize() const;

    bool operator==(const Value& o) const noexcept;
    static int compare(const Value& a, const Value& b) noexcept;

private:
    union alignas(8) Data {
        uint8_t raw[16];
        bool b;
        int64_t i64;
        double f64;
        std::string_view sv;
        BytesView bv;
        OpaqueHandle opaque;
        OwnedString owned_str;
        OwnedBytes owned_bytes;
        ValueList list;
        ValueMap map;

        Data() noexcept : raw{} {}
        ~Data() noexcept {}
    };

    static_assert(sizeof(Data) == 16, "Value::Data must be 16 bytes");

    inline void copy_raw_payload(const Value& o) noexcept {
        alignas(8) unsigned char tmp[sizeof(Data)];
        std::memcpy(tmp, o.data_.raw, sizeof(data_.raw));
        std::memcpy(data_.raw, tmp, sizeof(data_.raw));
    }

    void destroy_managed() noexcept;
    void copy_managed(const Value& o) noexcept;
    void move_managed(Value& o) noexcept;
    Value& copy_assign_slow(const Value& o) noexcept;
    Value& move_assign_slow(Value& o) noexcept;

    Data data_;
    ValueTag tag_ = ValueTag::Null;
};

static_assert(sizeof(Value) == 24, "Value must remain compact (24 bytes)");

}  // namespace dendron
