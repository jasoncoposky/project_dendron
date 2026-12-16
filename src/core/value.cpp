#include "dendron/value.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>

namespace dendron {

namespace {

int canonical_rank(const Value& v) noexcept {
    static constexpr int8_t kTagToRank[11] = {
        0,  // Null
        1,  // Bool
        2,  // Int64
        3,  // Float64
        4,  // StringView
        5,  // BytesView
        8,  // Opaque
        4,  // OwnedString
        5,  // OwnedBytes
        6,  // List
        7,  // Map
    };
    return kTagToRank[static_cast<uint8_t>(v.tag())];
}

int compare_bytes(BytesView a, BytesView b) noexcept {
    const size_t min_len = a.size < b.size ? a.size : b.size;
    if (min_len > 0) {
        const int cmp = std::memcmp(a.data, b.data, min_len);
        if (cmp != 0) {
            return cmp < 0 ? -1 : 1;
        }
    }
    if (a.size < b.size) return -1;
    if (a.size > b.size) return 1;
    return 0;
}

}  // namespace

void Value::destroy_managed() noexcept {
    switch (tag_) {
        case ValueTag::OwnedString:
            data_.owned_str.~OwnedString();
            break;
        case ValueTag::OwnedBytes:
            data_.owned_bytes.~OwnedBytes();
            break;
        case ValueTag::List:
            data_.list.~ValueList();
            break;
        case ValueTag::Map:
            data_.map.~ValueMap();
            break;
        default:
            break;
    }
    tag_ = ValueTag::Null;
}

void Value::copy_managed(const Value& o) noexcept {
    switch (o.tag_) {
        case ValueTag::OwnedString:
            new (&data_.owned_str) OwnedString(o.data_.owned_str);
            break;
        case ValueTag::OwnedBytes:
            new (&data_.owned_bytes) OwnedBytes(o.data_.owned_bytes);
            break;
        case ValueTag::List:
            new (&data_.list) ValueList(o.data_.list);
            break;
        case ValueTag::Map:
            new (&data_.map) ValueMap(o.data_.map);
            break;
        default:
            break;
    }
}

void Value::move_managed(Value& o) noexcept {
    switch (o.tag_) {
        case ValueTag::OwnedString:
            new (&data_.owned_str) OwnedString(std::move(o.data_.owned_str));
            o.data_.owned_str.~OwnedString();
            break;
        case ValueTag::OwnedBytes:
            new (&data_.owned_bytes) OwnedBytes(std::move(o.data_.owned_bytes));
            o.data_.owned_bytes.~OwnedBytes();
            break;
        case ValueTag::List:
            new (&data_.list) ValueList(std::move(o.data_.list));
            o.data_.list.~ValueList();
            break;
        case ValueTag::Map:
            new (&data_.map) ValueMap(std::move(o.data_.map));
            o.data_.map.~ValueMap();
            break;
        default:
            break;
    }
    o.tag_ = ValueTag::Null;
}

Value& Value::copy_assign_slow(const Value& o) noexcept {
    if (this == &o) [[unlikely]] {
        return *this;
    }
    if (static_cast<uint8_t>(tag_) >= kFirstManagedTag) {
        destroy_managed();
    }
    tag_ = o.tag_;
    if (static_cast<uint8_t>(tag_) < kFirstManagedTag) {
        std::memcpy(data_.raw, o.data_.raw, sizeof(data_.raw));
    } else {
        copy_managed(o);
    }
    return *this;
}

Value& Value::move_assign_slow(Value& o) noexcept {
    if (this == &o) [[unlikely]] {
        return *this;
    }
    if (static_cast<uint8_t>(tag_) >= kFirstManagedTag) {
        destroy_managed();
    }
    tag_ = o.tag_;
    if (static_cast<uint8_t>(tag_) < kFirstManagedTag) {
        std::memcpy(data_.raw, o.data_.raw, sizeof(data_.raw));
    } else {
        move_managed(o);
    }
    return *this;
}

Value Value::from_list(ValueListEntries entries) {
    return Value::from_list(std::make_shared<const ValueListEntries>(std::move(entries)));
}

Value Value::from_map(ValueMapEntries entries) {
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return Value::from_map(std::make_shared<const ValueMapEntries>(std::move(entries)));
}

const Value* Value::map_get(std::string_view key) const noexcept {
    if (tag_ != ValueTag::Map || !data_.map || data_.map->empty()) {
        return nullptr;
    }
    const auto& entries = *data_.map;
    const auto it = std::lower_bound(
        entries.begin(), entries.end(), key,
        [](const std::pair<std::string, Value>& entry, std::string_view k) {
            return std::string_view(entry.first) < k;
        });
    if (it != entries.end() && std::string_view(it->first) == key) {
        return &it->second;
    }
    return nullptr;
}

Value Value::materialize() const {
    switch (tag_) {
        case ValueTag::StringView:
            return Value::from_string(std::string(data_.sv));
        case ValueTag::BytesView:
            if (data_.bv.size == 0 || data_.bv.data == nullptr) {
                return Value::from_bytes({});
            }
            return Value::from_bytes(
                std::vector<uint8_t>(data_.bv.data, data_.bv.data + data_.bv.size));
        case ValueTag::List: {
            if (!data_.list) {
                return Value::from_list(ValueList{});
            }
            ValueListEntries out;
            out.reserve(data_.list->size());
            for (const auto& elem : *data_.list) {
                out.push_back(elem.materialize());
            }
            return Value::from_list(std::move(out));
        }
        case ValueTag::Map: {
            if (!data_.map) {
                return Value::from_map(ValueMap{});
            }
            ValueMapEntries out;
            out.reserve(data_.map->size());
            for (const auto& [k, v] : *data_.map) {
                out.emplace_back(k, v.materialize());
            }
            // Preserve already-sorted order without re-sorting.
            return Value::from_map(std::make_shared<const ValueMapEntries>(std::move(out)));
        }
        default:
            return *this;
    }
}

bool Value::operator==(const Value& o) const noexcept {
    return compare(*this, o) == 0;
}

int Value::compare(const Value& a, const Value& b) noexcept {
    const int ra = canonical_rank(a);
    const int rb = canonical_rank(b);
    if (ra != rb) {
        return ra < rb ? -1 : 1;
    }

    switch (ra) {
        case 0:  // null
            return 0;
        case 1: {  // bool
            const bool ba = a.as_bool();
            const bool bb = b.as_bool();
            return (ba == bb) ? 0 : (ba ? 1 : -1);
        }
        case 2: {  // int64
            const int64_t ia = a.as_i64();
            const int64_t ib = b.as_i64();
            return (ia < ib) ? -1 : (ia > ib ? 1 : 0);
        }
        case 3: {  // double
            const double da = a.as_f64();
            const double db = b.as_f64();
            const bool na = std::isnan(da);
            const bool nb = std::isnan(db);
            if (na && nb) return 0;
            if (na) return -1;
            if (nb) return 1;
            return (da < db) ? -1 : (da > db ? 1 : 0);
        }
        case 4: {  // string_view / string
            const int cmp = a.as_string_view().compare(b.as_string_view());
            return cmp < 0 ? -1 : (cmp > 0 ? 1 : 0);
        }
        case 5: {  // BytesView / vector<uint8_t>
            return compare_bytes(a.as_bytes_view(), b.as_bytes_view());
        }
        case 6: {  // ValueList
            const auto& la = a.as_list();
            const auto& lb = b.as_list();
            const size_t sa = la ? la->size() : 0;
            const size_t sb = lb ? lb->size() : 0;
            const size_t n = sa < sb ? sa : sb;
            for (size_t i = 0; i < n; ++i) {
                const int cmp = compare((*la)[i], (*lb)[i]);
                if (cmp != 0) return cmp;
            }
            return (sa < sb) ? -1 : (sa > sb ? 1 : 0);
        }
        case 7: {  // ValueMap
            const auto& ma = a.as_map();
            const auto& mb = b.as_map();
            const size_t sa = ma ? ma->size() : 0;
            const size_t sb = mb ? mb->size() : 0;
            const size_t n = sa < sb ? sa : sb;
            for (size_t i = 0; i < n; ++i) {
                const int kcmp = (*ma)[i].first.compare((*mb)[i].first);
                if (kcmp != 0) return kcmp < 0 ? -1 : 1;
                const int vcmp = compare((*ma)[i].second, (*mb)[i].second);
                if (vcmp != 0) return vcmp;
            }
            return (sa < sb) ? -1 : (sa > sb ? 1 : 0);
        }
        case 8: {  // OpaqueHandle
            const OpaqueHandle ha = a.as_opaque();
            const OpaqueHandle hb = b.as_opaque();
            if (ha.type_id != hb.type_id) {
                return ha.type_id < hb.type_id ? -1 : 1;
            }
            const auto pa = reinterpret_cast<uintptr_t>(ha.ptr);
            const auto pb = reinterpret_cast<uintptr_t>(hb.ptr);
            return (pa < pb) ? -1 : (pa > pb ? 1 : 0);
        }
        default:
            return 0;
    }
}

}  // namespace dendron
