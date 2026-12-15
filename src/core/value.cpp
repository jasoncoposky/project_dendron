#include "dendron/value.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>

namespace dendron {

namespace {

int canonical_rank(const Value& v) noexcept {
    const auto& s = v.storage();
    if (std::holds_alternative<std::monostate>(s)) return 0;
    if (std::holds_alternative<bool>(s)) return 1;
    if (std::holds_alternative<int64_t>(s)) return 2;
    if (std::holds_alternative<double>(s)) return 3;
    if (std::holds_alternative<std::string_view>(s) || std::holds_alternative<std::string>(s)) return 4;
    if (std::holds_alternative<BytesView>(s) || std::holds_alternative<std::vector<uint8_t>>(s)) return 5;
    if (std::holds_alternative<ValueList>(s)) return 6;
    if (std::holds_alternative<ValueMap>(s)) return 7;
    return 8;  // OpaqueHandle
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

Value Value::from_list(ValueListEntries entries) {
    return Value(Storage(
        std::in_place_type<ValueList>,
        std::make_shared<const ValueListEntries>(std::move(entries))));
}

Value Value::from_map(ValueMapEntries entries) {
    std::sort(entries.begin(), entries.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return Value(Storage(
        std::in_place_type<ValueMap>,
        std::make_shared<const ValueMapEntries>(std::move(entries))));
}

TypeId Value::type_id() const noexcept {
    if (std::holds_alternative<std::monostate>(storage_)) return kTypeVoid;
    if (std::holds_alternative<bool>(storage_)) return kTypeBool;
    if (std::holds_alternative<int64_t>(storage_)) return kTypeInt64;
    if (std::holds_alternative<double>(storage_)) return kTypeFloat64;
    if (std::holds_alternative<std::string_view>(storage_) ||
        std::holds_alternative<std::string>(storage_)) {
        return kTypeString;
    }
    if (std::holds_alternative<BytesView>(storage_) ||
        std::holds_alternative<std::vector<uint8_t>>(storage_)) {
        return kTypeBytes;
    }
    if (std::holds_alternative<ValueList>(storage_)) return kTypeList;
    if (std::holds_alternative<ValueMap>(storage_)) return kTypeMap;
    if (const auto* h = std::get_if<OpaqueHandle>(&storage_)) return h->type_id;
    return kTypeVoid;
}

bool Value::as_bool() const noexcept {
    if (const auto* v = std::get_if<bool>(&storage_)) return *v;
    return false;
}

int64_t Value::as_i64() const noexcept {
    if (const auto* v = std::get_if<int64_t>(&storage_)) return *v;
    return 0;
}

double Value::as_f64() const noexcept {
    if (const auto* v = std::get_if<double>(&storage_)) return *v;
    return 0.0;
}

std::string_view Value::as_string_view() const noexcept {
    if (const auto* sv = std::get_if<std::string_view>(&storage_)) return *sv;
    if (const auto* s = std::get_if<std::string>(&storage_)) return std::string_view(*s);
    return {};
}

BytesView Value::as_bytes_view() const noexcept {
    if (const auto* bv = std::get_if<BytesView>(&storage_)) return *bv;
    if (const auto* v = std::get_if<std::vector<uint8_t>>(&storage_)) {
        return BytesView{v->empty() ? nullptr : v->data(), v->size()};
    }
    return {};
}

const ValueList& Value::as_list() const noexcept {
    static const ValueList kEmptyList{};
    if (const auto* l = std::get_if<ValueList>(&storage_)) return *l;
    return kEmptyList;
}

const ValueMap& Value::as_map() const noexcept {
    static const ValueMap kEmptyMap{};
    if (const auto* m = std::get_if<ValueMap>(&storage_)) return *m;
    return kEmptyMap;
}

OpaqueHandle Value::as_opaque() const noexcept {
    if (const auto* h = std::get_if<OpaqueHandle>(&storage_)) return *h;
    return {};
}

const Value* Value::map_get(std::string_view key) const noexcept {
    const auto* m = std::get_if<ValueMap>(&storage_);
    if (!m || !(*m) || (*m)->empty()) {
        return nullptr;
    }
    const auto& entries = **m;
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
    if (const auto* sv = std::get_if<std::string_view>(&storage_)) {
        return Value::from_string(std::string(*sv));
    }
    if (const auto* bv = std::get_if<BytesView>(&storage_)) {
        if (bv->size == 0 || bv->data == nullptr) {
            return Value::from_bytes({});
        }
        return Value::from_bytes(std::vector<uint8_t>(bv->data, bv->data + bv->size));
    }
    if (const auto* l = std::get_if<ValueList>(&storage_)) {
        if (!(*l)) {
            return Value::from_list(ValueList{});
        }
        ValueListEntries out;
        out.reserve((*l)->size());
        for (const auto& elem : **l) {
            out.push_back(elem.materialize());
        }
        return Value::from_list(std::move(out));
    }
    if (const auto* m = std::get_if<ValueMap>(&storage_)) {
        if (!(*m)) {
            return Value::from_map(ValueMap{});
        }
        ValueMapEntries out;
        out.reserve((*m)->size());
        for (const auto& [k, v] : **m) {
            out.emplace_back(k, v.materialize());
        }
        // Preserve already-sorted order without re-sorting.
        return Value::from_map(std::make_shared<const ValueMapEntries>(std::move(out)));
    }
    return *this;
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
