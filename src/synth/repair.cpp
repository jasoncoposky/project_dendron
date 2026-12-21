#include "dendron/synth.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dendron::synth {

namespace {

inline constexpr size_t kMaxEditLen = 128;
inline constexpr size_t kEditPrefixLen = 96;
inline constexpr size_t kEditSuffixLen = kMaxEditLen - kEditPrefixLen;
inline constexpr size_t kMaxSubstrScan = 512;
inline constexpr size_t kDefaultMaxCandidates = 5;

// ============================================================================
// ASCII Case & Edit-Distance Helpers (Zero Heap Allocation DP)
// ============================================================================

inline char to_lower_ascii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

inline bool is_ascii_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

inline bool is_ident_start(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

inline bool is_ident_char(char c) noexcept {
    return is_ident_start(c) || is_ascii_digit(c);
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
            return false;
        }
    }
    return true;
}

bool istarts_with_ascii(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.size() > haystack.size()) {
        return false;
    }
    for (size_t i = 0; i < needle.size(); ++i) {
        if (to_lower_ascii(haystack[i]) != to_lower_ascii(needle[i])) {
            return false;
        }
    }
    return true;
}

size_t find_ci_ascii(std::string_view haystack,
                     std::string_view needle,
                     size_t max_scan = kMaxSubstrScan) noexcept {
    if (needle.empty()) {
        return 0;
    }
    const size_t hlen = std::min(haystack.size(), max_scan);
    const size_t nlen = std::min(needle.size(), max_scan);
    if (nlen > hlen) {
        return std::string_view::npos;
    }
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        bool match = true;
        for (size_t j = 0; j < nlen; ++j) {
            if (to_lower_ascii(haystack[i + j]) != to_lower_ascii(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return i;
        }
    }
    return std::string_view::npos;
}

bool icontains_ascii(std::string_view haystack, std::string_view needle) noexcept {
    return find_ci_ascii(haystack, needle, kMaxSubstrScan) != std::string_view::npos;
}

size_t common_prefix_len_ci(std::string_view a, std::string_view b) noexcept {
    const size_t n = std::min(a.size(), b.size());
    size_t i = 0;
    while (i < n && to_lower_ascii(a[i]) == to_lower_ascii(b[i])) {
        ++i;
    }
    return i;
}

size_t prepare_edit_window(std::string_view s,
                           std::array<char, kMaxEditLen>& buf,
                           bool case_insensitive) noexcept {
    auto copy_slice = [&](std::string_view src, size_t dst_ofs) {
        for (size_t i = 0; i < src.size(); ++i) {
            buf[dst_ofs + i] = case_insensitive ? to_lower_ascii(src[i]) : src[i];
        }
    };
    if (s.size() <= kMaxEditLen) {
        copy_slice(s, 0);
        return s.size();
    }
    copy_slice(s.substr(0, kEditPrefixLen), 0);
    copy_slice(s.substr(s.size() - kEditSuffixLen, kEditSuffixLen), kEditPrefixLen);
    return kMaxEditLen;
}

uint32_t levenshtein_bounded(std::string_view a,
                             std::string_view b,
                             bool case_insensitive) noexcept {
    std::array<char, kMaxEditLen> abuf{};
    std::array<char, kMaxEditLen> bbuf{};
    const size_t m = prepare_edit_window(a, abuf, case_insensitive);
    const size_t n = prepare_edit_window(b, bbuf, case_insensitive);

    const char* s1 = abuf.data();
    const char* s2 = bbuf.data();
    size_t len1 = m;
    size_t len2 = n;
    if (len1 < len2) {
        std::swap(s1, s2);
        std::swap(len1, len2);
    }

    std::array<uint16_t, kMaxEditLen + 1> prev{};
    std::array<uint16_t, kMaxEditLen + 1> curr{};
    for (size_t j = 0; j <= len2; ++j) {
        prev[j] = static_cast<uint16_t>(j);
    }

    for (size_t i = 1; i <= len1; ++i) {
        curr[0] = static_cast<uint16_t>(i);
        const char c1 = s1[i - 1];
        for (size_t j = 1; j <= len2; ++j) {
            const uint16_t cost = (c1 == s2[j - 1]) ? 0u : 1u;
            const uint16_t del_cost = static_cast<uint16_t>(prev[j] + 1u);
            const uint16_t ins_cost = static_cast<uint16_t>(curr[j - 1] + 1u);
            const uint16_t sub_cost = static_cast<uint16_t>(prev[j - 1] + cost);
            curr[j] = std::min({del_cost, ins_cost, sub_cost});
        }
        prev.swap(curr);
    }

    uint32_t dist = prev[len2];
    if (a.size() > kMaxEditLen || b.size() > kMaxEditLen) {
        const size_t len_diff = (a.size() > b.size()) ? (a.size() - b.size()) : (b.size() - a.size());
        dist += static_cast<uint32_t>(std::min<size_t>(64, len_diff));
    }
    return dist;
}

// ============================================================================
// ErrorCode & JSONPath Helpers
// ============================================================================

std::string_view error_code_name(ErrorCode code) noexcept {
    switch (code) {
        case ErrorCode::Ok:                        return "Ok";
        case ErrorCode::UnknownOp:                 return "UnknownOp";
        case ErrorCode::InvalidNodeId:             return "InvalidNodeId";
        case ErrorCode::CycleDetected:             return "CycleDetected";
        case ErrorCode::DepthLimitExceeded:        return "DepthLimitExceeded";
        case ErrorCode::NodeLimitExceeded:         return "NodeLimitExceeded";
        case ErrorCode::ArityMismatch:             return "ArityMismatch";
        case ErrorCode::CategoryMismatch:          return "CategoryMismatch";
        case ErrorCode::MissingRequiredAttr:       return "MissingRequiredAttr";
        case ErrorCode::UnknownAttr:               return "UnknownAttr";
        case ErrorCode::AttrTypeMismatch:          return "AttrTypeMismatch";
        case ErrorCode::EnumConstraintViolation:   return "EnumConstraintViolation";
        case ErrorCode::TypeMismatch:              return "TypeMismatch";
        case ErrorCode::UnboundVariable:           return "UnboundVariable";
        case ErrorCode::DomainValidationFailed:    return "DomainValidationFailed";
        case ErrorCode::SchemaFingerprintMismatch: return "SchemaFingerprintMismatch";
        case ErrorCode::WireDecodeError:           return "WireDecodeError";
        case ErrorCode::ExecStepLimitExceeded:     return "ExecStepLimitExceeded";
        case ErrorCode::ExecLoopLimitExceeded:     return "ExecLoopLimitExceeded";
        case ErrorCode::MissingHandler:            return "MissingHandler";
        case ErrorCode::DuplicateDefinition:       return "DuplicateDefinition";
    }
    return "Unknown";
}

bool is_all_ascii_digits(std::string_view sv) noexcept {
    if (sv.empty()) {
        return false;
    }
    for (char c : sv) {
        if (!is_ascii_digit(c)) {
            return false;
        }
    }
    return true;
}

bool is_simple_jsonpath_ident(std::string_view sv) noexcept {
    if (sv.empty() || !is_ident_start(sv[0])) {
        return false;
    }
    for (size_t i = 1; i < sv.size(); ++i) {
        if (!is_ident_char(sv[i])) {
            return false;
        }
    }
    return true;
}

std::string unescape_json_pointer_token(std::string_view token) {
    if (token.find('~') == std::string_view::npos) {
        return std::string(token);
    }
    std::string out;
    out.reserve(token.size());
    for (size_t i = 0; i < token.size(); ++i) {
        if (token[i] == '~' && i + 1 < token.size()) {
            if (token[i + 1] == '1') {
                out.push_back('/');
                ++i;
                continue;
            }
            if (token[i + 1] == '0') {
                out.push_back('~');
                ++i;
                continue;
            }
        }
        out.push_back(token[i]);
    }
    return out;
}

std::string normalize_json_path(std::string_view raw) {
    if (raw.empty() || raw == "/") {
        return "$";
    }
    if (raw[0] == '$') {
        return std::string(raw);
    }
    if (raw[0] == '[') {
        std::string out;
        out.reserve(raw.size() + 1);
        out.push_back('$');
        out.append(raw);
        return out;
    }
    if (raw[0] == '/') {
        // RFC 6901 JSON Pointer -> JSONPath (e.g. "/roots/0/children/lhs" -> "$.roots[0].children.lhs")
        std::string out;
        out.reserve(raw.size() + 8);
        out.push_back('$');
        size_t pos = 1;
        while (pos <= raw.size()) {
            const size_t next = raw.find('/', pos);
            const std::string_view raw_seg =
                (next == std::string_view::npos) ? raw.substr(pos) : raw.substr(pos, next - pos);
            const std::string seg = unescape_json_pointer_token(raw_seg);
            if (is_all_ascii_digits(seg)) {
                out.push_back('[');
                out.append(seg);
                out.push_back(']');
            } else if (is_simple_jsonpath_ident(seg)) {
                out.push_back('.');
                out.append(seg);
            } else {
                out.append("['");
                for (char c : seg) {
                    if (c == '\\' || c == '\'') {
                        out.push_back('\\');
                    }
                    out.push_back(c);
                }
                out.append("']");
            }
            if (next == std::string_view::npos) {
                break;
            }
            pos = next + 1;
        }
        return out;
    }

    std::string out;
    out.reserve(raw.size() + 2);
    out.append("$.");
    out.append(raw);
    return out;
}

// ============================================================================
// Diagnostic Message Parsing & Value Stringification Helpers
// ============================================================================

bool is_word_boundary_before(std::string_view sv, size_t pos) noexcept {
    if (pos == 0) {
        return true;
    }
    return !is_ident_char(sv[pos - 1]);
}

size_t find_word_marker(std::string_view msg, std::string_view marker, size_t from = 0) noexcept {
    size_t pos = from;
    while (pos < msg.size()) {
        const size_t found = msg.find(marker, pos);
        if (found == std::string_view::npos) {
            return std::string_view::npos;
        }
        if (is_word_boundary_before(msg, found)) {
            return found;
        }
        pos = found + 1;
    }
    return std::string_view::npos;
}

std::string_view extract_quoted_after(std::string_view msg, std::string_view prefix) noexcept {
    const size_t pos = find_word_marker(msg, prefix);
    if (pos == std::string_view::npos) {
        return {};
    }
    const size_t start = pos + prefix.size();
    const size_t end = msg.find('\'', start);
    if (end == std::string_view::npos || end <= start) {
        return {};
    }
    return msg.substr(start, end - start);
}

std::string_view extract_first_quoted(std::string_view msg, size_t from_pos = 0) noexcept {
    const size_t q1 = msg.find('\'', from_pos);
    if (q1 == std::string_view::npos) {
        return {};
    }
    const size_t q2 = msg.find('\'', q1 + 1);
    if (q2 == std::string_view::npos || q2 <= q1 + 1) {
        return {};
    }
    return msg.substr(q1 + 1, q2 - (q1 + 1));
}

std::string_view extract_op_name(std::string_view msg) noexcept {
    static constexpr std::array<std::string_view, 5> kMarkers = {{
        "on op '",
        "of op '",
        "for op '",
        "op '",
        "Unknown op '",
    }};
    for (std::string_view marker : kMarkers) {
        if (std::string_view found = extract_quoted_after(msg, marker); !found.empty()) {
            return found;
        }
    }
    return {};
}

std::optional<size_t> extract_child_index(std::string_view msg) noexcept {
    size_t pos = find_word_marker(msg, "child ");
    if (pos == std::string_view::npos) {
        pos = find_word_marker(msg, "Child ");
    }
    if (pos == std::string_view::npos) {
        return std::nullopt;
    }
    pos += 6;  // strlen("child ")
    if (pos >= msg.size() || !is_ascii_digit(msg[pos])) {
        return std::nullopt;
    }
    size_t idx = 0;
    const auto [ptr, ec] = std::from_chars(msg.data() + pos, msg.data() + msg.size(), idx);
    if (ec != std::errc{}) {
        return std::nullopt;
    }
    return idx;
}

std::string_view trim_token(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t')) {
        sv.remove_prefix(1);
    }
    if (!sv.empty() && sv.front() == '\'') {
        sv.remove_prefix(1);
        const size_t end = sv.find('\'');
        return (end == std::string_view::npos) ? sv : sv.substr(0, end);
    }
    size_t end = 0;
    while (end < sv.size()) {
        const char c = sv[end];
        if (c == ',' || c == ' ' || c == ')' || c == ';' || c == '\n' || c == '\r' || c == '\t') {
            break;
        }
        ++end;
    }
    sv = sv.substr(0, end);
    while (!sv.empty() && sv.back() == '.') {
        sv.remove_suffix(1);
    }
    return sv;
}

std::pair<std::string_view, std::string_view> extract_expected_and_actual(
    std::string_view msg) noexcept {
    std::string_view exp_tok;
    std::string_view act_tok;
    const size_t exp_pos = find_word_marker(msg, "expected ");
    if (exp_pos != std::string_view::npos) {
        const size_t after_exp = exp_pos + 9;  // strlen("expected ")
        exp_tok = trim_token(msg.substr(after_exp));
        const size_t got_pos = find_word_marker(msg, "got ", after_exp);
        if (got_pos != std::string_view::npos) {
            act_tok = trim_token(msg.substr(got_pos + 4));  // strlen("got ")
        }
    }
    return {exp_tok, act_tok};
}

std::optional<TypeId> resolve_type_token(const Schema& schema, std::string_view tok) noexcept {
    if (tok.empty()) {
        return std::nullopt;
    }
    if (auto tid = schema.find_type(tok); tid.has_value()) {
        return tid;
    }
    if (tok == "i64") return kTypeInt64;
    if (tok == "f64") return kTypeFloat64;
    if (tok == "str") return kTypeString;
    if (iequals_ascii(tok, "bool")) return kTypeBool;
    if (iequals_ascii(tok, "int64")) return kTypeInt64;
    if (iequals_ascii(tok, "float64")) return kTypeFloat64;
    if (iequals_ascii(tok, "string")) return kTypeString;
    if (iequals_ascii(tok, "bytes")) return kTypeBytes;
    if (iequals_ascii(tok, "list")) return kTypeList;
    if (iequals_ascii(tok, "map")) return kTypeMap;
    if (iequals_ascii(tok, "void")) return kTypeVoid;
    if (iequals_ascii(tok, "stmt")) return kTypeStmt;
    if (iequals_ascii(tok, "any")) return kTypeAny;
    return std::nullopt;
}

std::optional<NodeCategory> resolve_category_token(std::string_view tok) noexcept {
    if (iequals_ascii(tok, "expr") || iequals_ascii(tok, "expression")) {
        return NodeCategory::Expr;
    }
    if (iequals_ascii(tok, "stmt") || iequals_ascii(tok, "statement")) {
        return NodeCategory::Stmt;
    }
    return std::nullopt;
}

// Minimal zero-dependency RFC 8259 JSON Writer (mirrors src/synth/json_schema.cpp)
class JsonWriter {
public:
    explicit JsonWriter(size_t reserve_bytes = 512) { out_.reserve(reserve_bytes); }

    void raw(std::string_view sv) { out_.append(sv); }
    void ch(char c) { out_.push_back(c); }

    void str(std::string_view sv) {
        out_.push_back('"');
        for (unsigned char c : sv) {
            switch (c) {
                case '"':  out_.append("\\\""); break;
                case '\\': out_.append("\\\\"); break;
                case '\b': out_.append("\\b"); break;
                case '\f': out_.append("\\f"); break;
                case '\n': out_.append("\\n"); break;
                case '\r': out_.append("\\r"); break;
                case '\t': out_.append("\\t"); break;
                default:
                    if (c < 0x20u) {
                        char esc[7];
                        std::snprintf(esc, sizeof(esc), "\\u%04x", static_cast<unsigned>(c));
                        out_.append(esc, 6);
                    } else {
                        out_.push_back(static_cast<char>(c));
                    }
                    break;
            }
        }
        out_.push_back('"');
    }

    void key(std::string_view k) {
        str(k);
        out_.push_back(':');
    }

    void boolean(bool v) { out_.append(v ? "true" : "false"); }

    void i64(int64_t v) {
        char buf[32];
        const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec == std::errc{}) {
            out_.append(buf, static_cast<size_t>(ptr - buf));
        }
    }

    void f64(double v) {
        if (!std::isfinite(v)) {
            out_.append("null");
            return;
        }
        if (v == 0.0) {
            v = 0.0;
        }
        char buf[64];
        const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
        if (ec != std::errc{}) {
            out_.append("0.0");
            return;
        }
        const std::string_view sv(buf, static_cast<size_t>(ptr - buf));
        out_.append(sv);
        if (sv.find_first_of(".eE") == std::string_view::npos) {
            out_.append(".0");
        }
    }

    void value(const Value& v) {
        switch (v.type_id()) {
            case kTypeVoid:
                out_.append("null");
                break;
            case kTypeBool:
                boolean(v.as_bool());
                break;
            case kTypeInt64:
                i64(v.as_i64());
                break;
            case kTypeFloat64:
                f64(v.as_f64());
                break;
            case kTypeString:
                str(v.as_string_view());
                break;
            case kTypeBytes: {
                const BytesView bv = v.as_bytes_view();
                str(base64_encode(std::span<const uint8_t>(bv.data, bv.size)));
                break;
            }
            case kTypeList: {
                ch('[');
                if (const auto& list = v.as_list()) {
                    for (size_t i = 0; i < list->size(); ++i) {
                        if (i > 0) ch(',');
                        value((*list)[i]);
                    }
                }
                ch(']');
                break;
            }
            case kTypeMap: {
                ch('{');
                if (const auto& map = v.as_map()) {
                    for (size_t i = 0; i < map->size(); ++i) {
                        if (i > 0) ch(',');
                        key((*map)[i].first);
                        value((*map)[i].second);
                    }
                }
                ch('}');
                break;
            }
            default:
                out_.append("null");
                break;
        }
    }

    std::string finish() && { return std::move(out_); }

private:
    std::string out_;
};

std::string stringify_allowed_value(const Value& v) {
    switch (v.type_id()) {
        case kTypeVoid:
            return "null";
        case kTypeBool:
            return v.as_bool() ? "true" : "false";
        case kTypeInt64:
            return std::to_string(v.as_i64());
        case kTypeFloat64: {
            JsonWriter w(32);
            w.f64(v.as_f64());
            return std::move(w).finish();
        }
        case kTypeString:
            return std::string(v.as_string_view());
        case kTypeBytes: {
            const BytesView bv = v.as_bytes_view();
            return base64_encode(std::span<const uint8_t>(bv.data, bv.size));
        }
        case kTypeList:
        case kTypeMap: {
            JsonWriter w(64);
            w.value(v);
            return std::move(w).finish();
        }
        default:
            return {};
    }
}

const OpDef* find_schema_op(const SynthesisProfile& profile, std::string_view op_name) noexcept {
    if (!profile.schema || op_name.empty()) {
        return nullptr;
    }
    const auto oid = profile.schema->find_op(op_name);
    if (!oid.has_value()) {
        return nullptr;
    }
    return &profile.schema->op_def(*oid);
}

std::vector<std::string> suggest_ops_for_bucket(const std::vector<const OpDef*>& allowed_ops,
                                                NodeCategory expected_cat,
                                                TypeId expected_type,
                                                size_t max_k = kDefaultMaxCandidates) {
    std::vector<std::string> out;
    if (max_k == 0 || allowed_ops.empty()) {
        return out;
    }
    out.reserve(std::min(max_k, allowed_ops.size()));

    // Prefer exact return_type matches first, then polymorphic kTypeAny ops.
    for (const OpDef* op : allowed_ops) {
        if (op->category != expected_cat) {
            continue;
        }
        if (expected_type == kTypeAny || op->return_type == expected_type) {
            out.push_back(op->name);
            if (out.size() >= max_k) {
                return out;
            }
        }
    }

    if (expected_type != kTypeAny) {
        for (const OpDef* op : allowed_ops) {
            if (op->category == expected_cat && op->return_type == kTypeAny) {
                out.push_back(op->name);
                if (out.size() >= max_k) {
                    return out;
                }
            }
        }
    }

    return out;
}

bool enrich_unknown_op(std::string_view msg,
                       const std::vector<std::string_view>& allowed_op_names,
                       RepairDiagnostic& rd) {
    std::string_view bad_op = extract_quoted_after(msg, "Unknown op '");
    if (bad_op.empty()) {
        bad_op = extract_quoted_after(msg, "unknown op '");
    }
    if (bad_op.empty()) {
        return false;
    }
    rd.actual = std::string(bad_op);
    rd.candidates = rank_candidates(bad_op, allowed_op_names, kDefaultMaxCandidates);
    return true;
}

}  // namespace

// ============================================================================
// Public API Implementations
// ============================================================================

std::vector<std::string> rank_candidates(std::string_view query,
                                         std::span<const std::string_view> vocabulary,
                                         size_t max_k) {
    std::vector<std::string> result;
    if (max_k == 0 || vocabulary.empty()) {
        return result;
    }

    struct ScoredCandidate {
        bool exact_match = false;
        bool ci_exact_match = false;
        int composite = 0;
        uint32_t ci_dist = 0;
        uint32_t exact_dist = 0;
        size_t prefix_len = 0;
        std::string_view text;
    };

    std::unordered_set<std::string_view> seen;
    seen.reserve(vocabulary.size());

    std::vector<ScoredCandidate> scored;
    scored.reserve(vocabulary.size());

    for (std::string_view cand : vocabulary) {
        if (cand.empty()) {
            continue;
        }
        if (!seen.insert(cand).second) {
            continue;
        }

        const bool exact_match = (cand == query);
        const bool ci_exact_match = exact_match || iequals_ascii(cand, query);
        const uint32_t ci_dist = ci_exact_match ? 0u : levenshtein_bounded(query, cand, true);
        const uint32_t exact_dist = exact_match ? 0u : levenshtein_bounded(query, cand, false);
        const size_t prefix_len = common_prefix_len_ci(query, cand);

        int bonus = 0;
        if (!query.empty()) {
            if (istarts_with_ascii(cand, query)) {
                bonus = 6;
            } else if (istarts_with_ascii(query, cand)) {
                bonus = 4;
            } else if (icontains_ascii(cand, query)) {
                bonus = 3;
            }
        }
        const int composite = static_cast<int>(ci_dist) * 4 - bonus;

        scored.push_back(ScoredCandidate{
            exact_match,
            ci_exact_match,
            composite,
            ci_dist,
            exact_dist,
            prefix_len,
            cand,
        });
    }

    if (scored.empty()) {
        return result;
    }

    auto better = [](const ScoredCandidate& a, const ScoredCandidate& b) noexcept {
        if (a.exact_match != b.exact_match) return a.exact_match;
        if (a.ci_exact_match != b.ci_exact_match) return a.ci_exact_match;
        if (a.composite != b.composite) return a.composite < b.composite;
        if (a.ci_dist != b.ci_dist) return a.ci_dist < b.ci_dist;
        if (a.exact_dist != b.exact_dist) return a.exact_dist < b.exact_dist;
        if (a.prefix_len != b.prefix_len) return a.prefix_len > b.prefix_len;
        return a.text < b.text;
    };

    const size_t keep = std::min(max_k, scored.size());
    std::partial_sort(scored.begin(), scored.begin() + static_cast<std::ptrdiff_t>(keep),
                      scored.end(), better);

    result.reserve(keep);
    for (size_t i = 0; i < keep; ++i) {
        result.emplace_back(scored[i].text);
    }
    return result;
}

std::vector<RepairDiagnostic> enrich_diagnostics(SynthStage stage,
                                                 const std::vector<Diagnostic>& diags,
                                                 const SynthesisProfile& profile,
                                                 const ActiveType* target_active_type) {
    std::vector<RepairDiagnostic> out;
    out.reserve(diags.size());

    const std::vector<const OpDef*> allowed_ops = effective_ops(profile, target_active_type);
    std::vector<std::string_view> allowed_op_names;
    allowed_op_names.reserve(allowed_ops.size());
    for (const OpDef* op : allowed_ops) {
        allowed_op_names.emplace_back(op->name);
    }

    for (const Diagnostic& d : diags) {
        RepairDiagnostic rd;
        rd.stage = stage;
        rd.error_code = d.code;
        rd.code = std::string(error_code_name(d.code));
        rd.json_path = normalize_json_path(d.span.path);
        rd.message = d.message;

        const std::string_view msg = d.message;

        switch (d.code) {
            case ErrorCode::UnknownOp: {
                if (!enrich_unknown_op(msg, allowed_op_names, rd)) {
                    // Fallback (e.g. "Unknown OpId 99") -> suggest top allowed ops
                    const size_t k = std::min(kDefaultMaxCandidates, allowed_op_names.size());
                    rd.candidates.reserve(k);
                    for (size_t i = 0; i < k; ++i) {
                        rd.candidates.emplace_back(allowed_op_names[i]);
                    }
                }
                break;
            }

            case ErrorCode::UnknownAttr: {
                std::string_view bad_attr = extract_quoted_after(msg, "Unknown attribute '");
                if (bad_attr.empty()) {
                    bad_attr = extract_quoted_after(msg, "attribute '");
                }
                if (!bad_attr.empty()) {
                    rd.actual = std::string(bad_attr);
                }
                const OpDef* op_def = find_schema_op(profile, extract_op_name(msg));
                if (op_def != nullptr && !op_def->attrs.empty()) {
                    std::vector<std::string_view> attr_names;
                    attr_names.reserve(op_def->attrs.size());
                    for (const AttrSpec& a : op_def->attrs) {
                        attr_names.emplace_back(a.name);
                    }
                    const size_t max_k = std::max(kDefaultMaxCandidates, attr_names.size());
                    rd.candidates = rank_candidates(bad_attr, attr_names, max_k);
                }
                break;
            }

            case ErrorCode::MissingRequiredAttr: {
                std::string_view missing_attr =
                    extract_quoted_after(msg, "Missing required attribute '");
                if (missing_attr.empty()) {
                    missing_attr = extract_quoted_after(msg, "attribute '");
                }
                if (!missing_attr.empty()) {
                    rd.expected = std::string(missing_attr);
                }
                const OpDef* op_def = find_schema_op(profile, extract_op_name(msg));
                if (op_def != nullptr && !op_def->attrs.empty()) {
                    rd.candidates.reserve(op_def->attrs.size());
                    for (const AttrSpec& a : op_def->attrs) {
                        rd.candidates.push_back(a.name);
                    }
                }
                break;
            }

            case ErrorCode::EnumConstraintViolation: {
                std::string_view attr_name = extract_quoted_after(msg, "Attribute '");
                if (attr_name.empty()) {
                    attr_name = extract_quoted_after(msg, "attribute '");
                }
                const OpDef* op_def = find_schema_op(profile, extract_op_name(msg));
                if (op_def != nullptr && !attr_name.empty()) {
                    if (const AttrSpec* spec = op_def->find_attr_spec(attr_name);
                        spec != nullptr) {
                        rd.candidates.reserve(spec->allowed_values.size());
                        for (const Value& v : spec->allowed_values) {
                            rd.candidates.push_back(stringify_allowed_value(v));
                        }
                    }
                }
                break;
            }

            case ErrorCode::AttrTypeMismatch: {
                std::string_view attr_name = extract_quoted_after(msg, "Attribute '");
                if (attr_name.empty()) {
                    attr_name = extract_quoted_after(msg, "attribute '");
                }
                const OpDef* op_def = find_schema_op(profile, extract_op_name(msg));
                if (op_def != nullptr && !attr_name.empty() && profile.schema) {
                    if (const AttrSpec* spec = op_def->find_attr_spec(attr_name);
                        spec != nullptr) {
                        const std::string_view tname =
                            profile.schema->type_name(spec->expected_type);
                        if (!tname.empty()) {
                            rd.expected = std::string(tname);
                        }
                    }
                } else if (attr_name == "ui") {
                    rd.expected = "map";
                }
                break;
            }

            case ErrorCode::WireDecodeError: {
                if (enrich_unknown_op(msg, allowed_op_names, rd)) {
                    break;
                }
                if (std::string_view bad_slot =
                        extract_quoted_after(msg, "Unknown child slot '");
                    !bad_slot.empty()) {
                    rd.actual = std::string(bad_slot);
                    const OpDef* op_def = find_schema_op(profile, extract_op_name(msg));
                    if (op_def != nullptr && !op_def->children.slots.empty()) {
                        std::vector<std::string_view> slot_names;
                        slot_names.reserve(op_def->children.slots.size());
                        for (const ChildSlot& s : op_def->children.slots) {
                            slot_names.emplace_back(s.name);
                        }
                        const size_t max_k = std::max(kDefaultMaxCandidates, slot_names.size());
                        rd.candidates = rank_candidates(bad_slot, slot_names, max_k);
                    }
                    break;
                }
                if (msg.find("Gap in named children on op '") != std::string_view::npos) {
                    const OpDef* op_def = find_schema_op(profile, extract_op_name(msg));
                    if (op_def != nullptr) {
                        for (const ChildSlot& s : op_def->children.slots) {
                            rd.candidates.push_back(s.name);
                        }
                    }
                    if (std::string_view omitted =
                            extract_quoted_after(msg, "earlier slot '");
                        !omitted.empty()) {
                        rd.expected = std::string(omitted);
                    }
                }
                break;
            }

            case ErrorCode::TypeMismatch: {
                const auto [exp_tok, act_tok] = extract_expected_and_actual(msg);
                if (!exp_tok.empty()) {
                    rd.expected = std::string(exp_tok);
                }
                if (!act_tok.empty()) {
                    rd.actual = std::string(act_tok);
                }

                std::optional<TypeId> expected_type;
                std::optional<NodeCategory> expected_cat;

                if (profile.schema && !exp_tok.empty()) {
                    expected_type = resolve_type_token(*profile.schema, exp_tok);
                }

                // Refine category & fallback expected_type from parent op slot when present
                if (const OpDef* parent_op = find_schema_op(profile, extract_op_name(msg))) {
                    if (parent_op->children.mode == ChildSpec::Mode::Fixed) {
                        if (const auto idx = extract_child_index(msg);
                            idx.has_value() && *idx < parent_op->children.slots.size()) {
                            const ChildSlot& slot = parent_op->children.slots[*idx];
                            expected_cat = slot.category;
                            if (!expected_type.has_value()) {
                                expected_type = slot.expected_type;
                            }
                        }
                    } else {
                        expected_cat = parent_op->children.variadic_category;
                        if (!expected_type.has_value()) {
                            expected_type = parent_op->children.variadic_type;
                        }
                    }
                }

                if (expected_type.has_value()) {
                    const NodeCategory cat = expected_cat.value_or(
                        (*expected_type == kTypeStmt) ? NodeCategory::Stmt : NodeCategory::Expr);
                    rd.candidates =
                        suggest_ops_for_bucket(allowed_ops, cat, *expected_type, kDefaultMaxCandidates);
                }
                break;
            }

            case ErrorCode::CategoryMismatch: {
                const auto [exp_tok, act_tok] = extract_expected_and_actual(msg);
                if (!exp_tok.empty()) {
                    rd.expected = std::string(exp_tok);
                }
                if (!act_tok.empty()) {
                    rd.actual = std::string(act_tok);
                }

                std::optional<NodeCategory> expected_cat = resolve_category_token(exp_tok);
                TypeId expected_type = kTypeAny;

                if (!expected_cat.has_value()) {
                    if (const OpDef* op_def = find_schema_op(profile, extract_op_name(msg))) {
                        if (msg.find("Variadic child ") != std::string_view::npos) {
                            expected_cat = op_def->children.variadic_category;
                            expected_type = op_def->children.variadic_type;
                        } else if (msg.find("Child ") != std::string_view::npos ||
                                   msg.find("child ") != std::string_view::npos) {
                            if (const auto idx = extract_child_index(msg);
                                idx.has_value() && *idx < op_def->children.slots.size()) {
                                expected_cat = op_def->children.slots[*idx].category;
                                expected_type = op_def->children.slots[*idx].expected_type;
                            }
                        } else if (msg.find("Node category mismatch") != std::string_view::npos) {
                            expected_cat = op_def->category;
                            expected_type = op_def->return_type;
                        }
                    }
                }

                if (expected_cat.has_value()) {
                    if (rd.expected.empty()) {
                        rd.expected = (*expected_cat == NodeCategory::Expr) ? "expr" : "stmt";
                    }
                    if (rd.actual.empty()) {
                        rd.actual = (*expected_cat == NodeCategory::Expr) ? "stmt" : "expr";
                    }
                    rd.candidates =
                        suggest_ops_for_bucket(allowed_ops, *expected_cat, expected_type,
                                               kDefaultMaxCandidates);
                }
                break;
            }

            case ErrorCode::DomainValidationFailed: {
                if (target_active_type != nullptr) {
                    size_t prop_pos = find_ci_ascii(msg, "property");
                    if (prop_pos == std::string_view::npos) {
                        prop_pos = find_ci_ascii(msg, "active prop");
                    }
                    size_t field_pos = find_ci_ascii(msg, "field");
                    if (field_pos == std::string_view::npos) {
                        field_pos = find_ci_ascii(msg, "path");
                    }

                    if (prop_pos != std::string_view::npos) {
                        std::string_view bad_prop = extract_first_quoted(msg, prop_pos);
                        if (bad_prop.empty()) {
                            bad_prop = extract_first_quoted(msg);
                        }
                        if (!bad_prop.empty()) {
                            rd.actual = std::string(bad_prop);
                        }
                        const auto& props = target_active_type->flattened_def().properties;
                        if (!props.empty()) {
                            std::vector<std::string_view> vocab;
                            vocab.reserve(props.size());
                            for (const auto& [pname, _] : props) {
                                vocab.emplace_back(pname);
                            }
                            rd.candidates = rank_candidates(bad_prop, vocab, kDefaultMaxCandidates);
                        }
                    } else if (field_pos != std::string_view::npos) {
                        std::string_view bad_field = extract_first_quoted(msg, field_pos);
                        if (bad_field.empty()) {
                            bad_field = extract_first_quoted(msg);
                        }
                        if (!bad_field.empty()) {
                            rd.actual = std::string(bad_field);
                        }
                        const auto& fields = target_active_type->fields();
                        if (!fields.empty()) {
                            std::vector<std::string_view> vocab;
                            vocab.reserve(fields.size());
                            for (const FieldSpec& fs : fields) {
                                vocab.emplace_back(fs.name);
                            }
                            rd.candidates =
                                rank_candidates(bad_field, vocab, kDefaultMaxCandidates);
                        }
                    }
                }
                break;
            }

            case ErrorCode::SchemaFingerprintMismatch: {
                const auto [exp_tok, act_tok] = extract_expected_and_actual(msg);
                if (!exp_tok.empty()) {
                    rd.expected = std::string(exp_tok);
                }
                if (!act_tok.empty()) {
                    rd.actual = std::string(act_tok);
                }
                break;
            }

            default:
                break;
        }

        out.push_back(std::move(rd));
    }

    return out;
}

std::string repair_diagnostics_to_json(const std::vector<RepairDiagnostic>& diags) {
    JsonWriter w(diags.empty() ? 2 : diags.size() * 256);
    w.ch('[');
    for (size_t i = 0; i < diags.size(); ++i) {
        if (i > 0) w.ch(',');
        const RepairDiagnostic& d = diags[i];
        const std::string_view code_str =
            (!d.code.empty()) ? std::string_view(d.code) : error_code_name(d.error_code);

        w.ch('{');
        w.key("stage");
        w.str(synth_stage_name(d.stage));

        w.ch(',');
        w.key("code");
        w.str(code_str);

        w.ch(',');
        w.key("json_path");
        w.str(d.json_path);

        w.ch(',');
        w.key("message");
        w.str(d.message);

        w.ch(',');
        w.key("expected");
        w.str(d.expected);

        w.ch(',');
        w.key("actual");
        w.str(d.actual);

        w.ch(',');
        w.key("candidates");
        w.ch('[');
        for (size_t c = 0; c < d.candidates.size(); ++c) {
            if (c > 0) w.ch(',');
            w.str(d.candidates[c]);
        }
        w.ch(']');

        w.ch(',');
        w.key("witness_json");
        w.str(d.witness_json);
        w.ch('}');
    }
    w.ch(']');
    return std::move(w).finish();
}

}  // namespace dendron::synth
