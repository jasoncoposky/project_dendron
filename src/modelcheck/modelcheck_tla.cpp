#include "dendron/modelcheck_tla.hpp"

#include "dendron/dialects.hpp"
#include "dendron/validator.hpp"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace dendron::modelcheck {

namespace {

constexpr std::string_view kOpSpec = "dendron.protocol.spec";
constexpr std::string_view kOpVar = "dendron.protocol.var";
constexpr std::string_view kOpAction = "dendron.protocol.action";
constexpr std::string_view kOpInvariant = "dendron.protocol.invariant";
constexpr std::string_view kOpLiveness = "dendron.protocol.liveness";

SourceSpan node_span_or_empty(NodeView node) {
    if (const SourceSpan* sp = node.span()) {
        return *sp;
    }
    return SourceSpan{};
}

Diagnostic make_error(ErrorCode code, std::string msg, NodeId node_id = kInvalidNode, SourceSpan sp = {}) {
    return Diagnostic{Severity::Error, code, std::move(msg), node_id, std::move(sp)};
}

std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

std::string trim_str(std::string_view s) {
    return std::string(trim_sv(s));
}

bool is_ident_start(char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
}

bool is_ident_char(char ch) noexcept {
    return is_ident_start(ch) || (ch >= '0' && ch <= '9') || ch == '_';
}

bool is_tla_var_start(char ch) noexcept {
    return is_ident_start(ch) || ch == '_';
}

bool is_tla_reserved(std::string_view id) noexcept {
    static constexpr std::string_view kReserved[] = {
        "MODULE", "EXTENDS", "VARIABLES", "VARIABLE", "CONSTANTS", "CONSTANT",
        "UNCHANGED", "TRUE", "FALSE", "BOOLEAN", "STRING", "IF", "THEN", "ELSE",
        "LET", "IN", "CHOOSE", "EXCEPT", "DOMAIN", "SUBSET", "UNION", "ENABLED",
        "CASE", "OTHER", "LOCAL", "INSTANCE", "WITH", "RECURSIVE", "ASSUME",
        "ASSUMPTION", "AXIOM", "LEMMA", "PROVE", "BY", "NEW", "ONLY", "THEOREM",
        "PROOF", "QED", "SUFFICES", "PICK", "HAVE", "TAKE", "WITNESS", "USE",
        "HIDE", "DEFINE", "DEFS", "OBVIOUS", "OMITTED",
        "specularPc", "specularStep", "Init", "Next", "Spec", "vars", "Trace",
        "TraceInit", "TraceStepMatches", "TraceNext", "TraceSpec",
        "Naturals", "Integers", "Sequences", "FiniteSets",
    };
    for (std::string_view r : kReserved) {
        if (id == r) {
            return true;
        }
    }
    return false;
}

bool is_valid_tla_identifier(std::string_view s) noexcept {
    if (s.empty() || !is_ident_start(s.front())) {
        return false;
    }
    for (char ch : s) {
        if (!is_ident_char(ch)) {
            return false;
        }
    }
    return !is_tla_reserved(s);
}

std::vector<std::string> split_and_trim(std::string_view s, char delim) {
    std::vector<std::string> parts;
    size_t pos = 0;
    while (pos <= s.size()) {
        const size_t next = s.find(delim, pos);
        const std::string_view tok = (next == std::string_view::npos)
                                         ? s.substr(pos)
                                         : s.substr(pos, next - pos);
        const std::string_view trimmed = trim_sv(tok);
        if (!trimmed.empty()) {
            parts.emplace_back(trimmed);
        }
        if (next == std::string_view::npos) {
            break;
        }
        pos = next + 1;
    }
    return parts;
}

std::string_view get_str_attr(NodeView node, std::string_view key, std::string_view def = {}) noexcept {
    const AttrEntry* a = node.find_attr(key);
    if (a == nullptr) {
        return def;
    }
    if (a->value.type_id() == kTypeString) {
        return a->value.as_string_view();
    }
    return def;
}

bool get_bool_attr(NodeView node, std::string_view key, bool def) noexcept {
    const AttrEntry* a = node.find_attr(key);
    if (a == nullptr) {
        return def;
    }
    if (a->value.type_id() == kTypeBool) {
        return a->value.as_bool();
    }
    return def;
}

// Rebase a copy of AstModule so Validator::validate can run without mutating caller's const AstModule.
AstModule clone_ast_module(const AstModule& src) {
    AstModule dst;
    dst.nodes = src.nodes;
    dst.children = src.children;
    dst.string_pool = src.string_pool;
    dst.byte_pool = src.byte_pool;
    dst.spans = src.spans;
    dst.roots = src.roots;
    dst.schema_fingerprint = src.schema_fingerprint;
    dst.attrs.reserve(src.attrs.size());

    const auto src_str_begin = reinterpret_cast<std::uintptr_t>(src.string_pool.data());
    const auto src_str_end = src_str_begin + src.string_pool.size();
    const auto src_byte_begin = reinterpret_cast<std::uintptr_t>(src.byte_pool.data());
    const auto src_byte_end = src_byte_begin + src.byte_pool.size();

    auto rebase_sv = [&](std::string_view sv) -> std::string_view {
        if (src.string_pool.empty() || sv.data() == nullptr) {
            return sv;
        }
        const auto ptr = reinterpret_cast<std::uintptr_t>(sv.data());
        if (ptr >= src_str_begin && ptr + sv.size() <= src_str_end) {
            const size_t offset = static_cast<size_t>(ptr - src_str_begin);
            return std::string_view(dst.string_pool.data() + offset, sv.size());
        }
        return sv;
    };

    auto rebase_bv = [&](BytesView bv) -> BytesView {
        if (src.byte_pool.empty() || bv.data == nullptr) {
            return bv;
        }
        const auto ptr = reinterpret_cast<std::uintptr_t>(bv.data);
        if (ptr >= src_byte_begin && ptr + bv.size <= src_byte_end) {
            const size_t offset = static_cast<size_t>(ptr - src_byte_begin);
            return BytesView{dst.byte_pool.data() + offset, bv.size};
        }
        return bv;
    };

    for (const AttrEntry& e : src.attrs) {
        AttrEntry copy = e;
        copy.key = rebase_sv(e.key);
        if (e.value.tag() == ValueTag::StringView) {
            copy.value = Value::from_string_view(rebase_sv(e.value.as_string_view()));
        } else if (e.value.tag() == ValueTag::BytesView) {
            copy.value = Value::from_bytes_view(rebase_bv(e.value.as_bytes_view()));
        }
        dst.attrs.push_back(std::move(copy));
    }

    return dst;
}

void validate_spec_node(NodeView node, DiagnosticSink& diags) {
    const std::string_view name = trim_sv(get_str_attr(node, "name"));
    if (!is_valid_tla_identifier(name)) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.spec 'name' must be a valid TLA+ identifier, got '" + std::string(name) + "'",
            node.id(),
            node_span_or_empty(node)));
    }
    std::unordered_set<std::string> declared_constants;
    const std::string_view constants = get_str_attr(node, "constants");
    if (!trim_sv(constants).empty()) {
        for (const std::string& c : split_and_trim(constants, ',')) {
            if (!is_valid_tla_identifier(c)) {
                diags.push_back(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Invalid TLA+ constant identifier '" + c + "' in dendron.protocol.spec",
                    node.id(),
                    node_span_or_empty(node)));
            } else if (!declared_constants.insert(c).second) {
                diags.push_back(make_error(
                    ErrorCode::DuplicateDefinition,
                    "Duplicate TLA+ constant '" + c + "' in dendron.protocol.spec",
                    node.id(),
                    node_span_or_empty(node)));
            }
        }
    }

    const std::string_view const_assignments = get_str_attr(node, "const_assignments");
    if (const_assignments.find('\n') != std::string_view::npos ||
        const_assignments.find('\r') != std::string_view::npos) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.spec 'const_assignments' must not contain newline characters",
            node.id(),
            node_span_or_empty(node)));
    } else if (!trim_sv(const_assignments).empty()) {
        for (const std::string& ca : split_and_trim(const_assignments, ';')) {
            size_t i = 0;
            while (i < ca.size() && is_ident_char(ca[i])) {
                ++i;
            }
            const std::string_view lhs(ca.data(), i);
            if (!is_valid_tla_identifier(lhs)) {
                diags.push_back(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Invalid constant assignment '" + ca +
                        "' in dendron.protocol.spec: expected '<ident> (=|<-) <expr>'",
                    node.id(),
                    node_span_or_empty(node)));
                continue;
            }
            while (i < ca.size() && (ca[i] == ' ' || ca[i] == '\t')) {
                ++i;
            }
            bool op_ok = false;
            if (i + 1 < ca.size() && ca[i] == '<' && ca[i + 1] == '-') {
                i += 2;
                op_ok = true;
            } else if (i < ca.size() && ca[i] == '=' &&
                       !(i + 1 < ca.size() && ca[i + 1] == '=')) {
                i += 1;
                op_ok = true;
            }
            if (!op_ok) {
                diags.push_back(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Invalid constant assignment '" + ca +
                        "' in dendron.protocol.spec: expected '=' or '<-'",
                    node.id(),
                    node_span_or_empty(node)));
                continue;
            }
            const std::string_view rhs = trim_sv(std::string_view(ca).substr(i));
            if (rhs.empty()) {
                diags.push_back(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Constant assignment '" + ca + "' in dendron.protocol.spec has empty RHS expression",
                    node.id(),
                    node_span_or_empty(node)));
                continue;
            }
            if (declared_constants.find(std::string(lhs)) == declared_constants.end()) {
                diags.push_back(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Constant assignment '" + std::string(lhs) +
                        "' references undeclared constant in dendron.protocol.spec",
                    node.id(),
                    node_span_or_empty(node)));
            }
        }
    }
}

void validate_var_node(NodeView node, DiagnosticSink& diags) {
    const std::string_view name = trim_sv(get_str_attr(node, "name"));
    if (!is_valid_tla_identifier(name)) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.var 'name' must be a valid TLA+ identifier, got '" + std::string(name) + "'",
            node.id(),
            node_span_or_empty(node)));
    }
    if (trim_sv(get_str_attr(node, "init_expr")).empty()) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.var 'init_expr' must be non-empty",
            node.id(),
            node_span_or_empty(node)));
    }
}

void validate_action_node(NodeView node, DiagnosticSink& diags) {
    const std::string_view name = trim_sv(get_str_attr(node, "name"));
    if (!is_valid_tla_identifier(name)) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.action 'name' must be a valid TLA+ identifier, got '" + std::string(name) + "'",
            node.id(),
            node_span_or_empty(node)));
    }
    if (trim_sv(get_str_attr(node, "effect")).empty()) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.action 'effect' must be non-empty",
            node.id(),
            node_span_or_empty(node)));
    }
    const std::string_view unchanged = get_str_attr(node, "unchanged");
    if (!trim_sv(unchanged).empty()) {
        std::unordered_set<std::string> seen_unchanged;
        for (const std::string& v : split_and_trim(unchanged, ',')) {
            if (!is_valid_tla_identifier(v)) {
                diags.push_back(make_error(
                    ErrorCode::DomainValidationFailed,
                    "Invalid variable name '" + v + "' in dendron.protocol.action 'unchanged'",
                    node.id(),
                    node_span_or_empty(node)));
            } else if (!seen_unchanged.insert(v).second) {
                diags.push_back(make_error(
                    ErrorCode::DuplicateDefinition,
                    "Duplicate variable name '" + v + "' in dendron.protocol.action 'unchanged'",
                    node.id(),
                    node_span_or_empty(node)));
            }
        }
    }
}

void validate_named_expr_node(NodeView node, DiagnosticSink& diags) {
    const std::string_view name = trim_sv(get_str_attr(node, "name"));
    if (!is_valid_tla_identifier(name)) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "Protocol property 'name' must be a valid TLA+ identifier, got '" + std::string(name) + "'",
            node.id(),
            node_span_or_empty(node)));
    }
    if (trim_sv(get_str_attr(node, "expr")).empty()) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "Protocol property 'expr' must be non-empty",
            node.id(),
            node_span_or_empty(node)));
    }
}

// Strips TLA+ `\* ... \n` line comments, nested `(* ... *)` block comments, and
// `"..."` string literals (respecting `\"` and `\\`), replacing each stripped span
// with whitespace so adjacent tokens never merge.
std::string strip_tla_comments_and_strings(std::string_view expr) {
    std::string out;
    out.reserve(expr.size());
    size_t i = 0;
    const size_t n = expr.size();
    while (i < n) {
        if (i + 1 < n && expr[i] == '\\' && expr[i + 1] == '*') {
            i += 2;
            while (i < n && expr[i] != '\n') {
                ++i;
            }
            if (i < n && expr[i] == '\n') {
                out.push_back('\n');
                ++i;
            } else {
                out.push_back(' ');
            }
        } else if (i + 1 < n && expr[i] == '(' && expr[i + 1] == '*') {
            int depth = 1;
            i += 2;
            while (i < n && depth > 0) {
                if (i + 1 < n && expr[i] == '(' && expr[i + 1] == '*') {
                    ++depth;
                    i += 2;
                } else if (i + 1 < n && expr[i] == '*' && expr[i + 1] == ')') {
                    --depth;
                    i += 2;
                } else {
                    ++i;
                }
            }
            out.push_back(' ');
        } else if (expr[i] == '"') {
            ++i;
            while (i < n) {
                if (expr[i] == '\\') {
                    i += (i + 1 < n) ? 2 : 1;
                } else if (expr[i] == '"') {
                    ++i;
                    break;
                } else {
                    ++i;
                }
            }
            out.push_back(' ');
        } else {
            out.push_back(expr[i]);
            ++i;
        }
    }
    return out;
}

bool contains_word(std::string_view haystack, std::string_view word) noexcept {
    if (word.empty() || haystack.size() < word.size()) {
        return false;
    }
    size_t pos = 0;
    while ((pos = haystack.find(word, pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || !is_ident_char(haystack[pos - 1]);
        const size_t end = pos + word.size();
        const bool right_ok = (end == haystack.size()) || !is_ident_char(haystack[end]);
        if (left_ok && right_ok) {
            return true;
        }
        pos += 1;
    }
    return false;
}

bool is_var_primed_in_expr(std::string_view cleaned, std::string_view var_name) noexcept {
    if (var_name.empty() || cleaned.size() <= var_name.size()) {
        return false;
    }
    size_t pos = 0;
    while ((pos = cleaned.find(var_name, pos)) != std::string_view::npos) {
        const bool prev_is_field_dot =
            (pos > 0 && cleaned[pos - 1] == '.') &&
            !(pos >= 2 && cleaned[pos - 2] == '.');
        const bool left_ok =
            (pos == 0) || (!prev_is_field_dot && !is_ident_char(cleaned[pos - 1]));
        size_t end = pos + var_name.size();
        if (left_ok && end < cleaned.size()) {
            while (end < cleaned.size() && (cleaned[end] == ' ' || cleaned[end] == '\t')) {
                ++end;
            }
            if (end < cleaned.size() && cleaned[end] == '\'') {
                return true;
            }
        }
        pos += 1;
    }
    return false;
}

std::string format_tla_formula(std::string_view raw, std::string_view indent) {
    const std::string_view trimmed = trim_sv(raw);
    if (trimmed.find('\n') == std::string_view::npos &&
        trimmed.find('\r') == std::string_view::npos &&
        trimmed.find("\\*") == std::string_view::npos) {
        return "(" + std::string(trimmed) + ")";
    }
    std::string out = "(\n";
    size_t pos = 0;
    while (pos <= trimmed.size()) {
        size_t nl = pos;
        while (nl < trimmed.size() && trimmed[nl] != '\n' && trimmed[nl] != '\r') {
            ++nl;
        }
        const std::string_view line = trimmed.substr(pos, nl - pos);
        out += indent;
        out += "    ";
        out.append(line.data(), line.size());
        out += "\n";
        if (nl >= trimmed.size()) {
            break;
        }
        if (trimmed[nl] == '\r' && nl + 1 < trimmed.size() && trimmed[nl + 1] == '\n') {
            pos = nl + 2;
        } else {
            pos = nl + 1;
        }
    }
    out += indent;
    out += "   )";
    return out;
}

std::string join_comma(const std::vector<std::string>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out += ", ";
        }
        out += items[i];
    }
    return out;
}

bool parse_u32_decimal(std::string_view s, uint32_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    uint64_t val = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9') {
            return false;
        }
        val = val * 10u + static_cast<uint64_t>(ch - '0');
        if (val > 0xFFFFFFFFu) {
            return false;
        }
    }
    out = static_cast<uint32_t>(val);
    return true;
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

bool is_tlc_summary_line(std::string_view trimmed) noexcept {
    if (starts_with(trimmed, "Finished in ") ||
        starts_with(trimmed, "The depth of the complete") ||
        starts_with(trimmed, "Progress(") ||
        starts_with(trimmed, "Model checking completed") ||
        starts_with(trimmed, "Error:") ||
        starts_with(trimmed, "Warning:") ||
        starts_with(trimmed, "TLC2 Version") ||
        starts_with(trimmed, "The trace was written")) {
        return true;
    }
    if (trimmed.find(" states generated, ") != std::string_view::npos) {
        return true;
    }
    return false;
}

std::string extract_action_name_from_state_header(std::string_view descriptor) {
    const std::string_view t = trim_sv(descriptor);
    if (t == "Initial predicate") {
        return "Initial predicate";
    }
    if (t == "Stuttering") {
        return "Stuttering";
    }
    // Format is typically: ActionName line 15, col 5 to line 19, col 24 of module Foo
    // or ActionName(1) line ...
    size_t end = 0;
    while (end < t.size() && !std::isspace(static_cast<unsigned char>(t[end])) && t[end] != '(') {
        ++end;
    }
    if (end == 0) {
        return std::string(t);
    }
    return std::string(t.substr(0, end));
}

std::string normalize_tla_value_for_telos(std::string_view raw, bool as_i64) {
    const std::string_view t = trim_sv(raw);
    if (t == "TRUE") {
        return as_i64 ? "1" : "true";
    }
    if (t == "FALSE") {
        return as_i64 ? "0" : "false";
    }
    return std::string(t);
}

std::string substitute_placeholders(
    std::string_view tmpl,
    const TraceStateStep& cur,
    const TraceStateStep* prev,
    std::string_view violated_invariant) {
    std::unordered_map<std::string, std::string> cur_map;
    cur_map.reserve(cur.vars.size());
    for (const auto& [k, v] : cur.vars) {
        cur_map[k] = v;
    }
    std::unordered_map<std::string, std::string> prev_map;
    if (prev != nullptr) {
        prev_map.reserve(prev->vars.size());
        for (const auto& [k, v] : prev->vars) {
            prev_map[k] = v;
        }
    }

    std::string out;
    out.reserve(tmpl.size() + 32);
    size_t pos = 0;
    while (pos < tmpl.size()) {
        const size_t open = tmpl.find("{{", pos);
        if (open == std::string_view::npos) {
            out.append(tmpl.data() + pos, tmpl.size() - pos);
            break;
        }
        out.append(tmpl.data() + pos, open - pos);
        const size_t close = tmpl.find("}}", open + 2);
        if (close == std::string_view::npos) {
            // Leave malformed placeholder so downstream check rejects it.
            out.append(tmpl.data() + open, tmpl.size() - open);
            break;
        }
        std::string_view token = trim_sv(tmpl.substr(open + 2, close - (open + 2)));
        bool as_i64 = false;
        if (token.size() > 4 && token.substr(token.size() - 4) == ":i64") {
            as_i64 = true;
            token.remove_suffix(4);
            token = trim_sv(token);
        }

        bool replaced = false;
        if (token == "step") {
            out += std::to_string(cur.state_num);
            replaced = true;
        } else if (token == "violated_invariant") {
            out.append(violated_invariant.data(), violated_invariant.size());
            replaced = true;
        } else if (starts_with(token, "prev.")) {
            const std::string key(token.substr(5));
            auto it = prev_map.find(key);
            if (it != prev_map.end()) {
                out += normalize_tla_value_for_telos(it->second, as_i64);
                replaced = true;
            }
        } else {
            const std::string key(token);
            auto it = cur_map.find(key);
            if (it != cur_map.end()) {
                out += normalize_tla_value_for_telos(it->second, as_i64);
                replaced = true;
            }
        }

        if (!replaced) {
            // Preserve unreplaced placeholder so final check catches and reports it.
            out.append(tmpl.data() + open, (close + 2) - open);
        }
        pos = close + 2;
    }
    return out;
}

bool has_balanced_sexpr_parens(std::string_view src) noexcept {
    int depth = 0;
    bool in_string = false;
    bool in_comment = false;
    bool escaped = false;

    for (char ch : src) {
        if (in_comment) {
            if (ch == '\n') {
                in_comment = false;
            }
            continue;
        }
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (ch == '\\') {
                escaped = true;
            } else if (ch == '"') {
                in_string = false;
            }
            continue;
        }
        if (ch == ';') {
            in_comment = true;
        } else if (ch == '"') {
            in_string = true;
        } else if (ch == '(') {
            ++depth;
        } else if (ch == ')') {
            --depth;
            if (depth < 0) {
                return false;
            }
        }
    }
    return !in_string && depth == 0;
}

bool has_newline(std::string_view s) noexcept {
    return s.find('\n') != std::string_view::npos || s.find('\r') != std::string_view::npos;
}

bool has_quote_or_newline(std::string_view s) noexcept {
    return has_newline(s) || s.find('"') != std::string_view::npos;
}

std::string indent_multiline(std::string_view text, std::string_view indent) {
    const std::string_view t = trim_sv(text);
    if (t.empty()) {
        return {};
    }
    std::string out;
    size_t pos = 0;
    while (pos <= t.size()) {
        const size_t nl = t.find('\n', pos);
        std::string_view line = (nl == std::string_view::npos)
                                    ? t.substr(pos)
                                    : t.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        out += indent;
        out.append(line.data(), line.size());
        out += "\n";
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }
    return out;
}

}  // namespace

void register_protocol_dialect(SchemaRegistry& reg) {
    auto d = reg.dialect("dendron.protocol", 1);

    d.op(std::string(kOpSpec), NodeCategory::Stmt)
        .variadic_children(1, 1024, NodeCategory::Stmt, kTypeStmt)
        .attr("name", kTypeString, true)
        .attr("constants", kTypeString, false, Value::from_string(""))
        .attr("const_assignments", kTypeString, false, Value::from_string(""))
        .attr("check_deadlock", kTypeBool, false, Value::from_bool(false))
        .returns(kTypeStmt)
        .validator(&validate_spec_node)
        .description("TLA+ protocol specification root node")
        .tag("modelcheck")
        .tag("protocol");

    d.op(std::string(kOpVar), NodeCategory::Stmt)
        .attr("name", kTypeString, true)
        .attr("init_expr", kTypeString, true)
        .returns(kTypeStmt)
        .validator(&validate_var_node)
        .description("TLA+ protocol state variable declaration")
        .tag("modelcheck");

    d.op(std::string(kOpAction), NodeCategory::Stmt)
        .attr("name", kTypeString, true)
        .attr("guard", kTypeString, false, Value::from_string(""))
        .attr("effect", kTypeString, true)
        .attr("unchanged", kTypeString, false, Value::from_string(""))
        .attr("auto_unchanged", kTypeBool, false, Value::from_bool(true))
        .returns(kTypeStmt)
        .validator(&validate_action_node)
        .description("TLA+ protocol transition action")
        .tag("modelcheck");

    d.op(std::string(kOpInvariant), NodeCategory::Stmt)
        .attr("name", kTypeString, true)
        .attr("expr", kTypeString, true)
        .returns(kTypeStmt)
        .validator(&validate_named_expr_node)
        .description("TLA+ protocol safety invariant")
        .tag("modelcheck");

    d.op(std::string(kOpLiveness), NodeCategory::Stmt)
        .attr("name", kTypeString, true)
        .attr("expr", kTypeString, true)
        .returns(kTypeStmt)
        .validator(&validate_named_expr_node)
        .description("TLA+ protocol temporal liveness property")
        .tag("modelcheck");
}

const Schema& protocol_schema() {
    static const std::shared_ptr<const Schema> kSchema = []() {
        SchemaRegistry reg;
        register_all_core_dialects(reg);
        register_protocol_dialect(reg);
        auto res = reg.freeze();
        assert(res.ok());
        return std::move(res.value());
    }();
    return *kSchema;
}

Result<void> validate_protocol_ast(const AstModule& mod) {
    const Schema& schema = protocol_schema();
    AstModule copy = clone_ast_module(mod);
    ValidationResult vr = Validator::validate(copy, schema);
    if (!vr.ok()) {
        return Result<void>::failure(std::move(vr.diagnostics));
    }

    const auto op_spec = schema.find_op(kOpSpec);
    const auto op_var = schema.find_op(kOpVar);
    const auto op_action = schema.find_op(kOpAction);
    const auto op_invariant = schema.find_op(kOpInvariant);
    const auto op_liveness = schema.find_op(kOpLiveness);

    std::vector<Diagnostic> diags;
    if (mod.roots.size() != 1) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "Protocol AST must have exactly 1 root node (dendron.protocol.spec), got " +
                std::to_string(mod.roots.size())));
        return Result<void>::failure(std::move(diags));
    }

    const NodeView root(&mod, mod.roots[0]);
    if (!root.valid() || !op_spec || root.op() != *op_spec) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "Protocol AST root node must be 'dendron.protocol.spec'",
            mod.roots[0]));
        return Result<void>::failure(std::move(diags));
    }

    std::unordered_set<std::string> all_symbols;
    for (const std::string& c : split_and_trim(get_str_attr(root, "constants"), ',')) {
        all_symbols.insert(c);
    }

    std::unordered_set<std::string> var_names;
    std::unordered_set<std::string> action_names;
    std::unordered_set<std::string> invariant_names;
    std::unordered_set<std::string> liveness_names;
    std::vector<NodeView> action_nodes;

    for (NodeId child_id : root.children()) {
        const NodeView child(&mod, child_id);
        const OpId op = child.op();

        if (op_var && op == *op_var) {
            const std::string name = trim_str(get_str_attr(child, "name"));
            if (!var_names.insert(name).second || !all_symbols.insert(name).second) {
                diags.push_back(make_error(
                    ErrorCode::DuplicateDefinition,
                    "Duplicate protocol variable/symbol name '" + name + "'",
                    child_id,
                    node_span_or_empty(child)));
            }
        } else if (op_action && op == *op_action) {
            const std::string name = trim_str(get_str_attr(child, "name"));
            if (!action_names.insert(name).second || !all_symbols.insert(name).second) {
                diags.push_back(make_error(
                    ErrorCode::DuplicateDefinition,
                    "Duplicate protocol action/symbol name '" + name + "'",
                    child_id,
                    node_span_or_empty(child)));
            }
            action_nodes.push_back(child);
        } else if (op_invariant && op == *op_invariant) {
            const std::string name = trim_str(get_str_attr(child, "name"));
            if (!invariant_names.insert(name).second || !all_symbols.insert(name).second) {
                diags.push_back(make_error(
                    ErrorCode::DuplicateDefinition,
                    "Duplicate protocol invariant/symbol name '" + name + "'",
                    child_id,
                    node_span_or_empty(child)));
            }
        } else if (op_liveness && op == *op_liveness) {
            const std::string name = trim_str(get_str_attr(child, "name"));
            if (!liveness_names.insert(name).second || !all_symbols.insert(name).second) {
                diags.push_back(make_error(
                    ErrorCode::DuplicateDefinition,
                    "Duplicate protocol liveness/symbol name '" + name + "'",
                    child_id,
                    node_span_or_empty(child)));
            }
        } else {
            diags.push_back(make_error(
                ErrorCode::DomainValidationFailed,
                "dendron.protocol.spec child must be var, action, invariant, or liveness",
                child_id,
                node_span_or_empty(child)));
        }
    }

    if (var_names.empty()) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.spec requires at least 1 dendron.protocol.var child",
            root.id(),
            node_span_or_empty(root)));
    }
    if (action_names.empty()) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.spec requires at least 1 dendron.protocol.action child",
            root.id(),
            node_span_or_empty(root)));
    }
    if (invariant_names.empty()) {
        diags.push_back(make_error(
            ErrorCode::DomainValidationFailed,
            "dendron.protocol.spec requires at least 1 dendron.protocol.invariant child",
            root.id(),
            node_span_or_empty(root)));
    }

    for (NodeView act : action_nodes) {
        const std::string_view unchanged = get_str_attr(act, "unchanged");
        for (const std::string& v : split_and_trim(unchanged, ',')) {
            if (var_names.find(v) == var_names.end()) {
                diags.push_back(make_error(
                    ErrorCode::UnboundVariable,
                    "Action '" + trim_str(get_str_attr(act, "name")) +
                        "' lists undeclared variable '" + v + "' in 'unchanged'",
                    act.id(),
                    node_span_or_empty(act)));
            }
        }
    }

    if (!diags.empty()) {
        return Result<void>::failure(std::move(diags));
    }
    return Result<void>::success();
}

Result<EmittedTlaBundle> emit_tla_bundle(const AstModule& mod) {
    auto valid = validate_protocol_ast(mod);
    if (!valid.ok()) {
        return Result<EmittedTlaBundle>::failure(valid.diagnostics());
    }

    const Schema& schema = protocol_schema();
    const OpId op_var = *schema.find_op(kOpVar);
    const OpId op_action = *schema.find_op(kOpAction);
    const OpId op_invariant = *schema.find_op(kOpInvariant);
    const OpId op_liveness = *schema.find_op(kOpLiveness);

    const NodeView root(&mod, mod.roots[0]);
    const std::string module_name = trim_str(get_str_attr(root, "name"));
    const std::vector<std::string> constants = split_and_trim(get_str_attr(root, "constants"), ',');
    const std::vector<std::string> const_assignments =
        split_and_trim(get_str_attr(root, "const_assignments"), ';');
    const bool check_deadlock = get_bool_attr(root, "check_deadlock", false);

    struct VarDecl {
        std::string name;
        std::string init_expr;
    };
    struct ActionDecl {
        std::string name;
        std::string guard;
        std::string effect;
        std::vector<std::string> explicit_unchanged;
        bool auto_unchanged = true;
    };
    struct PropDecl {
        std::string name;
        std::string expr;
    };

    std::vector<VarDecl> vars;
    std::vector<ActionDecl> actions;
    std::vector<PropDecl> invariants;
    std::vector<PropDecl> liveness;

    for (NodeId child_id : root.children()) {
        const NodeView child(&mod, child_id);
        const OpId op = child.op();
        if (op == op_var) {
            vars.push_back(VarDecl{
                trim_str(get_str_attr(child, "name")),
                trim_str(get_str_attr(child, "init_expr")),
            });
        } else if (op == op_action) {
            actions.push_back(ActionDecl{
                trim_str(get_str_attr(child, "name")),
                trim_str(get_str_attr(child, "guard")),
                trim_str(get_str_attr(child, "effect")),
                split_and_trim(get_str_attr(child, "unchanged"), ','),
                get_bool_attr(child, "auto_unchanged", true),
            });
        } else if (op == op_invariant) {
            invariants.push_back(PropDecl{
                trim_str(get_str_attr(child, "name")),
                trim_str(get_str_attr(child, "expr")),
            });
        } else if (op == op_liveness) {
            liveness.push_back(PropDecl{
                trim_str(get_str_attr(child, "name")),
                trim_str(get_str_attr(child, "expr")),
            });
        }
    }

    EmittedTlaBundle bundle;
    bundle.module_name = module_name;
    bundle.var_names.reserve(vars.size());
    for (const auto& v : vars) {
        bundle.var_names.push_back(v.name);
    }
    bundle.action_names.reserve(actions.size());
    for (const auto& a : actions) {
        bundle.action_names.push_back(a.name);
    }

    // 1. Emit <Name>.tla
    std::string tla;
    tla += "---- MODULE " + module_name + " ----\n";
    tla += "EXTENDS Naturals, Integers, Sequences, FiniteSets\n\n";

    if (!constants.empty()) {
        tla += "CONSTANTS " + join_comma(constants) + "\n\n";
    }

    tla += "VARIABLES " + join_comma(bundle.var_names) + "\n\n";
    tla += "vars == <<" + join_comma(bundle.var_names) + ">>\n\n";

    tla += "Init ==\n";
    for (const auto& v : vars) {
        tla += "    /\\ " + v.name + " = " + format_tla_formula(v.init_expr, "    ") + "\n";
    }
    tla += "\n";

    for (const auto& act : actions) {
        tla += act.name + " ==\n";
        if (!act.guard.empty()) {
            tla += "    /\\ " + format_tla_formula(act.guard, "    ") + "\n";
        }
        tla += "    /\\ " + format_tla_formula(act.effect, "    ") + "\n";

        std::vector<std::string> unchanged_vars = act.explicit_unchanged;
        if (unchanged_vars.empty() && act.auto_unchanged) {
            const std::string cleaned_effect = strip_tla_comments_and_strings(act.effect);
            if (!contains_word(cleaned_effect, "UNCHANGED")) {
                for (const auto& v : vars) {
                    if (!is_var_primed_in_expr(cleaned_effect, v.name)) {
                        unchanged_vars.push_back(v.name);
                    }
                }
            }
        }
        if (!unchanged_vars.empty()) {
            tla += "    /\\ UNCHANGED <<" + join_comma(unchanged_vars) + ">>\n";
        }
        tla += "\n";
    }

    tla += "Next ==\n";
    for (const auto& act : actions) {
        tla += "    \\/ " + act.name + "\n";
    }
    tla += "\n";

    tla += "Spec == Init /\\ [][Next]_vars\n\n";

    for (const auto& inv : invariants) {
        tla += inv.name + " ==\n";
        tla += "    " + format_tla_formula(inv.expr, "    ") + "\n\n";
    }

    for (const auto& live : liveness) {
        tla += live.name + " ==\n";
        tla += "    " + format_tla_formula(live.expr, "    ") + "\n\n";
    }

    tla += "====\n";
    bundle.tla_source = std::move(tla);

    // 2. Emit <Name>.cfg
    std::string cfg;
    cfg += "SPECIFICATION Spec\n";
    if (!const_assignments.empty()) {
        cfg += "CONSTANTS\n";
        for (const auto& ca : const_assignments) {
            cfg += "    " + ca + "\n";
        }
    }
    cfg += "INVARIANTS\n";
    for (const auto& inv : invariants) {
        cfg += "    " + inv.name + "\n";
    }
    if (!liveness.empty()) {
        cfg += "PROPERTIES\n";
        for (const auto& live : liveness) {
            cfg += "    " + live.name + "\n";
        }
    }
    cfg += std::string("CHECK_DEADLOCK ") + (check_deadlock ? "TRUE\n" : "FALSE\n");
    bundle.cfg_source = std::move(cfg);

    // 3. Emit <Name>Trace.tla (Loop A Specular Trace Validation)
    std::string trace_tla;
    trace_tla += "---- MODULE " + module_name + "Trace ----\n";
    trace_tla += "EXTENDS " + module_name + ", " + module_name + "TraceData, Naturals, Sequences\n\n";
    trace_tla += "VARIABLE specularPc\n\n";
    trace_tla += "TraceInit ==\n";
    trace_tla += "    /\\ specularPc = 0\n";
    trace_tla += "    /\\ Init\n\n";
    trace_tla += "TraceStepMatches(specularStep) ==\n";
    trace_tla += "    /\\ (\n";
    for (const auto& act : actions) {
        trace_tla += "        \\/ (specularStep.action = \"" + act.name + "\" /\\ " + act.name + ")\n";
    }
    trace_tla += "       )\n";
    for (const auto& v : vars) {
        trace_tla += "    /\\ " + v.name + "' = specularStep.state." + v.name + "\n";
    }
    trace_tla += "\n";
    trace_tla += "TraceNext ==\n";
    trace_tla += "    \\/ /\\ specularPc < Len(Trace)\n";
    trace_tla += "       /\\ specularPc' = specularPc + 1\n";
    trace_tla += "       /\\ TraceStepMatches(Trace[specularPc + 1])\n";
    trace_tla += "    \\/ /\\ specularPc = Len(Trace)\n";
    trace_tla += "       /\\ UNCHANGED <<specularPc, vars>>\n\n";
    trace_tla += "TraceSpec == TraceInit /\\ [][TraceNext]_<<specularPc, vars>>\n\n";
    trace_tla += "====\n";
    bundle.trace_tla_source = std::move(trace_tla);

    // 4. Emit <Name>Trace.cfg
    std::string trace_cfg;
    trace_cfg += "SPECIFICATION TraceSpec\n";
    if (!const_assignments.empty()) {
        trace_cfg += "CONSTANTS\n";
        for (const auto& ca : const_assignments) {
            trace_cfg += "    " + ca + "\n";
        }
    }
    trace_cfg += "INVARIANTS\n";
    for (const auto& inv : invariants) {
        trace_cfg += "    " + inv.name + "\n";
    }
    trace_cfg += "CHECK_DEADLOCK TRUE\n";
    bundle.trace_cfg_source = std::move(trace_cfg);

    return Result<EmittedTlaBundle>::success(std::move(bundle));
}

Result<CounterexampleTrace> parse_tlc_counterexample(std::string_view tlc_stdout) {
    CounterexampleTrace trace;
    bool in_state = false;

    size_t pos = 0;
    while (pos <= tlc_stdout.size()) {
        const size_t nl = tlc_stdout.find('\n', pos);
        std::string_view raw_line = (nl == std::string_view::npos)
                                        ? tlc_stdout.substr(pos)
                                        : tlc_stdout.substr(pos, nl - pos);
        if (!raw_line.empty() && raw_line.back() == '\r') {
            raw_line.remove_suffix(1);
        }
        const std::string_view line = trim_sv(raw_line);

        if (starts_with(line, "Error: Invariant ")) {
            in_state = false;
            std::string_view rest = line.substr(std::string_view("Error: Invariant ").size());
            const size_t suffix = rest.find(" is violated");
            if (suffix != std::string_view::npos) {
                trace.violated_invariant = trim_str(rest.substr(0, suffix));
            }
        } else if (starts_with(line, "Error: Action property ")) {
            in_state = false;
            std::string_view rest = line.substr(std::string_view("Error: Action property ").size());
            const size_t suffix = rest.find(" is violated");
            if (suffix != std::string_view::npos) {
                trace.violated_invariant = trim_str(rest.substr(0, suffix));
            }
        } else if (starts_with(line, "Error: Deadlock reached")) {
            in_state = false;
            if (trace.violated_invariant.empty()) {
                trace.violated_invariant = "Deadlock";
            }
        } else if (starts_with(line, "Error: Temporal properties were violated")) {
            in_state = false;
            if (trace.violated_invariant.empty()) {
                trace.violated_invariant = "TemporalProperty";
            }
        } else if (starts_with(line, "Error: The following behavior constitutes a counter-example:")) {
            in_state = false;
            if (trace.violated_invariant.empty()) {
                trace.violated_invariant = "TemporalProperty";
            }
        } else if (starts_with(line, "Error: The behavior up to this point is:")) {
            in_state = false;
        } else if (starts_with(line, "Back to state ")) {
            in_state = false;
            std::string_view rest = trim_sv(line.substr(std::string_view("Back to state ").size()));
            size_t num_end = 0;
            while (num_end < rest.size() && rest[num_end] >= '0' && rest[num_end] <= '9') {
                ++num_end;
            }
            uint32_t loop_num = 0;
            if (num_end > 0 && parse_u32_decimal(rest.substr(0, num_end), loop_num)) {
                trace.loop_back_state = loop_num;
            }
        } else if (line == "Stuttering") {
            in_state = false;
        } else if (starts_with(line, "State ")) {
            const size_t colon = line.find(':');
            if (colon != std::string_view::npos) {
                uint32_t snum = 0;
                const std::string_view num_sv = trim_sv(line.substr(6, colon - 6));
                if (parse_u32_decimal(num_sv, snum)) {
                    TraceStateStep step;
                    step.state_num = snum;
                    std::string_view desc = trim_sv(line.substr(colon + 1));
                    const size_t lt = desc.find('<');
                    const size_t gt = desc.rfind('>');
                    if (lt != std::string_view::npos && gt != std::string_view::npos && gt > lt) {
                        step.action_name = extract_action_name_from_state_header(desc.substr(lt + 1, gt - lt - 1));
                    } else {
                        step.action_name = std::string(desc);
                    }
                    trace.steps.push_back(std::move(step));
                    in_state = true;
                }
            }
        } else if (in_state) {
            if (line.empty()) {
                in_state = false;
            } else if (is_tlc_summary_line(line)) {
                in_state = false;
            } else if (!trace.steps.empty()) {
                std::string_view assign = line;
                const bool has_conj = starts_with(assign, "/\\");
                if (has_conj) {
                    assign = trim_sv(assign.substr(2));
                }
                const bool allow_assign = has_conj || trace.steps.back().vars.empty();
                bool parsed_var = false;
                if (allow_assign) {
                    const size_t eq = assign.find('=');
                    if (eq != std::string_view::npos) {
                        const std::string_view lhs = trim_sv(assign.substr(0, eq));
                        const std::string_view rhs = trim_sv(assign.substr(eq + 1));
                        if (!lhs.empty() && is_tla_var_start(lhs.front()) &&
                            std::all_of(lhs.begin(), lhs.end(), is_ident_char)) {
                            trace.steps.back().vars.emplace_back(std::string(lhs), std::string(rhs));
                            parsed_var = true;
                        }
                    }
                }
                if (!parsed_var && !trace.steps.back().vars.empty()) {
                    // Multi-line continuation of previous variable value.
                    trace.steps.back().vars.back().second += " ";
                    trace.steps.back().vars.back().second.append(line.data(), line.size());
                }
            }
        }

        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }

    if (trace.steps.empty()) {
        return Result<CounterexampleTrace>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "No TLC counterexample states found in TLC output"));
    }

    return Result<CounterexampleTrace>::success(std::move(trace));
}

Result<std::string> emit_telos_replay_module(const CounterexampleTrace& ce,
                                             const TelosReplayBinding& binding) {
    const std::string mod_name = trim_str(binding.module_name);
    if (mod_name.empty()) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "TelosReplayBinding::module_name must be non-empty"));
    }
    if (has_quote_or_newline(mod_name) || mod_name.find('\\') != std::string::npos) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "TelosReplayBinding::module_name must not contain quotes, backslashes, or newlines"));
    }
    if (has_quote_or_newline(ce.violated_invariant)) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "CounterexampleTrace::violated_invariant must not contain quotes or newlines"));
    }
    if (ce.steps.empty()) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "CounterexampleTrace has no steps to lower into Telos replay module"));
    }
    for (const auto& st : ce.steps) {
        if (has_newline(st.action_name)) {
            return Result<std::string>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "CounterexampleTrace step action_name must not contain newlines"));
        }
    }

    std::unordered_map<std::string, std::string> rule_map;
    rule_map.reserve(binding.action_rules.size());
    for (const auto& rule : binding.action_rules) {
        rule_map[rule.action_name] = rule.telos_expr_template;
    }

    const std::string effects = trim_sv(binding.effects).empty() ? "pure" : trim_str(binding.effects);
    if (has_quote_or_newline(effects) ||
        effects.find('(') != std::string::npos ||
        effects.find(')') != std::string::npos) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "TelosReplayBinding::effects must not contain quotes, newlines, or parentheses"));
    }

    const std::string imp = trim_str(binding.target_module_import);
    std::string rendered_import;
    if (!imp.empty()) {
        if (starts_with(imp, "(import ")) {
            if (has_newline(imp)) {
                return Result<std::string>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "TelosReplayBinding::target_module_import must not contain newlines"));
            }
            rendered_import = "  " + imp + "\n\n";
        } else {
            if (has_quote_or_newline(imp) || imp.find('\\') != std::string::npos) {
                return Result<std::string>::failure(make_error(
                    ErrorCode::DomainValidationFailed,
                    "TelosReplayBinding::target_module_import must not contain quotes, backslashes, or newlines"));
            }
            const size_t colon = imp.find(':');
            if (colon != std::string::npos) {
                const std::string m = trim_str(std::string_view(imp).substr(0, colon));
                const std::string a = trim_str(std::string_view(imp).substr(colon + 1));
                if (m.empty() || a.empty()) {
                    return Result<std::string>::failure(make_error(
                        ErrorCode::DomainValidationFailed,
                        "TelosReplayBinding::target_module_import 'module:alias' must have non-empty module and alias"));
                }
                rendered_import = "  (import \"" + m + "\" (as \"" + a + "\"))\n\n";
            } else {
                rendered_import = "  (import \"" + imp + "\" (as \"" + imp + "\"))\n\n";
            }
        }
    }

    std::string out;
    out += "(module \"" + mod_name + "\"\n";
    out += "  (ir_version 7)\n\n";
    out += "  ; Specular TLC counterexample replay module\n";
    if (!ce.violated_invariant.empty()) {
        out += "  ; Violated invariant: " + ce.violated_invariant + "\n";
    }
    out += "  ; States: " + std::to_string(ce.steps.size()) + "\n";
    out += rendered_import;

    out += "  (fn \"fn:replay_counterexample\"\n";
    out += "    (name \"replay_counterexample\")\n";
    out += "    (export_c false)\n";
    out += "    (vis private)\n";
    out += "    (params)\n";
    out += "    (ret i32)\n";
    out += "    (effects " + effects + ")\n";
    out += "    (body\n";

    // State 0 (Initial state)
    const TraceStateStep& init_step = ce.steps[0];
    if (!trim_sv(binding.state_init_telos).empty()) {
        out += "      ; State " + std::to_string(init_step.state_num) + ": " + init_step.action_name + "\n";
        const std::string rendered_init =
            substitute_placeholders(binding.state_init_telos, init_step, nullptr, ce.violated_invariant);
        out += indent_multiline(rendered_init, "      ");
    }

    auto init_rule = rule_map.find(init_step.action_name);
    if (init_rule != rule_map.end()) {
        const std::string rendered =
            substitute_placeholders(init_rule->second, init_step, nullptr, ce.violated_invariant);
        out += indent_multiline(rendered, "      ");
    }

    if (ce.steps.size() == 1 && !trim_sv(binding.invariant_check_telos).empty()) {
        const std::string rendered_inv =
            substitute_placeholders(binding.invariant_check_telos, init_step, nullptr, ce.violated_invariant);
        out += indent_multiline(rendered_inv, "      ");
    }

    // Subsequent transition steps
    for (size_t i = 1; i < ce.steps.size(); ++i) {
        const TraceStateStep& step = ce.steps[i];
        const TraceStateStep& prev = ce.steps[i - 1];
        if (step.action_name == "Stuttering") {
            out += "      ; State " + std::to_string(step.state_num) + ": Stuttering\n";
            continue;
        }
        auto it = rule_map.find(step.action_name);
        if (it == rule_map.end()) {
            return Result<std::string>::failure(make_error(
                ErrorCode::DomainValidationFailed,
                "Missing TelosReplayActionRule for TLC counterexample action '" + step.action_name +
                    "' at State " + std::to_string(step.state_num)));
        }
        out += "      ; State " + std::to_string(step.state_num) + ": " + step.action_name + "\n";
        const std::string rendered_action =
            substitute_placeholders(it->second, step, &prev, ce.violated_invariant);
        out += indent_multiline(rendered_action, "      ");

        if (!trim_sv(binding.invariant_check_telos).empty()) {
            const std::string rendered_inv =
                substitute_placeholders(binding.invariant_check_telos, step, &prev, ce.violated_invariant);
            out += indent_multiline(rendered_inv, "      ");
        }
    }

    out += "      (ret (i32 0))))\n\n";
    out += "  (test \"test:replay_counterexample\"\n";
    out += "    (target \"fn:replay_counterexample\")\n";
    out += "    (args)\n";
    out += "    (expect (i32 0)))\n";
    out += ")\n";

    if (out.find("{{") != std::string::npos || out.find("}}") != std::string::npos) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Unresolved placeholder '{{...}}' remained in generated Telos replay module"));
    }

    if (!has_balanced_sexpr_parens(out)) {
        return Result<std::string>::failure(make_error(
            ErrorCode::DomainValidationFailed,
            "Generated Telos replay module has unbalanced S-expression parentheses"));
    }

    return Result<std::string>::success(std::move(out));
}

}  // namespace dendron::modelcheck
