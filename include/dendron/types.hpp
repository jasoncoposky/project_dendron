#pragma once

#include <cassert>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dendron {

using NodeId = uint32_t;
inline constexpr NodeId kInvalidNode = 0xFFFFFFFFu;

using OpId = uint16_t;
inline constexpr OpId kInvalidOp = 0xFFFFu;

using TypeId = uint16_t;
using AttrKeyId = uint32_t;

inline constexpr uint16_t kInvalidSlot = 0xFFFFu;
inline constexpr uint32_t kInvalidSpan = 0xFFFFFFFFu;

inline constexpr TypeId kTypeVoid = 0;
inline constexpr TypeId kTypeAny = 1;
inline constexpr TypeId kTypeBool = 2;
inline constexpr TypeId kTypeInt64 = 3;
inline constexpr TypeId kTypeFloat64 = 4;
inline constexpr TypeId kTypeString = 5;
inline constexpr TypeId kTypeBytes = 6;
inline constexpr TypeId kTypeList = 7;
inline constexpr TypeId kTypeMap = 8;
inline constexpr TypeId kTypeStmt = 9;
inline constexpr TypeId kFirstCustomType = 64;

enum class NodeCategory : uint8_t {
    Expr = 0,
    Stmt = 1,
};

constexpr uint32_t djb2_hash(std::string_view s) noexcept {
    uint32_t h = 5381u;
    for (char ch : s) {
        h = ((h << 5) + h) + static_cast<unsigned char>(ch);
    }
    return h;
}

struct SourceSpan {
    uint32_t line = 0;
    uint32_t col = 0;
    std::string path;

    bool operator==(const SourceSpan&) const = default;
};

enum class Severity : uint8_t {
    Warning = 0,
    Error = 1,
};

enum class ErrorCode : uint16_t {
    Ok = 0,
    UnknownOp,
    InvalidNodeId,
    CycleDetected,
    DepthLimitExceeded,
    NodeLimitExceeded,
    ArityMismatch,
    CategoryMismatch,
    MissingRequiredAttr,
    UnknownAttr,
    AttrTypeMismatch,
    EnumConstraintViolation,
    TypeMismatch,
    UnboundVariable,
    DomainValidationFailed,
    SchemaFingerprintMismatch,
    WireDecodeError,
    ExecStepLimitExceeded,
    ExecLoopLimitExceeded,
    MissingHandler,
    DuplicateDefinition,
};

struct Diagnostic {
    Severity severity = Severity::Error;
    ErrorCode code = ErrorCode::Ok;
    std::string message;
    NodeId node_id = kInvalidNode;
    SourceSpan span{};
};

template <typename T>
class Result {
public:
    static Result success(T val) {
        Result r;
        r.value_.emplace(std::move(val));
        return r;
    }

    static Result failure(Diagnostic diag) {
        Result r;
        r.diagnostics_.push_back(std::move(diag));
        return r;
    }

    static Result failure(std::vector<Diagnostic> diags) {
        Result r;
        r.diagnostics_ = std::move(diags);
        return r;
    }

    bool ok() const noexcept { return value_.has_value(); }
    explicit operator bool() const noexcept { return ok(); }

    T& value() & noexcept {
        assert(value_.has_value());
        return *value_;
    }

    const T& value() const& noexcept {
        assert(value_.has_value());
        return *value_;
    }

    T&& value() && noexcept {
        assert(value_.has_value());
        return std::move(*value_);
    }

    const std::vector<Diagnostic>& diagnostics() const noexcept {
        return diagnostics_;
    }

private:
    Result() = default;

    std::optional<T> value_;
    std::vector<Diagnostic> diagnostics_;
};

template <>
class Result<void> {
public:
    static Result success() {
        Result r;
        r.ok_ = true;
        return r;
    }

    static Result failure(Diagnostic diag) {
        Result r;
        r.ok_ = false;
        r.diagnostics_.push_back(std::move(diag));
        return r;
    }

    static Result failure(std::vector<Diagnostic> diags) {
        Result r;
        r.ok_ = false;
        r.diagnostics_ = std::move(diags);
        return r;
    }

    bool ok() const noexcept { return ok_; }
    explicit operator bool() const noexcept { return ok_; }

    const std::vector<Diagnostic>& diagnostics() const noexcept {
        return diagnostics_;
    }

private:
    Result() = default;

    bool ok_ = false;
    std::vector<Diagnostic> diagnostics_;
};

}  // namespace dendron
