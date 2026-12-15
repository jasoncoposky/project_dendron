#pragma once

#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"

#include <cstdint>
#include <vector>

namespace dendron {

struct ValidationLimits {
    uint32_t max_depth = 64;
    uint32_t max_nodes = 16384;
    bool allow_unknown_attrs = false;
};

struct ValidationResult {
    std::vector<Diagnostic> diagnostics;

    bool ok() const noexcept;
};

class Validator {
public:
    static ValidationResult validate(AstModule& mod,
                                     const Schema& schema,
                                     ValidationLimits limits = {});
    static bool is_type_compatible(TypeId actual, TypeId expected) noexcept;
};

}  // namespace dendron
