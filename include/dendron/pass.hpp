#pragma once

#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/validator.hpp"

#include <memory>
#include <vector>

namespace dendron {

using TransformFn = Result<AstModule> (*)(const AstModule& mod, const Schema& schema);

ValidationResult bind_locals(AstModule& mod, const Schema& schema);
Result<AstModule> constant_fold(const AstModule& mod, const Schema& schema);
Result<AstModule> normalize_in_sets(const AstModule& mod, const Schema& schema);

class PassManager {
public:
    void add_transform(TransformFn fn);
    void enable_bind_locals(bool enable = true);
    Result<std::shared_ptr<const AstModule>> run(const AstModule& input,
                                                 const Schema& schema,
                                                 ValidationLimits limits = {}) const;

private:
    std::vector<TransformFn> transforms_;
    bool bind_locals_enabled_ = false;
};

}  // namespace dendron
