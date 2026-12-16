#pragma once

#include "dendron/ast.hpp"
#include "dendron/schema.hpp"
#include "dendron/types.hpp"
#include "dendron/validator.hpp"

#include "buffer.hpp"

#include <string>
#include <string_view>

namespace dendron {

struct DecodeOptions {
    bool verify_fingerprint = false;
    bool validate_on_decode = true;
    bool record_spans = true;
    ValidationLimits limits{};
};

Result<AstModule> decode_lite3(const lite3cpp::Buffer& buf,
                               const Schema& schema,
                               DecodeOptions opts = {});

Result<void> encode_lite3(const AstModule& mod,
                          const Schema& schema,
                          lite3cpp::Buffer& out);

Result<AstModule> decode_json(std::string_view json,
                              const Schema& schema,
                              DecodeOptions opts = {});

Result<std::string> encode_json(const AstModule& mod, const Schema& schema);

Result<void> export_schema_lite3(const Schema& schema, lite3cpp::Buffer& out);

Result<std::string> export_schema_json(const Schema& schema);

}  // namespace dendron
