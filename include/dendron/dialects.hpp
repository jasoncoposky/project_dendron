#pragma once

#include "dendron/schema.hpp"

namespace dendron {

class ExecutionEngine;

void register_core_literal(SchemaRegistry& reg);
void register_core_logic(SchemaRegistry& reg);
void register_core_cmp(SchemaRegistry& reg);
void register_core_arith(SchemaRegistry& reg);
void register_core_control(SchemaRegistry& reg);
void register_all_core_dialects(SchemaRegistry& reg);

void register_core_handlers(ExecutionEngine& engine, const Schema& schema);

}  // namespace dendron
