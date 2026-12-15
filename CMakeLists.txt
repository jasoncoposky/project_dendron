cmake_minimum_required(VERSION 3.20)
project(project_dendron LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

enable_testing()

add_library(dendron_core STATIC
    src/core/value.cpp
    src/core/ast.cpp
    src/core/schema.cpp
    src/core/validator.cpp
)

target_include_directories(dendron_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_options(dendron_core PRIVATE
    -fno-rtti
    -fno-exceptions
    -Wall
    -Wextra
)

function(dendron_add_core_test target_name source_file)
    add_executable(${target_name} ${source_file})
    target_link_libraries(${target_name} PRIVATE dendron_core)
    target_include_directories(${target_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(${target_name} PRIVATE
        -fno-rtti
        -fno-exceptions
        -Wall
        -Wextra
    )
    add_test(NAME ${target_name} COMMAND ${target_name})
endfunction()

dendron_add_core_test(test_value_and_ir tests/test_value_and_ir.cpp)
dendron_add_core_test(test_schema tests/test_schema.cpp)
dendron_add_core_test(test_validator tests/test_validator.cpp)
