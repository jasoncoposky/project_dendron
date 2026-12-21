cmake_minimum_required(VERSION 3.20)
project(project_dendron LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DENDRON_ENABLE_LTO "Enable Link-Time Optimization (IPO/LTO) for Release builds" OFF)
option(DENDRON_ENABLE_NATIVE_ARCH "Enable -march=native for local Release builds" OFF)

if(DENDRON_ENABLE_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT _dendron_ipo_ok OUTPUT _dendron_ipo_err)
    if(_dendron_ipo_ok)
        set(CMAKE_INTERPROCEDURAL_OPTIMIZATION ON)
    else()
        message(WARNING "DENDRON_ENABLE_LTO requested but IPO not supported: ${_dendron_ipo_err}")
    endif()
endif()

if(DENDRON_ENABLE_NATIVE_ARCH AND NOT MSVC)
    add_compile_options(-march=native)
endif()

enable_testing()

add_library(dendron_core STATIC
    src/core/value.cpp
    src/core/ast.cpp
    src/core/schema.cpp
    src/core/validator.cpp
    src/core/pass.cpp
    src/core/engine.cpp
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

add_library(dendron_dialects STATIC
    src/dialects/std_dialects.cpp
    src/dialects/bytecode.cpp
)

target_link_libraries(dendron_dialects PUBLIC dendron_core)

target_compile_options(dendron_dialects PRIVATE
    -fno-rtti
    -fno-exceptions
    -Wall
    -Wextra
)

set(LITE3CPP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../lib/lite3-cpp" CACHE PATH "Path to lite3-cpp")
if(NOT TARGET lite3-cpp)
    add_subdirectory(${LITE3CPP_DIR} ${CMAKE_CURRENT_BINARY_DIR}/lite3-cpp EXCLUDE_FROM_ALL)
endif()

add_library(dendron_codec_lite3 STATIC
    src/codec_lite3/codec_lite3.cpp
)

target_link_libraries(dendron_codec_lite3 PUBLIC dendron_core lite3-cpp)

target_compile_options(dendron_codec_lite3 PRIVATE
    -fno-rtti
    -Wall
    -Wextra
)

add_library(dendron_lens_lite3 STATIC
    src/lens_lite3/lens_lite3.cpp
)

target_link_libraries(dendron_lens_lite3 PUBLIC dendron_dialects dendron_codec_lite3)

target_compile_options(dendron_lens_lite3 PRIVATE
    -fno-rtti
    -Wall
    -Wextra
)

add_library(dendron_active_lite3 STATIC
    src/active_lite3/active_lite3.cpp
    src/active_lite3/active_codec.cpp
)

target_link_libraries(dendron_active_lite3 PUBLIC dendron_lens_lite3)

target_compile_options(dendron_active_lite3 PRIVATE
    -fno-rtti
    -Wall
    -Wextra
)

add_library(dendron_synth STATIC
    src/synth/sha256.cpp
    src/synth/registry.cpp
    src/synth/json_schema.cpp
    src/synth/repair.cpp
    src/synth/bundle.cpp
    src/synth/pipeline.cpp
    src/synth/builtin_profiles.cpp
)

target_link_libraries(dendron_synth PUBLIC dendron_active_lite3)

target_compile_options(dendron_synth PRIVATE
    -fno-rtti
    -Wall
    -Wextra
)

option(DENDRON_ENABLE_Z3 "Build optional dendron_smt_z3 library when libz3 is available" ON)
if(DENDRON_ENABLE_Z3)
    find_path(DENDRON_Z3_INCLUDE_DIR NAMES z3++.h HINTS ${Z3_INCLUDE_DIR} /usr/include /usr/local/include)
    find_library(DENDRON_Z3_LIBRARY NAMES z3 HINTS ${Z3_LIB})
    if(DENDRON_Z3_INCLUDE_DIR AND DENDRON_Z3_LIBRARY)
        add_library(dendron_smt_z3 STATIC
            src/smt_z3/smt_z3.cpp
        )
        target_include_directories(dendron_smt_z3 PUBLIC
            ${DENDRON_Z3_INCLUDE_DIR}
        )
        target_link_libraries(dendron_smt_z3 PUBLIC
            dendron_dialects
            ${DENDRON_Z3_LIBRARY}
        )
        target_compile_options(dendron_smt_z3 PRIVATE
            -fno-rtti
            -Wall
            -Wextra
        )
    endif()
endif()

if(TARGET dendron_smt_z3)
    add_library(dendron_active_z3 STATIC
        src/active_lite3/active_z3.cpp
    )
    target_link_libraries(dendron_active_z3 PUBLIC
        dendron_active_lite3
        dendron_smt_z3
    )
    target_compile_options(dendron_active_z3 PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
endif()

if(TARGET dendron_active_z3)
    add_library(dendron_synth_z3 STATIC
        src/synth/synth_z3.cpp
    )
    target_link_libraries(dendron_synth_z3 PUBLIC
        dendron_synth
        dendron_active_z3
    )
    target_compile_options(dendron_synth_z3 PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
endif()

set(_dendron_is_top_level OFF)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(_dendron_is_top_level ON)
endif()
option(DENDRON_BUILD_TESTS "Build project_dendron tests, demos, and benchmarks" ${_dendron_is_top_level})
option(DENDRON_BUILD_CLI "Build dendron-synth CLI/MCP tool" ${_dendron_is_top_level})

if(DENDRON_BUILD_CLI)
    add_executable(dendron-synth src/synth/cli_main.cpp)
    target_link_libraries(dendron-synth PRIVATE dendron_synth)
    if(TARGET dendron_synth_z3)
        target_link_libraries(dendron-synth PRIVATE dendron_synth_z3)
        target_compile_definitions(dendron-synth PRIVATE DENDRON_SYNTH_HAS_Z3=1)
    endif()
    target_compile_options(dendron-synth PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
endif()

if(DENDRON_BUILD_TESTS)
    enable_testing()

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

    function(dendron_add_dialect_test target_name source_file)
        add_executable(${target_name} ${source_file})
        target_link_libraries(${target_name} PRIVATE dendron_dialects)
        target_include_directories(${target_name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_options(${target_name} PRIVATE
            -fno-rtti
            -fno-exceptions
            -Wall
            -Wextra
        )
        add_test(NAME ${target_name} COMMAND ${target_name})
    endfunction()

    dendron_add_dialect_test(test_passes tests/test_passes.cpp)
    dendron_add_dialect_test(test_engine tests/test_engine.cpp)
    dendron_add_dialect_test(test_zero_alloc tests/test_zero_alloc.cpp)
    dendron_add_dialect_test(test_bytecode tests/test_bytecode.cpp)

    add_executable(test_codec_lite3 tests/test_codec_lite3.cpp)
    target_link_libraries(test_codec_lite3 PRIVATE dendron_codec_lite3 dendron_dialects)
    target_include_directories(test_codec_lite3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_codec_lite3 PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_codec_lite3 COMMAND test_codec_lite3)

    add_executable(test_lens_lite3 tests/test_lens_lite3.cpp)
    target_link_libraries(test_lens_lite3 PRIVATE dendron_lens_lite3)
    target_include_directories(test_lens_lite3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_lens_lite3 PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_lens_lite3 COMMAND test_lens_lite3)

    add_executable(test_active_lite3 tests/test_active_lite3.cpp)
    target_link_libraries(test_active_lite3 PRIVATE dendron_active_lite3)
    target_include_directories(test_active_lite3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_active_lite3 PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_active_lite3 COMMAND test_active_lite3)

    add_executable(test_synth tests/test_synth.cpp)
    target_link_libraries(test_synth PRIVATE dendron_synth)
    target_include_directories(test_synth PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_synth PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_synth COMMAND test_synth)

    if(TARGET dendron_smt_z3)
        add_executable(test_smt_z3 tests/test_smt_z3.cpp)
        target_link_libraries(test_smt_z3 PRIVATE dendron_smt_z3)
        target_include_directories(test_smt_z3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_options(test_smt_z3 PRIVATE
            -fno-rtti
            -Wall
            -Wextra
        )
        add_test(NAME test_smt_z3 COMMAND test_smt_z3)

        add_executable(test_active_z3 tests/test_active_z3.cpp)
        target_link_libraries(test_active_z3 PRIVATE dendron_active_z3)
        target_include_directories(test_active_z3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_options(test_active_z3 PRIVATE
            -fno-rtti
            -Wall
            -Wextra
        )
        add_test(NAME test_active_z3 COMMAND test_active_z3)
    endif()

    if(TARGET dendron_synth_z3)
        add_executable(test_synth_z3 tests/test_synth_z3.cpp)
        target_link_libraries(test_synth_z3 PRIVATE dendron_synth_z3)
        target_include_directories(test_synth_z3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_options(test_synth_z3 PRIVATE
            -fno-rtti
            -Wall
            -Wextra
        )
        add_test(NAME test_synth_z3 COMMAND test_synth_z3)
    endif()

    if(TARGET dendron-synth)
        add_executable(test_synth_cli tests/test_synth_cli.cpp)
        add_dependencies(test_synth_cli dendron-synth)
        target_link_libraries(test_synth_cli PRIVATE dendron_synth)
        target_include_directories(test_synth_cli PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_definitions(test_synth_cli PRIVATE DENDRON_SYNTH_BIN="$<TARGET_FILE:dendron-synth>")
        target_compile_options(test_synth_cli PRIVATE
            -fno-rtti
            -Wall
            -Wextra
        )
        add_test(NAME test_synth_cli COMMAND test_synth_cli)
    endif()

    add_executable(pep_policy_demo examples/pep_policy_demo.cpp)
    target_link_libraries(pep_policy_demo PRIVATE dendron_dialects dendron_codec_lite3)
    target_compile_options(pep_policy_demo PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME pep_policy_demo COMMAND pep_policy_demo)

    add_executable(genquery_demo examples/genquery_demo.cpp)
    target_link_libraries(genquery_demo PRIVATE dendron_dialects)
    target_compile_options(genquery_demo PRIVATE
        -fno-rtti
        -fno-exceptions
        -Wall
        -Wextra
    )
    add_test(NAME genquery_demo COMMAND genquery_demo)

    add_executable(smt_lowering_demo examples/smt_lowering_demo.cpp)
    target_link_libraries(smt_lowering_demo PRIVATE dendron_dialects)
    target_compile_options(smt_lowering_demo PRIVATE
        -fno-rtti
        -fno-exceptions
        -Wall
        -Wextra
    )
    add_test(NAME smt_lowering_demo COMMAND smt_lowering_demo)

    add_executable(bench_dendron benchmarks/bench_dendron.cpp)
    target_link_libraries(bench_dendron PRIVATE dendron_dialects dendron_codec_lite3 dendron_lens_lite3)
    target_compile_options(bench_dendron PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
endif()
