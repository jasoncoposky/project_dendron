cmake_minimum_required(VERSION 3.20)
project(project_dendron LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(DENDRON_ENABLE_LTO "Enable Link-Time Optimization (IPO/LTO) for Release builds" OFF)
option(DENDRON_ENABLE_NATIVE_ARCH "Enable -march=native for local Release builds" OFF)

# Bootstrap-safe Telos toggle: auto-OFF whenever an embedding parent (project_telos,
# project_insight) forced LITE3CPP_USE_TELOS=OFF to avoid circular compiler dependencies.
set(_dendron_default_use_telos "AUTO")
if(DEFINED LITE3CPP_USE_TELOS AND NOT "${LITE3CPP_USE_TELOS}" STREQUAL "")
    string(TOUPPER "${LITE3CPP_USE_TELOS}" _dendron_l3_mode)
    if(_dendron_l3_mode STREQUAL "OFF" OR _dendron_l3_mode STREQUAL "FALSE" OR _dendron_l3_mode STREQUAL "0" OR _dendron_l3_mode STREQUAL "NO")
        set(_dendron_default_use_telos "OFF")
    endif()
endif()
set(DENDRON_USE_TELOS "${_dendron_default_use_telos}" CACHE STRING
    "Link Z3-verified Telos workspace core (ON|AUTO|OFF)")
set_property(CACHE DENDRON_USE_TELOS PROPERTY STRINGS ON AUTO OFF)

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

# Resolve Z3-verified Telos workspace core (project_dendron/telos)
string(TOUPPER "${DENDRON_USE_TELOS}" _dendron_telos_mode)
set(_dendron_enable_telos FALSE)
set(_dendron_telos_integration "")

if(_dendron_telos_mode STREQUAL "OFF" OR _dendron_telos_mode STREQUAL "FALSE" OR _dendron_telos_mode STREQUAL "0" OR _dendron_telos_mode STREQUAL "NO")
    set(_dendron_enable_telos FALSE)
elseif(_dendron_telos_mode STREQUAL "ON" OR _dendron_telos_mode STREQUAL "TRUE" OR _dendron_telos_mode STREQUAL "1" OR _dendron_telos_mode STREQUAL "YES" OR _dendron_telos_mode STREQUAL "AUTO")
    if(DEFINED ENV{TELOS_ROOT} AND NOT "$ENV{TELOS_ROOT}" STREQUAL "")
        set(_dendron_default_telos_root "$ENV{TELOS_ROOT}")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../project_telos/cmake/TelosMacros.cmake")
        set(_dendron_default_telos_root "${CMAKE_CURRENT_SOURCE_DIR}/../project_telos")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../project_telos/cmake/TelosMacros.cmake")
        set(_dendron_default_telos_root "${CMAKE_CURRENT_SOURCE_DIR}/../../project_telos")
    else()
        set(_dendron_default_telos_root "")
    endif()
    set(TELOS_ROOT "${_dendron_default_telos_root}" CACHE PATH
        "Optional path to project_telos repository containing cmake/TelosMacros.cmake")

    set(_dendron_macros "${TELOS_ROOT}/cmake/TelosMacros.cmake")
    set(_dendron_bin_found FALSE)
    if(DEFINED TELOS_BIN AND EXISTS "${TELOS_BIN}" AND NOT IS_DIRECTORY "${TELOS_BIN}")
        set(_dendron_bin_found TRUE)
    elseif(NOT "${TELOS_ROOT}" STREQUAL "" AND EXISTS "${TELOS_ROOT}/build/telos" AND NOT IS_DIRECTORY "${TELOS_ROOT}/build/telos")
        set(_dendron_bin_found TRUE)
    else()
        find_program(_dendron_telos_in_path NAMES telos HINTS "$ENV{HOME}/.local/bin")
        if(_dendron_telos_in_path)
            set(_dendron_bin_found TRUE)
        endif()
        unset(_dendron_telos_in_path CACHE)
    endif()

    if(NOT "${TELOS_ROOT}" STREQUAL "" AND EXISTS "${_dendron_macros}" AND _dendron_bin_found)
        set(_dendron_enable_telos TRUE)
        set(_dendron_telos_integration "MACROS")
        message(STATUS "dendron: enabling Z3-verified Telos core via TelosMacros (${TELOS_ROOT})")
    else()
        find_package(Telos QUIET HINTS "$ENV{HOME}/.local/lib/cmake/Telos" "/usr/local/lib/cmake/Telos")
        if(Telos_FOUND)
            set(_dendron_enable_telos TRUE)
            set(_dendron_telos_integration "PACKAGE")
            message(STATUS "dendron: enabling Z3-verified Telos core via installed Telos package")
        elseif(_dendron_telos_mode STREQUAL "AUTO")
            set(_dendron_enable_telos FALSE)
            message(STATUS "dendron: DENDRON_USE_TELOS=AUTO could not find Telos toolchain; using C++20 fallback")
        else()
            message(FATAL_ERROR
                "DENDRON_USE_TELOS=ON requires the Telos toolchain (TelosConfig.cmake or TELOS_ROOT/cmake/TelosMacros.cmake + telos binary). "
                "Install Telos, set -DTELOS_ROOT=<path_to_project_telos>, or build the C++ fallback with -DDENDRON_USE_TELOS=OFF.")
        endif()
    endif()
else()
    message(FATAL_ERROR "Invalid DENDRON_USE_TELOS='${DENDRON_USE_TELOS}'; expected ON, AUTO, or OFF.")
endif()

if(_dendron_enable_telos)
    if(_dendron_telos_integration STREQUAL "MACROS")
        include("${_dendron_macros}")
        telos_add_library(dendron_telos
            WORKSPACE "${CMAKE_CURRENT_SOURCE_DIR}/telos"
            OPT O3
            LTO
        )
    else()
        telos_add_workspace_library(dendron_telos
            WORKSPACE "${CMAKE_CURRENT_SOURCE_DIR}/telos"
            OPT_LEVEL 3
        )
    endif()
    target_link_libraries(dendron_core PUBLIC dendron_telos)
    target_compile_definitions(dendron_core PUBLIC DENDRON_USE_TELOS=1)
endif()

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

add_library(dendron_modelcheck STATIC
    src/modelcheck/modelcheck_tla.cpp
)

target_link_libraries(dendron_modelcheck PUBLIC dendron_dialects)

target_compile_options(dendron_modelcheck PRIVATE
    -fno-rtti
    -fno-exceptions
    -Wall
    -Wextra
)

option(DENDRON_BUILD_NATIVE "Build dendron_native (Telos/LLVM .so AST lowering + dlopen runtime)" ${UNIX})
if(DENDRON_BUILD_NATIVE)
    find_package(Threads REQUIRED)
    add_library(dendron_native STATIC
        src/native/telos_lowerer.cpp
        src/native/native_runtime.cpp
        src/native/native_compiler.cpp
    )
    target_link_libraries(dendron_native PUBLIC dendron_dialects PRIVATE ${CMAKE_DL_LIBS} Threads::Threads)
    if(DEFINED TELOS_ROOT AND NOT "${TELOS_ROOT}" STREQUAL "")
        target_compile_definitions(dendron_native PRIVATE
            DENDRON_DEFAULT_TELOS_BIN="${TELOS_ROOT}/build/telos"
        )
    endif()
    target_compile_options(dendron_native PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../project_morphe/CMakeLists.txt")
    set(_dendron_default_lite3cpp_dir "${CMAKE_CURRENT_SOURCE_DIR}/../project_morphe")
else()
    set(_dendron_default_lite3cpp_dir "${CMAKE_CURRENT_SOURCE_DIR}/../lib/lite3-cpp")
endif()
set(LITE3CPP_DIR "${_dendron_default_lite3cpp_dir}" CACHE PATH "Path to project_morphe (or legacy lite3-cpp)")
if(NOT TARGET lite3-cpp)
    add_subdirectory(${LITE3CPP_DIR} ${CMAKE_CURRENT_BINARY_DIR}/lite3-cpp EXCLUDE_FROM_ALL)
endif()

find_package(OpenSSL REQUIRED)

add_library(dendron_proofcert STATIC
    src/proofcert/proofcert.cpp
    src/proofcert/capability.cpp
)

target_include_directories(dendron_proofcert PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(dendron_proofcert
    PUBLIC
        morphe
    PRIVATE
        OpenSSL::Crypto
        ${CMAKE_DL_LIBS}
)

if(TARGET dendron_telos)
    target_link_libraries(dendron_proofcert PUBLIC dendron_telos)
    target_compile_definitions(dendron_proofcert PUBLIC DENDRON_USE_TELOS=1)
endif()

target_compile_options(dendron_proofcert PRIVATE
    -fno-rtti
    -Wall
    -Wextra
)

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
if(TARGET dendron_native)
    target_link_libraries(dendron_lens_lite3 PUBLIC dendron_native)
    target_compile_definitions(dendron_lens_lite3 PUBLIC DENDRON_LENS_HAS_NATIVE=1)
endif()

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
option(DENDRON_BUILD_CLI "Build dendron-synth and dendron-proofcert CLI tools" ${_dendron_is_top_level})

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

    add_executable(dendron-proofcert src/proofcert/cli_main.cpp)
    target_link_libraries(dendron-proofcert PRIVATE dendron_proofcert OpenSSL::Crypto)
    target_compile_definitions(dendron-proofcert PRIVATE
        DENDRON_DEFAULT_DUAL_SOLVER_SCRIPT="${CMAKE_CURRENT_SOURCE_DIR}/tools/specular/dual_solver_check.py"
        DENDRON_DEFAULT_CVC5_BIN="${CMAKE_CURRENT_SOURCE_DIR}/tools/specular/cache/cvc5"
    )
    if(DEFINED TELOS_BIN AND EXISTS "${TELOS_BIN}")
        target_compile_definitions(dendron-proofcert PRIVATE
            DENDRON_DEFAULT_TELOS_BIN="${TELOS_BIN}"
        )
    elseif(DEFINED TELOS_ROOT AND NOT "${TELOS_ROOT}" STREQUAL "")
        target_compile_definitions(dendron-proofcert PRIVATE
            DENDRON_DEFAULT_TELOS_BIN="${TELOS_ROOT}/build/telos"
        )
    endif()
    target_compile_options(dendron-proofcert PRIVATE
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

    find_package(Threads REQUIRED)
    add_executable(test_modelcheck_tla tests/test_modelcheck_tla.cpp)
    target_link_libraries(test_modelcheck_tla PRIVATE dendron_modelcheck Threads::Threads)
    target_include_directories(test_modelcheck_tla PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    set(_dendron_modelcheck_telos_bin "")
    if(DEFINED TELOS_BIN AND EXISTS "${TELOS_BIN}")
        set(_dendron_modelcheck_telos_bin "${TELOS_BIN}")
    elseif(DEFINED TELOS_ROOT AND NOT "${TELOS_ROOT}" STREQUAL "" AND EXISTS "${TELOS_ROOT}/build/telos")
        set(_dendron_modelcheck_telos_bin "${TELOS_ROOT}/build/telos")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../project_telos/build/telos")
        set(_dendron_modelcheck_telos_bin "${CMAKE_CURRENT_SOURCE_DIR}/../project_telos/build/telos")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../project_telos/build/telos")
        set(_dendron_modelcheck_telos_bin "${CMAKE_CURRENT_SOURCE_DIR}/../../project_telos/build/telos")
    else()
        find_program(_dendron_mc_telos_prog NAMES telos HINTS "$ENV{HOME}/.local/bin")
        if(_dendron_mc_telos_prog)
            set(_dendron_modelcheck_telos_bin "${_dendron_mc_telos_prog}")
        endif()
        unset(_dendron_mc_telos_prog CACHE)
    endif()
    target_compile_definitions(test_modelcheck_tla PRIVATE
        DENDRON_SPECULAR_RUNNER="${CMAKE_CURRENT_SOURCE_DIR}/tools/specular/specular_run.py"
        DENDRON_TLA2TOOLS_JAR="${CMAKE_CURRENT_SOURCE_DIR}/tools/specular/cache/tla2tools.jar"
        DENDRON_TELOS_BIN="${_dendron_modelcheck_telos_bin}"
    )
    target_compile_options(test_modelcheck_tla PRIVATE
        -fno-rtti
        -fno-exceptions
        -Wall
        -Wextra
    )
    add_test(NAME test_modelcheck_tla COMMAND test_modelcheck_tla)

    find_program(_dendron_python3 NAMES python3)
    if(_dendron_python3)
        add_test(NAME test_verify_stack_cli
            COMMAND "${_dendron_python3}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_verify_stack_cli.py"
                    "${_dendron_modelcheck_telos_bin}")
        set_tests_properties(test_verify_stack_cli PROPERTIES
            SKIP_RETURN_CODE 77
            RESOURCE_LOCK dendron_telos_ws)
        add_test(NAME test_dual_solver_cvc5
            COMMAND "${_dendron_python3}"
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_dual_solver_cvc5.py"
                    "${_dendron_modelcheck_telos_bin}")
        set_tests_properties(test_dual_solver_cvc5 PROPERTIES
            SKIP_RETURN_CODE 77
            RESOURCE_LOCK dendron_telos_ws)
        if(TARGET dendron-proofcert)
            set(_dendron_proofcert_archive "")
            if(TARGET dendron_telos)
                set(_dendron_proofcert_archive "$<TARGET_FILE:dendron_telos>")
            endif()
            add_test(NAME test_proofcert_cli
                COMMAND "${_dendron_python3}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_proofcert_cli.py"
                        "$<TARGET_FILE:dendron-proofcert>"
                        "${_dendron_modelcheck_telos_bin}"
                        "${_dendron_proofcert_archive}"
                        "${CMAKE_CURRENT_BINARY_DIR}"
                        "$<TARGET_FILE:morphe>")
            set_tests_properties(test_proofcert_cli PROPERTIES
                SKIP_RETURN_CODE 77
                RESOURCE_LOCK dendron_telos_ws)
        endif()
    else()
        add_test(NAME test_verify_stack_cli
            COMMAND sh -c "echo 'SKIP: python3 not found'; exit 77")
        set_tests_properties(test_verify_stack_cli PROPERTIES SKIP_RETURN_CODE 77)
        add_test(NAME test_dual_solver_cvc5
            COMMAND sh -c "echo 'SKIP: python3 not found'; exit 77")
        set_tests_properties(test_dual_solver_cvc5 PROPERTIES SKIP_RETURN_CODE 77)
        if(TARGET dendron-proofcert)
            add_test(NAME test_proofcert_cli
                COMMAND sh -c "echo 'SKIP: python3 not found'; exit 77")
            set_tests_properties(test_proofcert_cli PROPERTIES SKIP_RETURN_CODE 77)
        endif()
    endif()

    if(TARGET dendron_native)
        add_executable(test_native_lowering tests/test_native_lowering.cpp)
        target_link_libraries(test_native_lowering PRIVATE dendron_native)
        target_include_directories(test_native_lowering PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
        target_compile_options(test_native_lowering PRIVATE
            -fno-rtti
            -Wall
            -Wextra
        )
        add_test(NAME test_native_lowering COMMAND test_native_lowering)
    endif()

    add_executable(test_codec_lite3 tests/test_codec_lite3.cpp)
    target_link_libraries(test_codec_lite3 PRIVATE dendron_codec_lite3 dendron_dialects)
    target_include_directories(test_codec_lite3 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_codec_lite3 PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_codec_lite3 COMMAND test_codec_lite3)

    add_library(dendron_test_dummy_plugin SHARED
        tests/dummy_proofcert_plugin.cpp
    )
    target_compile_options(dendron_test_dummy_plugin PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )

    add_executable(test_proofcert_and_cap tests/test_proofcert_and_cap.cpp)
    add_dependencies(test_proofcert_and_cap dendron_test_dummy_plugin)
    target_link_libraries(test_proofcert_and_cap PRIVATE dendron_proofcert ${CMAKE_DL_LIBS})
    target_include_directories(test_proofcert_and_cap PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    if(TARGET dendron_telos)
        target_compile_definitions(test_proofcert_and_cap PRIVATE
            DENDRON_DUMMY_PLUGIN_SO="$<TARGET_FILE:dendron_test_dummy_plugin>"
            DENDRON_TELOS_ARCHIVE="$<TARGET_FILE:dendron_telos>"
        )
    else()
        target_compile_definitions(test_proofcert_and_cap PRIVATE
            DENDRON_DUMMY_PLUGIN_SO="$<TARGET_FILE:dendron_test_dummy_plugin>"
            DENDRON_TELOS_ARCHIVE="$<TARGET_FILE:dendron_proofcert>"
        )
    endif()
    target_compile_options(test_proofcert_and_cap PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_proofcert_and_cap COMMAND test_proofcert_and_cap)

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

    add_executable(test_telos_wave1_parity tests/test_telos_wave1_parity.cpp)
    target_link_libraries(test_telos_wave1_parity PRIVATE dendron_synth)
    target_include_directories(test_telos_wave1_parity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_telos_wave1_parity PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_telos_wave1_parity COMMAND test_telos_wave1_parity)

    add_executable(test_telos_wave2_parity tests/test_telos_wave2_parity.cpp)
    target_link_libraries(test_telos_wave2_parity PRIVATE dendron_dialects)
    target_include_directories(test_telos_wave2_parity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_telos_wave2_parity PRIVATE
        -fno-rtti
        -fno-exceptions
        -Wall
        -Wextra
    )
    add_test(NAME test_telos_wave2_parity COMMAND test_telos_wave2_parity)

    add_executable(test_telos_wave3_parity tests/test_telos_wave3_parity.cpp)
    target_link_libraries(test_telos_wave3_parity PRIVATE dendron_active_lite3)
    target_include_directories(test_telos_wave3_parity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_telos_wave3_parity PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_telos_wave3_parity COMMAND test_telos_wave3_parity)

    add_executable(test_telos_wave4_parity tests/test_telos_wave4_parity.cpp)
    target_link_libraries(test_telos_wave4_parity PRIVATE dendron_synth)
    target_include_directories(test_telos_wave4_parity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(test_telos_wave4_parity PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
    add_test(NAME test_telos_wave4_parity COMMAND test_telos_wave4_parity)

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
    target_link_libraries(bench_dendron PRIVATE dendron_dialects dendron_codec_lite3 dendron_lens_lite3 dendron_synth)
    if(TARGET dendron_native)
        target_link_libraries(bench_dendron PRIVATE dendron_native)
        target_compile_definitions(bench_dendron PRIVATE DENDRON_HAS_NATIVE=1)
    endif()
    target_compile_options(bench_dendron PRIVATE
        -fno-rtti
        -Wall
        -Wextra
    )
endif()
