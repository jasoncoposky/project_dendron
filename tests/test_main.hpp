#pragma once

#include <cstdio>
#include <cstring>
#include <vector>

namespace dendron::test {

struct TestCase {
    const char* name;
    void (*fn)(int& failures);
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> tests;
    return tests;
}

struct Registrar {
    Registrar(const char* name, void (*fn)(int&)) {
        registry().push_back(TestCase{name, fn});
    }
};

}  // namespace dendron::test

#define DENDRON_TEST_CONCAT_IMPL(a, b) a##b
#define DENDRON_TEST_CONCAT(a, b) DENDRON_TEST_CONCAT_IMPL(a, b)

#define TEST(test_name)                                                               \
    static void test_fn_##test_name(int& _dendron_failures);                          \
    static ::dendron::test::Registrar DENDRON_TEST_CONCAT(_reg_, test_name)(          \
        #test_name, &test_fn_##test_name);                                            \
    static void test_fn_##test_name(int& _dendron_failures)

#define ASSERT_TRUE(expr)                                                             \
    do {                                                                              \
        if (!(expr)) {                                                                \
            std::fprintf(stderr, "FAIL %s:%d: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, \
                         #expr);                                                      \
            ++_dendron_failures;                                                      \
            return;                                                                   \
        }                                                                             \
    } while (0)

#define ASSERT_FALSE(expr) ASSERT_TRUE(!(expr))

#define ASSERT_EQ(a, b)                                                               \
    do {                                                                              \
        const auto& _a = (a);                                                         \
        const auto& _b = (b);                                                         \
        if (!(_a == _b)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: ASSERT_EQ(%s, %s)\n", __FILE__,         \
                         __LINE__, #a, #b);                                           \
            ++_dendron_failures;                                                      \
            return;                                                                   \
        }                                                                             \
    } while (0)

#define ASSERT_NE(a, b)                                                               \
    do {                                                                              \
        const auto& _a = (a);                                                         \
        const auto& _b = (b);                                                         \
        if (_a == _b) {                                                               \
            std::fprintf(stderr, "FAIL %s:%d: ASSERT_NE(%s, %s)\n", __FILE__,         \
                         __LINE__, #a, #b);                                           \
            ++_dendron_failures;                                                      \
            return;                                                                   \
        }                                                                             \
    } while (0)

#define ASSERT_LT(a, b)                                                               \
    do {                                                                              \
        const auto& _a = (a);                                                         \
        const auto& _b = (b);                                                         \
        if (!(_a < _b)) {                                                             \
            std::fprintf(stderr, "FAIL %s:%d: ASSERT_LT(%s, %s)\n", __FILE__,         \
                         __LINE__, #a, #b);                                           \
            ++_dendron_failures;                                                      \
            return;                                                                   \
        }                                                                             \
    } while (0)

#define ASSERT_GT(a, b)                                                               \
    do {                                                                              \
        const auto& _a = (a);                                                         \
        const auto& _b = (b);                                                         \
        if (!(_a > _b)) {                                                             \
            std::fprintf(stderr, "FAIL %s:%d: ASSERT_GT(%s, %s)\n", __FILE__,         \
                         __LINE__, #a, #b);                                           \
            ++_dendron_failures;                                                      \
            return;                                                                   \
        }                                                                             \
    } while (0)

int main() {
    int total_failures = 0;
    int passed = 0;
    const auto& tests = ::dendron::test::registry();
    for (const auto& tc : tests) {
        int failures = 0;
        tc.fn(failures);
        if (failures == 0) {
            ++passed;
        } else {
            std::fprintf(stderr, "  [FAILED] %s\n", tc.name);
            total_failures += failures;
        }
    }
    std::printf("Passed %d/%zu tests.\n", passed, tests.size());
    return total_failures == 0 ? 0 : 1;
}
