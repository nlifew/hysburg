#ifndef HYSBURG_TEST_SUPPORT_HPP
#define HYSBURG_TEST_SUPPORT_HPP

#include <cstdio>
#include <vector>

namespace hysburg::test {

struct TestCase {
    const char *name;
    void (*fn)();
};

inline std::vector<TestCase> &cases() {
    static std::vector<TestCase> list;
    return list;
}

inline int &failureCount() {
    static int count = 0;
    return count;
}

struct Registrar {
    Registrar(const char *name, void (*fn)()) {
        cases().push_back(TestCase{name, fn});
    }
};

inline void reportFailure(const char *file, int line, const char *expr) {
    std::fprintf(stderr, "[FAIL] %s:%d: %s\n", file, line, expr);
    failureCount() += 1;
}

inline int runAll() {
    int failed = 0;
    for (const auto &tc : cases()) {
        const int before = failureCount();
        tc.fn();
        if (failureCount() != before) {
            std::fprintf(stderr, "[FAILED] %s\n", tc.name);
            failed += 1;
        } else {
            std::fprintf(stderr, "[  OK  ] %s\n", tc.name);
        }
    }
    std::fprintf(stderr, "%zu tests, %d failed\n", cases().size(), failed);
    return failed == 0 ? 0 : 1;
}

} // namespace hysburg::test

#define TEST_CASE(NAME) \
    static void NAME(); \
    static ::hysburg::test::Registrar g_reg_##NAME(#NAME, NAME); \
    static void NAME()

#define REQUIRE(COND) \
    do { \
        if (!(COND)) { \
            ::hysburg::test::reportFailure(__FILE__, __LINE__, #COND); \
            return; \
        } \
    } while (0)

#define TEST_MAIN() \
    int main() { return ::hysburg::test::runAll(); }

#endif // HYSBURG_TEST_SUPPORT_HPP
