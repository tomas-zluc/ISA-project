#include "test.h"

#include <stdio.h>

#define MAX_TESTS 128

typedef struct {
    const char *name;
    test_function function;
} test_case;

static test_case tests[MAX_TESTS];
static int test_count = 0;


// Registers one test.
void register_test(const char *name, test_function function) {
    if (test_count >= MAX_TESTS) {
        fprintf(stderr, "Too many tests registered!\n");
        return;
    }

    tests[test_count].name = name;
    tests[test_count].function = function;

    test_count++;
}


// Registers all test groups.
static void register_all_tests(void) {
    register_udp_tests();
    register_tcp_tests();
    register_robustness_tests();
    register_misc_tests();
}


// Executes all registered tests.
static int run_tests(void) {
    int passed = 0;
    int failed = 0;

    printf("\n==============================\n");
    printf("Running %d tests\n", test_count);
    printf("==============================\n\n");

    for (int i = 0; i < test_count; i++) {
        int result = tests[i].function();

        if (result == 0) {
            printf("[PASS] %s\n", tests[i].name);
            passed++;
        }
        else {
            printf("[FAIL] %s\n", tests[i].name);
            failed++;
        }
    }

    printf("\n==============================\n");
    printf("Tests run: %d\n", passed + failed);
    printf("Passed:    %d\n", passed);
    printf("Failed:    %d\n", failed);
    printf("==============================\n");

    return failed == 0 ? 0 : 1;
}


int main(void) {
    register_all_tests();

    return run_tests();
}