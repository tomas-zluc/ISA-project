#ifndef TEST_H
#define TEST_H

typedef int (*test_function)(void);

void register_test(const char *name, test_function function);

void register_udp_tests(void);
void register_tcp_tests(void);
void register_robustness_tests(void);
void register_misc_tests(void);

#endif