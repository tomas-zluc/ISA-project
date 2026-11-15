CC = gcc
CFLAGS = -Wall -Wextra -D_DEFAULT_SOURCE -std=c17 -lcurl
TARGET = isa-dnsproxy
SRC = c/main.c c/args.c c/blocklist.c c/dns.c c/doh.c c/resolver.c c/server.c c/zones.c

all:
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

TEST_TARGET = tests/isa-tests
TEST_SRC = tests/tests.c $(wildcard tests/test-*.c)

.PHONY: test

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(TEST_TARGET): $(TEST_SRC) tests/test.h
	$(CC) -Wall -Wextra -D_DEFAULT_SOURCE -std=c17 -Itests $(TEST_SRC) -o $@

clean:
	rm -f $(TARGET) $(TEST_TARGET)
	
NixDevShellName:
	@echo c