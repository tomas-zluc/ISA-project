CC = gcc
CFLAGS = -Wall -Wextra -D_DEFAULT_SOURCE -std=c17 -lcurl
TARGET = isa-dnsproxy
SRC = c/main.c c/args.c c/blocklist.c c/dns.c c/doh.c c/resolver.c c/server.c c/zones.c

all:
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

NixDevShellName:
	@echo c

clean:
	rm -f $(TARGET)