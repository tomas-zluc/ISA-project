CC = gcc
CFLAGS = -Wall -Wextra -D_DEFAULT_SOURCE -std=c17
TARGET = isa-dnsproxy
SRC = c/main.c c/args.c 

all:
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

NixDevShellName:
	@echo c

clean:
	rm -f $(TARGET)