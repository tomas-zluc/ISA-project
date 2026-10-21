CC = gcc
CFLAGS = -Wall -Wextra -D_DEFAULT_SOURCE
TARGET = isa-dnsproxy
SRC = main.c args.c 

all:
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

NixDevShellName:
	@echo c

clean:
	rm -f $(TARGET)