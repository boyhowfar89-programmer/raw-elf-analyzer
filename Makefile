CC = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude
SRC = src/main.c src/parser.c src/audit.c
TARGET = elf-analyzer

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET)

test: $(TARGET)
	./$(TARGET) samples/test1

clean:
	rm -f $(TARGET) main samples/vuln_test

.PHONY: all test clean
