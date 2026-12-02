CC ?= gcc
CFLAGS ?= -std=c99 -Wall -Wextra -O2 -pedantic -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE
TARGET = netmon

all: $(TARGET)

$(TARGET): netmon.c
	$(CC) $(CFLAGS) -o $(TARGET) netmon.c

clean:
	rm -f $(TARGET) *.o

.PHONY: all clean
