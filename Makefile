CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra -Wpedantic -std=c11 -D_DEFAULT_SOURCE
LDFLAGS ?=

TARGET  := dumbsniffer
OBJS    := sniffer.o decode.o

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

sniffer.o: sniffer.c decode.h
	$(CC) $(CFLAGS) -c -o $@ $<

decode.o: decode.c decode.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)
