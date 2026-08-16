CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -D_DEFAULT_SOURCE
LDLIBS  = -lssl -lcrypto

all: kiwi-test kiwi-audio-test kiwi-sniff-test kiwi-retune-test

kiwi-test: kiwi_client.o kiwi_test.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

kiwi-audio-test: kiwi_client.o kiwi_audio_test.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

kiwi-sniff-test: kiwi_client.o kiwi_sniff_test.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

kiwi-retune-test: kiwi_client.o kiwi_retune_test.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c kiwi_client.h
	$(CC) $(CFLAGS) -c -o $@ $<

DIST_NAME = kiwiclient
DIST_FILES = *.md *.c *.h LICENSE Makefile

clean:
	rm -f *.o kiwi-test kiwi-audio-test kiwi-sniff-test kiwi-retune-test

dist:
	tar -czf $(DIST_NAME).tar.gz $(DIST_FILES)
