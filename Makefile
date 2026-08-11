CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -D_DEFAULT_SOURCE
LDLIBS  = -lssl -lcrypto

kiwi-test: kiwi_client.o kiwi_test.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

kiwi-audio-test: kiwi_client.o kiwi_audio_test.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c kiwi_client.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f *.o kiwi-test
