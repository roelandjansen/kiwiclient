#include <stdio.h>
#include <string.h>

#include "kiwi_client.h"

//
// SND frame smeter offset
//
// Layout confirmed against live wire capture (see kiwi-sniff-test /
// kiwi-audio-test sessions): 3-byte "SND" tag, 1-byte flags, 4-byte
// LE sequence number, 2-byte LE smeter.
//

#define SMETER_OFFSET  8
#define SND_MIN_LEN    10

static int try_parse_smeter(const unsigned char *buf, int len) {

	if (len < SND_MIN_LEN) {
		return -9999;
	}

	if (buf[0] != 'S' || buf[1] != 'N' || buf[2] != 'D') {
		return -9999;
	}

	return (int) (buf[SMETER_OFFSET] | (buf[SMETER_OFFSET + 1] << 8));
}

//
// sample_smeter
//
// Drains frames until n_samples valid SND smeter readings are
// collected (text MSG frames are skipped), and returns the average.
// A short settle skip is applied first so the average is not
// polluted by the previous frequency's readings still in flight.
//

static double sample_smeter(kiwi_client_t *client, int n_settle, int n_samples) {

	unsigned char  buf[4096];
	int            opcode;
	int            got;
	long           sum;

	got = 0;
	sum = 0;

	while (got < n_settle + n_samples) {

		int n = kiwi_recv_frame(client, &opcode, buf, sizeof(buf));
		if (n < 0) {
			fprintf(stderr, "recv failed during sampling\n");
			break;
		}

		if (opcode != 0x2) {
			continue;
		}

		int smeter = try_parse_smeter(buf, n);
		if (smeter == -9999) {
			continue;
		}

		got++;

		if (got > n_settle) {
			sum += smeter;
		}
	}

	if (n_samples == 0) {
		return 0.0;
	}

	return (double) sum / (double) n_samples;
}

int main(void) {

	kiwi_client_t  client;
	double         avg_a;
	double         avg_b;
	double         shift;

	if (kiwi_connect(&client, "kiwisdr.kixs.org", 443) != 0) {
		fprintf(stderr, "connect failed\n");
		return 1;
	}

	kiwi_send_auth(&client, "");

	// Freq A -- WWV 10 MHz AM, a globally reliable strong carrier,
	// used as the "signal present" reference point.
	kiwi_set_freq_mode(&client, 10000.000, KIWI_MODE_AM, -5000, 5000);

	kiwi_send_text(&client, "SET AR OK in=12000 out=44100");
	kiwi_send_text(&client, "SET squelch=0 max=0");
	kiwi_send_text(&client, "SET agc=1 hang=0 thresh=-100 slope=6 decay=1000 manGain=50");
	kiwi_send_text(&client, "SET compression=1");

	printf("sampling freq A (10000.000 kHz AM, WWV)...\n");
	avg_a = sample_smeter(&client, 10, 40);
	printf("  avg smeter A = %.1f\n", avg_a);

	// Freq B -- a quiet gap just above the WWV carrier, no expected
	// signal. If SET mod=/freq= is actually steering the receiver,
	// the smeter should visibly drop here relative to freq A.
	printf("retuning to freq B (10015.000 kHz AM, quiet gap)...\n");
	kiwi_set_freq_mode(&client, 10015.000, KIWI_MODE_AM, -5000, 5000);

	printf("sampling freq B (10015.000 kHz AM, quiet gap)...\n");
	avg_b = sample_smeter(&client, 10, 40);
	printf("  avg smeter B = %.1f\n", avg_b);

	shift = avg_a - avg_b;

	printf("\nshift (A - B) = %.1f\n", shift);

	// Smeter scale/sign is uncalibrated (see try_parse_smeter comment
	// in kiwi_audio_test.c), so check magnitude of shift rather than
	// assuming which direction means "stronger".
	if (shift > 3.0 || shift < -3.0) {
		printf("verdict: retune appears to work -- smeter moved between the two frequencies\n");
	} else {
		printf("verdict: no clear shift -- retune may not be steering the receiver,\n");
		printf("         or WWV was not audible from this Kiwi at sample time\n");
	}

	kiwi_close(&client);
	return 0;
}
