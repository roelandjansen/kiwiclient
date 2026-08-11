#include <stdio.h>
#include <string.h>

#include "kiwi_client.h"

//
// hexdump
//
// Prints the first n bytes of buf as hex, for eyeballing the SND frame
// layout against what's assumed below (id/flags/seq/smeter offsets are
// from memory of the published Kiwi protocol, not independently
// re-verified against this specific Kiwi's firmware version).
//

static void hexdump(const unsigned char *buf, int n) {

	int i;

	for (i = 0; i < n; i++) {
		printf("%02x ", buf[i]);
	}
	printf("\n");
}

//
// try_parse_smeter
//
// Assumed layout: 3-byte "SND" tag, 1-byte flags, 4-byte seq (LE),
// 2-byte smeter (LE). Returns the raw smeter value, uncalibrated --
// absolute dBm conversion is not implemented here; what matters for
// verification is whether the value visibly shifts between two very
// different retunes, not its absolute scale.
//

static int try_parse_smeter(const unsigned char *buf, int len) {

	if (len < 10) {
		return -1;
	}

	if (buf[0] != 'S' || buf[1] != 'N' || buf[2] != 'D') {
		return -1;
	}

	return (int) (buf[8] | (buf[9] << 8));
}

int main(void) {

	kiwi_client_t  client;
	unsigned char  buf[4096];
	int            opcode;
	int            i;

	if (kiwi_connect(&client, "kiwisdr.kixs.org", 443) != 0) {
		fprintf(stderr, "connect failed\n");
		return 1;
	}

	kiwi_send_auth(&client, "");
	kiwi_set_freq_mode(&client, 14200.000, KIWI_MODE_USB, 300, 2700);

	// Audio rate negotiation -- 12000 Hz compressed input, 44100 Hz
	// output, matching the values used by other known Kiwi clients.
	kiwi_send_text(&client, "SET AR OK in=12000 out=44100");

	// AGC and squelch parameters -- other known Kiwi clients send
	// these right after AR negotiation. Not confirmed required on
	// this specific firmware, but audio may be gated on the server
	// having a complete channel config before it starts streaming.
	kiwi_send_text(&client, "SET squelch=0 max=0");
	kiwi_send_text(&client, "SET agc=1 hang=0 thresh=-100 slope=6 decay=1000 manGain=50");
	kiwi_send_text(&client, "SET compression=1");

	printf("listening for frames (text + binary) -- Ctrl-C to stop:\n");

	for (i = 0; i < 200; i++) {

		int n = kiwi_recv_frame(&client, &opcode, buf, sizeof(buf));
		if (n < 0) {
			fprintf(stderr, "recv failed\n");
			break;
		}

		if (opcode == 0x1) {
			printf("  MSG: %s\n", buf);
		} else if (opcode == 0x2) {
			int smeter = try_parse_smeter(buf, n);
			printf("  BIN (%d bytes) smeter=%d  first16: ", n, smeter);
			hexdump(buf, n < 16 ? n : 16);
		}
	}

	kiwi_close(&client);
	return 0;
}
