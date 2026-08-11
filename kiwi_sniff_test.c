#include <stdio.h>

#include "kiwi_client.h"

static const char *opcode_name(int opcode) {

	switch (opcode) {
		case 0x0: return "continuation";
		case 0x1: return "text";
		case 0x2: return "binary";
		case 0x8: return "close";
		case 0x9: return "ping";
		case 0xA: return "pong";
		default:  return "unknown";
	}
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

	printf("connected -- sniffing raw frames, no filtering:\n");

	kiwi_send_auth(&client, "");
	kiwi_set_freq_mode(&client, 14200.000, KIWI_MODE_USB, 300, 2700);

	for (i = 0; i < 15; i++) {

		int n = kiwi_recv_frame(&client, &opcode, buf, sizeof(buf));

		if (n < 0) {
			printf("frame %d: read error (see stderr)\n", i);
			break;
		}

		printf("frame %d: opcode=0x%x (%s) len=%d", i, opcode, opcode_name(opcode), n);

		if (opcode == 0x1) {
			printf("  text=\"%s\"", buf);
		} else {
			int j, show = n < 12 ? n : 12;
			printf("  hex:");
			for (j = 0; j < show; j++) {
				printf(" %02x", buf[j]);
			}
		}

		printf("\n");
	}

	kiwi_close(&client);
	return 0;
}
