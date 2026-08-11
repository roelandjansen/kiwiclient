#include <stdio.h>
#include <unistd.h>

#include "kiwi_client.h"

//
// Phase 1 smoke test: connect, auth, send one SET retune, print whatever
// MSG replies come back for a few seconds. Open a browser tab on the
// same Kiwi (any channel) while running this to visually confirm the
// retune actually lands.
//

int main(void) {

	kiwi_client_t client;
	char          reply[2048];
	int           i;

	if (kiwi_connect(&client, "kiwisdr.kixs.org", 443) != 0) {
		fprintf(stderr, "connect failed\n");
		return 1;
	}

	printf("connected, TLS + WS upgrade OK\n");

	if (kiwi_send_auth(&client, "") != 0) {
		fprintf(stderr, "auth send failed\n");
		return 1;
	}

	// 20m, USB, 300-2700 Hz passband -- arbitrary test target
	if (kiwi_set_freq_mode(&client, 14200.000, KIWI_MODE_USB, 300, 2700) != 0) {
		fprintf(stderr, "set freq/mode failed\n");
		return 1;
	}

	printf("SET sent, listening for replies:\n");

	for (i = 0; i < 10; i++) {
		int n = kiwi_recv_text(&client, reply, sizeof(reply));
		if (n > 0) {
			printf("  MSG: %s\n", reply);
		} else {
			printf("  (read %d returned no data / non-text frame)\n", i);
		}
	}

	kiwi_close(&client);
	return 0;
}
