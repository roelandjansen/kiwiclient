#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <netdb.h>
#include <sys/socket.h>
#include <arpa/inet.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/evp.h>

#include "kiwi_client.h"

#define WS_GUID       "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define RECV_BUF_MAX  8192

//
// Mode name table, index-matched to kiwi_mode_t. Order must track the enum.
//
static const char *MODE_NAMES[] = {
	"am", "amn", "usb", "lsb", "cw", "cwn", "nbfm", "iq",
};

//
// base64_encode
//
// Thin wrapper around EVP_EncodeBlock. Caller supplies a buffer at least
// 4 * ((in_len + 2) / 3) + 1 bytes long.
//

static void base64_encode(const unsigned char *in, int in_len, char *out) {

	int out_len = EVP_EncodeBlock((unsigned char *) out, in, in_len);
	out[out_len] = '\0';
}

//
// make_ws_key
//
// Generates the random 16-byte Sec-WebSocket-Key and its base64 form,
// as required by RFC 6455 section 4.1.
//

static void make_ws_key(char *key_b64_out) {

	unsigned char raw[16];

	RAND_bytes(raw, sizeof(raw));
	base64_encode(raw, sizeof(raw), key_b64_out);
}

//
// tcp_connect
//
// Plain TCP connect to host:port. Returns fd, or -1 on failure.
//

static int tcp_connect(const char *host, uint16_t port) {

	char port_str[8];
	struct addrinfo hints, *result, *rp;
	int fd = -1;

	snprintf(port_str, sizeof(port_str), "%u", port);

	memset(&hints, 0, sizeof(hints));
	hints.ai_family   = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	if (getaddrinfo(host, port_str, &hints, &result) != 0) {
		return -1;
	}

	for (rp = result; rp != NULL; rp = rp->ai_next) {

		fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
		if (fd == -1) {
			continue;
		}

		if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
			break;
		}

		close(fd);
		fd = -1;
	}

	freeaddrinfo(result);
	return fd;
}

//
// tls_handshake
//
// Wraps an existing TCP fd in TLS. Pins ALPN to http/1.1 only so the
// front-end proxy does not upgrade the connection to HTTP/2, which does
// not support the RFC 6455 WebSocket Upgrade handshake used below.
// Verifies the peer certificate and hostname against the system trust
// store (no pinning needed; kiwisdr.kixs.org presents a normal publicly
// trusted Sectigo chain).
//

static int tls_handshake(kiwi_client_t *client) {

	static const unsigned char ALPN_HTTP11[] = { 8, 'h','t','t','p','/','1','.','1' };

	client->ssl_ctx = SSL_CTX_new(TLS_client_method());
	if (client->ssl_ctx == NULL) {
		return -1;
	}

	SSL_CTX_set_verify(client->ssl_ctx, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_default_verify_paths(client->ssl_ctx);
	SSL_CTX_set_alpn_protos(client->ssl_ctx, ALPN_HTTP11, sizeof(ALPN_HTTP11));

	client->ssl = SSL_new(client->ssl_ctx);
	if (client->ssl == NULL) {
		return -1;
	}

	// SNI
	SSL_set_tlsext_host_name(client->ssl, client->host);

	// Hostname verification against the presented cert
	SSL_set1_host(client->ssl, client->host);

	SSL_set_fd(client->ssl, client->sock_fd);

	if (SSL_connect(client->ssl) != 1) {
		ERR_print_errors_fp(stderr);
		return -1;
	}

	if (SSL_get_verify_result(client->ssl) != X509_V_OK) {
		fprintf(stderr, "kiwi_client: certificate verification failed\n");
		return -1;
	}

	return 0;
}

//
// ws_upgrade
//
// Sends the HTTP/1.1 WebSocket Upgrade request for the Kiwi SND stream
// and confirms the server replied with 101 Switching Protocols. Path
// timestamp is arbitrary and only needs to be unique per the Kiwi's own
// convention (it uses it as a per-connection identifier).
//

static int ws_upgrade(kiwi_client_t *client) {

	char     request[1024];
	char     response[RECV_BUF_MAX];
	char     ws_key[32];
	int      written, total_read;

	make_ws_key(ws_key);

	written = snprintf(request, sizeof(request),
		"GET /kiwi/%ld/SND HTTP/1.1\r\n"
		"Host: %s\r\n"
		"Upgrade: websocket\r\n"
		"Connection: Upgrade\r\n"
		"Sec-WebSocket-Key: %s\r\n"
		"Sec-WebSocket-Version: 13\r\n"
		"\r\n",
		(long) time(NULL), client->host, ws_key);

	if (SSL_write(client->ssl, request, written) <= 0) {
		return -1;
	}

	total_read = SSL_read(client->ssl, response, sizeof(response) - 1);
	if (total_read <= 0) {
		return -1;
	}
	response[total_read] = '\0';

	if (strstr(response, "101") == NULL || strstr(response, "witching") == NULL) {
		fprintf(stderr, "kiwi_client: upgrade rejected:\n%s\n", response);
		return -1;
	}

	// NOTE: does not yet verify Sec-WebSocket-Accept against the
	// expected SHA1(key + WS_GUID) digest. Functionally safe for a
	// same-process client talking to a known trusted host, but add
	// the check before reusing this against an untrusted endpoint.

	return 0;
}

//
// kiwi_connect
//

int kiwi_connect(kiwi_client_t *client, const char *host, uint16_t port) {

	memset(client, 0, sizeof(*client));
	strncpy(client->host, host, sizeof(client->host) - 1);
	client->port = port;

	client->sock_fd = tcp_connect(host, port);
	if (client->sock_fd == -1) {
		fprintf(stderr, "kiwi_client: TCP connect to %s:%u failed\n", host, port);
		return -1;
	}

	if (tls_handshake(client) != 0) {
		close(client->sock_fd);
		return -1;
	}

	if (ws_upgrade(client) != 0) {
		kiwi_close(client);
		return -1;
	}

	return 0;
}

//
// kiwi_close
//

void kiwi_close(kiwi_client_t *client) {

	if (client->ssl != NULL) {
		SSL_shutdown(client->ssl);
		SSL_free(client->ssl);
		client->ssl = NULL;
	}

	if (client->ssl_ctx != NULL) {
		SSL_CTX_free(client->ssl_ctx);
		client->ssl_ctx = NULL;
	}

	if (client->sock_fd != -1) {
		close(client->sock_fd);
		client->sock_fd = -1;
	}
}

//
// kiwi_send_text
//
// Wraps a text payload in a single-frame RFC 6455 WebSocket text frame.
// Client-to-server frames MUST be masked; a random 4-byte mask key is
// generated per frame per spec.
//

int kiwi_send_text(kiwi_client_t *client, const char *text) {

	size_t         payload_len = strlen(text);
	unsigned char  header[14];
	size_t         header_len = 0;
	unsigned char  mask_key[4];
	unsigned char  *frame;
	size_t         frame_len;
	size_t         i;
	int            sent;

	header[0] = 0x80 | 0x1; // FIN=1, opcode=text

	if (payload_len < 126) {
		header[1] = 0x80 | (unsigned char) payload_len; // MASK=1
		header_len = 2;
	} else if (payload_len <= 0xFFFF) {
		header[1] = 0x80 | 126;
		header[2] = (payload_len >> 8) & 0xFF;
		header[3] = payload_len & 0xFF;
		header_len = 4;
	} else {
		fprintf(stderr, "kiwi_client: payload too large for this helper\n");
		return -1;
	}

	RAND_bytes(mask_key, sizeof(mask_key));
	memcpy(header + header_len, mask_key, sizeof(mask_key));
	header_len += sizeof(mask_key);

	frame_len = header_len + payload_len;
	frame = malloc(frame_len);
	if (frame == NULL) {
		return -1;
	}

	memcpy(frame, header, header_len);
	for (i = 0; i < payload_len; i++) {
		frame[header_len + i] = ((unsigned char) text[i]) ^ mask_key[i % 4];
	}

	sent = SSL_write(client->ssl, frame, frame_len);
	free(frame);

	return (sent == (int) frame_len) ? 0 : -1;
}

//
// kiwi_recv_text
//
// Reads a single WebSocket frame and copies its (unmasked, server
// frames are never masked) payload into buf. Does not yet handle
// fragmented messages (FIN=0) or frames spanning multiple TLS records
// beyond what SSL_read reassembles internally -- sufficient for the
// short control-plane MSG replies the Kiwi sends, not for audio frames.
//

int kiwi_recv_frame(kiwi_client_t *client, int *opcode, unsigned char *buf, size_t buf_len) {

	unsigned char header[2];
	int            n;
	uint64_t       payload_len;
	unsigned char  ext[8];

	n = SSL_read(client->ssl, header, 2);
	if (n != 2) {
		return -1;
	}

	*opcode = header[0] & 0x0F;
	payload_len = header[1] & 0x7F;

	if (payload_len == 126) {
		SSL_read(client->ssl, ext, 2);
		payload_len = (ext[0] << 8) | ext[1];
	} else if (payload_len == 127) {
		SSL_read(client->ssl, ext, 8);
		payload_len = 0;
		for (n = 0; n < 8; n++) {
			payload_len = (payload_len << 8) | ext[n];
		}
	}

	if (payload_len >= buf_len) {
		payload_len = buf_len - 1;
	}

	n = SSL_read(client->ssl, buf, (int) payload_len);
	if (n < 0) {
		return -1;
	}

	buf[n] = '\0';
	return n;
}

//
// kiwi_recv_text
//
// Convenience wrapper over kiwi_recv_frame for the common case of
// reading a text (MSG) frame. Silently returns -1 if the next frame
// on the wire happens to be binary (e.g. audio) -- use kiwi_recv_frame
// directly once audio frames are in play.
//

int kiwi_recv_text(kiwi_client_t *client, char *buf, size_t buf_len) {

	int opcode;
	int n = kiwi_recv_frame(client, &opcode, (unsigned char *) buf, buf_len);

	if (n < 0 || opcode != 0x1) {
		return -1;
	}

	return n;
}

//
// kiwi_send_auth
//
// Sends the initial "SET auth" message the Kiwi expects as the first
// message on a freshly opened SND stream. Empty password matches the
// no-auth configuration confirmed for kiwisdr.kixs.org.
//
// TODO: exact follow-on handshake (AR/genattr/compression SET messages)
// has not been verified against a live browser capture of this specific
// Kiwi -- confirm with devtools before relying on this for anything
// beyond the freq/mode retune test.
//

int kiwi_send_auth(kiwi_client_t *client, const char *password) {

	char msg[128];

	snprintf(msg, sizeof(msg), "SET auth t=kiwi p=%s", password ? password : "");
	return kiwi_send_text(client, msg);
}

//
// kiwi_set_freq_mode
//

int kiwi_set_freq_mode(kiwi_client_t *client, double freq_khz, kiwi_mode_t mode, int32_t low_cut, int32_t high_cut) {

	char msg[128];

	snprintf(msg, sizeof(msg), "SET mod=%s low_cut=%d high_cut=%d freq=%.3f",
		MODE_NAMES[mode], low_cut, high_cut, freq_khz);

	return kiwi_send_text(client, msg);
}
