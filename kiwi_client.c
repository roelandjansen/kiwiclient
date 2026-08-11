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

//
// ssl_read_full
//
// SSL_read is not guaranteed to fill the buffer in one call, even for
// payloads well within the connection's throughput -- large frames can
// arrive split across multiple TLS records / TCP segments. Loops until
// exactly len bytes are read or a real error/EOF occurs. Without this,
// large frames (e.g. the Kiwi's load_cfg JSON burst) can be read short,
// leaving unread bytes in the stream that desync every frame parsed
// after them.
//

static int ssl_read_full(SSL *ssl, unsigned char *buf, int len) {

	int total = 0;
	int n;

	while (total < len) {

		n = SSL_read(ssl, buf + total, len - total);
		if (n <= 0) {

			int err = SSL_get_error(ssl, n);

			if (err == SSL_ERROR_ZERO_RETURN) {
				fprintf(stderr, "kiwi_client: peer sent clean TLS close_notify\n");
			} else if (err == SSL_ERROR_SYSCALL) {
				fprintf(stderr, "kiwi_client: connection reset at socket level\n");
			} else {
				fprintf(stderr, "kiwi_client: SSL_read failed, SSL error code %d\n", err);
			}

			return -1;
		}

		total += n;
	}

	return total;
}

//
// read_one_fragment
//
// Reads exactly one WebSocket frame off the wire (which may be only a
// fragment of a larger logical message). Returns the FIN bit via
// *fin, the opcode via *opcode (0x0 for continuation fragments), and
// the number of bytes actually copied into buf (which may be less
// than the fragment's true payload size if buf_len is smaller -- any
// excess is still drained from the wire and discarded, never left
// sitting in the stream to desync the next read).
//

static int read_one_fragment(kiwi_client_t *client, int *fin, int *opcode, unsigned char *buf, size_t buf_len) {

	unsigned char header[2];
	uint64_t       payload_len;
	unsigned char  ext[8];
	int            i;
	size_t         copy_len;
	size_t         discard_remaining;

	if (ssl_read_full(client->ssl, header, 2) < 0) {
		return -1;
	}

	*fin    = (header[0] & 0x80) != 0;
	*opcode = header[0] & 0x0F;
	payload_len = header[1] & 0x7F;

	if (payload_len == 126) {
		if (ssl_read_full(client->ssl, ext, 2) < 0) {
			return -1;
		}
		payload_len = (ext[0] << 8) | ext[1];
	} else if (payload_len == 127) {
		if (ssl_read_full(client->ssl, ext, 8) < 0) {
			return -1;
		}
		payload_len = 0;
		for (i = 0; i < 8; i++) {
			payload_len = (payload_len << 8) | ext[i];
		}
	}

	copy_len = (payload_len < buf_len) ? payload_len : buf_len;

	if (copy_len > 0) {
		if (ssl_read_full(client->ssl, buf, (int) copy_len) < 0) {
			return -1;
		}
	}

	// Drain (and discard) whatever didn't fit -- the fragment's true
	// size on the wire is payload_len regardless of buf_len, so any
	// shortfall MUST still be read off the socket or the next frame
	// header read will start mid-payload.
	discard_remaining = payload_len - copy_len;
	while (discard_remaining > 0) {

		unsigned char scratch[512];
		size_t        chunk = discard_remaining < sizeof(scratch) ? discard_remaining : sizeof(scratch);

		if (ssl_read_full(client->ssl, scratch, (int) chunk) < 0) {
			return -1;
		}
		discard_remaining -= chunk;
	}

	if (copy_len < payload_len) {
		fprintf(stderr, "kiwi_client: fragment payload (%lu) exceeds buffer (%zu), truncating (drained in full)\n",
			(unsigned long) payload_len, buf_len);
	}

	return (int) copy_len;
}

//
// kiwi_recv_frame
//
// Reads one complete logical message, reassembling RFC 6455
// continuation fragments (opcode 0x0) until FIN=1. *opcode is set to
// the opcode of the initial (non-continuation) fragment. Large
// messages (e.g. the Kiwi's load_cfg burst) are commonly fragmented
// by the server -- without this reassembly, callers would only ever
// see the first fragment.
//
// If the caller's buffer fills before FIN=1, remaining fragments of
// the same logical message are still read and discarded (never left
// on the wire) so the stream stays in sync for the next call.
//

int kiwi_recv_frame(kiwi_client_t *client, int *opcode, unsigned char *buf, size_t buf_len) {

	int fin;
	int total = 0;
	int n;
	int buffer_full = 0;
	int frag_opcode;
	int first = 1;

	do {
		size_t remaining = buffer_full ? 0 : (buf_len - total - 1);

		n = read_one_fragment(client, &fin, &frag_opcode, buf + total, remaining);
		if (n < 0) {
			return -1;
		}
		total += n;

		if (first) {
			*opcode = frag_opcode;
			first = 0;
		}

		if ((size_t) total >= buf_len - 1) {
			buffer_full = 1;
		}
	} while (!fin);

	buf[total] = '\0';
	return total;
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

// Kiwi does not appear to use the WebSocket text opcode at all --
// confirmed via kiwi-sniff-test against a live capture, every frame
// (both ASCII "MSG ..." control lines and binary "SND"/"W/F" audio
// data) arrives as opcode 0x2. The browser client tells them apart by
// the payload's own prefix, not the WS opcode, so we do the same here:
// only treat this as a text/control frame if the payload actually
// starts with "MSG ".
	if (n < 4 || (buf[0] != 'M' || buf[1] != 'S' || buf[2] != 'G')) {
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
