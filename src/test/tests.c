/*
 * Copyright 2008-2023 Aerospike, Inc.
 *
 * Portions may be licensed to Aerospike, Inc. under one or more contributor
 * license agreements.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy of
 * the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations under
 * the License.
 */

// For RTLD_NEXT on glibc.
#define _GNU_SOURCE

#include "sa_client.h"
#include "sa_logging.h"
#include "sa_secrets.h"
#include "sa_tls.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <jansson.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define SA_MAGIC 0x51dec1cc
#define SA_HEADER_SIZE 8

#ifndef __has_feature
#define __has_feature(x) 0
#endif

// A sanitizer intercepts free() and owns malloc(), so the test's free() can't
// hand its blocks to glibc.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || \
		__has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
		__has_feature(memory_sanitizer) || __has_feature(hwaddress_sanitizer)
#define SA_TEST_SANITIZER 1
#else
#define SA_TEST_SANITIZER 0
#endif

#if defined(__GLIBC__) && ! SA_TEST_SANITIZER
#define SA_TEST_SCAN_FREES 1
#else
#define SA_TEST_SCAN_FREES 0
#endif

#define SECRET "127.0.0.1"
#define SECRET_RESPONSE "{\"SecretValue\":\"MTI3LjAuMC4x\"}"
#define ERROR_RESPONSE "{\"Error\":\"fakesecret not present in file\"}"

#define LEAK_SECRET "s3cr3t-value"
#define LEAK_SECRET_B64 "czNjcjN0LXZhbHVl"

// served only by test_secret_copies_wiped, so no other test leaves a copy
#define WIPE_SECRET "w1pe-th1s-9Qz"
#define WIPE_SECRET_B64 "dzFwZS10aDFzLTlReg=="
#define WIPE_RESPONSE "{\"SecretValue\":\"" WIPE_SECRET_B64 "\"}"

#define TEST_TIMEOUT_S 30
#define KICK_MAX_MS 2000
#define CONNECT_TIMEOUT_MS 500
#define TIMING_MARGIN_MS 300
#define MAX_BACKLOG_FILL 64
#define CHUNK_GAP_MS 20
#define HOLD_OPEN_MS 1000

typedef struct fake_agent_s {
	int fd;
	int conn;
	char port[8];
	SSL_CTX* ctx;
	const char* response;
	int delay_ms;
	size_t truncate_reply_at;
	// for a response with a NUL byte; 0 means strlen(response)
	size_t response_len;
	size_t chunk_len;
	int hold_open_ms;
	char sni[256];
	char resource[64];
	char key[64];
	bool has_resource;
	bool answered;
	pthread_t thread;
} fake_agent;

static const char* g_cert_dir;
static const char* g_test_name;
static char g_timeout_msg[256];
static char g_log[16384];
static char g_skipped[1024];
static int g_socket_delay_ms;
static int g_delayed_sockets;
static pthread_t g_main_thread;
static bool g_count_reads;
static int g_client_reads;

// The library is linked in statically, so its socket() calls land here. Lets a test slow down connecting.
int
socket(int domain, int type, int protocol)
{
	static int (*real_socket)(int, int, int);

	if (real_socket == NULL) {
		real_socket = (int (*)(int, int, int))dlsym(RTLD_NEXT, "socket");
	}

	if (g_socket_delay_ms > 0) {
		g_delayed_sockets++;
		usleep((useconds_t)g_socket_delay_ms * 1000);
	}

	return real_socket(domain, type, protocol);
}

// Counts the main thread's reads while g_count_reads is set. Reads inside OpenSSL may not land here.
ssize_t
read(int fd, void* buf, size_t n)
{
	static ssize_t (*real_read)(int, void*, size_t);

	if (real_read == NULL) {
		real_read = (ssize_t (*)(int, void*, size_t))dlsym(RTLD_NEXT, "read");
	}

	if (g_count_reads && pthread_equal(pthread_self(), g_main_thread)) {
		g_client_reads++;
	}

	return real_read(fd, buf, n);
}

#if SA_TEST_SCAN_FREES
#include <malloc.h>

extern void __libc_free(void* p);

// a block holding this many bytes in a row of the secret or its base64 counts,
// so that a wipe of only part of a copy is caught
#define SCAN_WINDOW 8

static volatile bool g_scan_frees;
static int g_secret_frees;

static bool
holds_part_of(const void* p, size_t n, const char* s)
{
	size_t len = strlen(s);

	for (size_t i = 0; i + SCAN_WINDOW <= len; i++) {
		if (memmem(p, n, s + i, SCAN_WINDOW) != NULL) {
			return true;
		}
	}

	return false;
}

// The library, and jansson and OpenSSL, free through here. While g_scan_frees
// is set, counts the main thread's freed blocks that still hold part of
// WIPE_SECRET or of its base64. The fake agent's thread is left out: it holds
// the secret too.
void
free(void* p)
{
	if (p != NULL && g_scan_frees && pthread_equal(pthread_self(), g_main_thread)) {
		size_t n = malloc_usable_size(p);

		if (holds_part_of(p, n, WIPE_SECRET) || holds_part_of(p, n, WIPE_SECRET_B64)) {
			g_secret_frees++;
		}
	}

	__libc_free(p);
}
#endif

void mylog(const char* format, ...)
{
	va_list args;
	char line[2048];

	va_start(args, format);
	vsnprintf(line, sizeof(line), format, args);
	va_end(args);

	printf("LOGGED DURING TEST: %s\n", line);
	strncat(g_log, line, sizeof(g_log) - strlen(g_log) - 1);
	strncat(g_log, "\n", sizeof(g_log) - strlen(g_log) - 1);

	// raw request or response bytes would show up as non-printable characters
	for (const char* p = line; *p != '\0'; p++) {
		assert(isprint((unsigned char)*p));
	}
}

static void
skip(const char* format, ...)
{
	va_list args;

	printf("SKIPPED: ");
	va_start(args, format);
	vprintf(format, args);
	va_end(args);
	printf("\n");

	if (strstr(g_skipped, g_test_name) == NULL) {
		snprintf(g_skipped + strlen(g_skipped), sizeof(g_skipped) - strlen(g_skipped), "%s%s",
				g_skipped[0] != '\0' ? ", " : "", g_test_name);
	}
}

// Each pattern is a whole log line, or a line prefix when it ends with '*'.
static void
assert_log_lines(const char* const* patterns, size_t n)
{
	char* copy = strdup(g_log);
	char* save = NULL;

	for (char* line = strtok_r(copy, "\n", &save); line != NULL; line = strtok_r(NULL, "\n", &save)) {
		bool ok = false;

		for (size_t i = 0; i < n && !ok; i++) {
			size_t len = strlen(patterns[i]);

			ok = patterns[i][len - 1] == '*' ? strncmp(line, patterns[i], len - 1) == 0 :
					strcmp(line, patterns[i]) == 0;
		}

		if (!ok) {
			printf("unexpected log line: %s\n", line);
		}

		assert(ok);
	}

	free(copy);
}

char* readCertFile(const char* name)
{
	char path[1024];
	snprintf(path, sizeof(path), "%s/%s.pem", g_cert_dir, name);

	FILE* fptr;
	long flen;

	fptr = fopen(path, "rb");
	assert(fptr != NULL);
	fseek(fptr, 0, SEEK_END);
	flen = ftell(fptr);
	rewind(fptr);

	char* buff = (char*) malloc(flen+1);
	size_t n = fread(buff, 1, flen, fptr);
	fclose(fptr);

	assert(n == (size_t)flen);
	buff[flen] = 0;

	return buff;
}

//==========================================================
// Fake secret agent.
//

// ip may carry an IPv6 zone, such as fe80::1%lo0.
static int
listen_on(const char* ip, int backlog, char* port, size_t port_sz)
{
	struct addrinfo hints;
	struct addrinfo* res;

	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;

	if (getaddrinfo(ip, "0", &hints, &res) != 0) {
		return -1;
	}

	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	int fd = socket(res->ai_family, SOCK_STREAM, 0);

	if (fd >= 0 && (bind(fd, res->ai_addr, res->ai_addrlen) != 0 || listen(fd, backlog) != 0 ||
			getsockname(fd, (struct sockaddr*)&ss, &len) != 0)) {
		close(fd);
		fd = -1;
	}

	freeaddrinfo(res);

	if (fd < 0) {
		return -1;
	}

	in_port_t p = ss.ss_family == AF_INET ? ((struct sockaddr_in*)&ss)->sin_port :
			((struct sockaddr_in6*)&ss)->sin6_port;
	snprintf(port, port_sz, "%d", ntohs(p));
	return fd;
}

static bool
agent_io(int fd, SSL* ssl, void* buf, size_t n, bool write_buf)
{
	char* p = (char*)buf;
	size_t done = 0;

	while (done < n) {
		int rv;

		if (ssl != NULL) {
			rv = write_buf ? SSL_write(ssl, p + done, (int)(n - done)) :
					SSL_read(ssl, p + done, (int)(n - done));
		}
		else {
			rv = (int)(write_buf ? write(fd, p + done, n - done) :
					read(fd, p + done, n - done));
		}

		if (rv <= 0) {
			return false;
		}

		done += rv;
	}

	return true;
}

static void
agent_answer(fake_agent* a, int fd, SSL* ssl)
{
	if (ssl != NULL) {
		if (SSL_accept(ssl) != 1) {
			return;
		}

		const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
		snprintf(a->sni, sizeof(a->sni), "%s", sni != NULL ? sni : "");
	}

	uint32_t header[2];
	char req[4096];

	if (!agent_io(fd, ssl, header, sizeof(header), false) || ntohl(header[0]) != SA_MAGIC ||
			ntohl(header[1]) > sizeof(req) || !agent_io(fd, ssl, req, ntohl(header[1]), false)) {
		return;
	}

	json_error_t jerr;
	json_t* doc = json_loadb(req, ntohl(header[1]), 0, &jerr);
	const char* resource = NULL;
	const char* key = NULL;

	if (doc == NULL || json_unpack(doc, "{s?s, s:s !}", "Resource", &resource, "SecretKey", &key) != 0) {
		json_decref(doc);
		return;
	}

	a->has_resource = resource != NULL;
	snprintf(a->resource, sizeof(a->resource), "%s", resource != NULL ? resource : "");
	snprintf(a->key, sizeof(a->key), "%s", key);
	json_decref(doc);

	size_t len = a->response_len != 0 ? a->response_len : strlen(a->response);

	usleep((useconds_t)a->delay_ms * 1000);

	header[0] = htonl(SA_MAGIC);
	header[1] = htonl((uint32_t)len);

	size_t reply_len = sizeof(header) + len;
	char* reply = malloc(reply_len);
	assert(reply != NULL);
	memcpy(reply, header, sizeof(header));
	memcpy(reply + sizeof(header), a->response, len);

	size_t send_len = a->truncate_reply_at != 0 ? a->truncate_reply_at : reply_len;
	size_t step = a->chunk_len != 0 ? a->chunk_len : send_len;
	bool sent = true;

	for (size_t off = 0; sent && off < send_len; off += step) {
		if (off != 0) {
			usleep(CHUNK_GAP_MS * 1000);
		}

		sent = agent_io(fd, ssl, reply + off, send_len - off < step ? send_len - off : step, true);
	}

	free(reply);
	a->answered = sent;
	usleep((useconds_t)a->hold_open_ms * 1000);
}

static void*
agent_serve(void* arg)
{
	fake_agent* a = (fake_agent*)arg;
	int fd = a->conn;

	if (fd < 0) {
		struct pollfd pfd = {
			.fd = a->fd,
			.events = POLLIN
		};

		if (poll(&pfd, 1, 5000) != 1) {
			return NULL;
		}

		fd = accept(a->fd, NULL, NULL);

		if (fd < 0) {
			return NULL;
		}
	}

	struct timeval tv = { .tv_sec = 5 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	if (a->chunk_len != 0) {
		int one = 1;
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	}

	SSL* ssl = NULL;

	if (a->ctx != NULL) {
		ssl = SSL_new(a->ctx);
		SSL_set_fd(ssl, fd);
	}

	agent_answer(a, fd, ssl);

	SSL_free(ssl);
	ERR_clear_error();
	close(fd);
	return NULL;
}

static SSL_CTX*
agent_tls_ctx(const char* name)
{
	char cert[1024];
	char key[1024];

	snprintf(cert, sizeof(cert), "%s/%s.pem", g_cert_dir, name);
	snprintf(key, sizeof(key), "%s/%s-key.pem", g_cert_dir, name);

	SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
	assert(ctx != NULL);

	int cert_rv = SSL_CTX_use_certificate_chain_file(ctx, cert);
	int key_rv = SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM);
	assert(cert_rv == 1 && key_rv == 1);

	return ctx;
}

// Answers one request on ip, over TLS with the named certificate when cert is not NULL.
static bool
agent_start(fake_agent* a, const char* ip, const char* cert, const char* response)
{
	memset(a, 0, sizeof(fake_agent));
	a->conn = -1;
	a->response = response;
	a->fd = listen_on(ip, 8, a->port, sizeof(a->port));

	if (a->fd < 0) {
		return false;
	}

	if (cert != NULL) {
		a->ctx = agent_tls_ctx(cert);
	}

	int rv = pthread_create(&a->thread, NULL, agent_serve, a);
	assert(rv == 0);
	return true;
}

static void
agent_stop(fake_agent* a)
{
	pthread_join(a->thread, NULL);

	if (a->fd >= 0) {
		close(a->fd);
	}

	SSL_CTX_free(a->ctx);
}

//==========================================================
// Helpers.
//

static sa_err
fetch_ca(const char* addr, const char* port, const char* ca_string, bool tls, int timeout,
		const char* path)
{
	sa_cfg cfg;
	sa_cfg_init(&cfg);
	cfg.addr = (char*)addr;
	cfg.port = (char*)port;
	cfg.timeout = timeout;
	cfg.tls.enabled = tls;
	cfg.tls.ca_string = (char*)ca_string;

	sa_client c;
	sa_client_init(&c, &cfg);

	sa_set_log_function(&mylog);

	size_t result_size = 0;
	uint8_t* secret = NULL;
	sa_err err = sa_secret_get_bytes(&c, path, &secret, &result_size);

	if (err.code == SA_OK) {
		secret[result_size] = 0;
		assert(!strcmp(SECRET, (char*)secret));
		free(secret);
	}

	return err;
}

static sa_err
fetch(const char* addr, const char* port, const char* ca_name, bool tls, int timeout,
		const char* path)
{
	char* ca_string = ca_name != NULL ? readCertFile(ca_name) : NULL;
	sa_err err = fetch_ca(addr, port, ca_string, tls, timeout, path);

	free(ca_string);
	return err;
}

static uint64_t
now_ms()
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);

	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

typedef struct blackhole_s {
	const char* addr;
	char port[8];
	int lfd;
	int fds[MAX_BACKLOG_FILL];
	int n_fds;
} blackhole;

// Returns 1 if a non-blocking connect completes within wait_ms, 0 if it is still pending, -1 if it fails.
static int
connect_probe(const char* addr, const char* port, int wait_ms, int* fdp)
{
	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)atoi(port));
	inet_pton(AF_INET, addr, &sin.sin_addr);

	int fd = socket(AF_INET, SOCK_STREAM, 0);
	assert(fd >= 0);
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
	*fdp = fd;

	if (connect(fd, (struct sockaddr*)&sin, sizeof(sin)) == 0) {
		return 1;
	}

	if (errno != EINPROGRESS) {
		return -1;
	}

	struct pollfd pfd = {
		.fd = fd,
		.events = POLLOUT
	};

	if (poll(&pfd, 1, wait_ms) == 0) {
		return 0;
	}

	int so_err = 0;
	socklen_t len = sizeof(so_err);
	getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len);

	return so_err == 0 ? 1 : -1;
}

static void
blackhole_stop(blackhole* b)
{
	for (int i = 0; i < b->n_fds; i++) {
		close(b->fds[i]);
	}

	if (b->lfd >= 0) {
		close(b->lfd);
	}

	b->n_fds = 0;
	b->lfd = -1;
}

// Linux drops SYNs once a listener's accept queue is full. macOS resets instead,
// but drops SYNs to 127.0.0.2, which it does not configure on lo0.
static bool
blackhole_start(blackhole* b)
{
	memset(b, 0, sizeof(blackhole));
	b->addr = "127.0.0.1";
	b->lfd = listen_on(b->addr, 1, b->port, sizeof(b->port));
	assert(b->lfd >= 0);

	while (b->n_fds < MAX_BACKLOG_FILL) {
		int rv = connect_probe(b->addr, b->port, 200, &b->fds[b->n_fds++]);

		if (rv == 0) {
			return true;
		}

		if (rv < 0) {
			break;
		}
	}

	blackhole_stop(b);

	const char* others[] = { "127.0.0.2", "192.0.2.1" };

	for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
		b->addr = others[i];
		snprintf(b->port, sizeof(b->port), "3005");

		int rv = connect_probe(b->addr, b->port, 200, &b->fds[b->n_fds++]);

		if (rv == 0) {
			return true;
		}

		blackhole_stop(b);
	}

	return false;
}

static volatile sig_atomic_t g_kick;
static volatile sig_atomic_t g_signals;
static pthread_t g_kick_target;

static void
on_signal(int sig)
{
	(void)sig;
	g_signals++;
}

// Stops after KICK_MAX_MS, so a wait that restarts its full timeout on every signal still ends.
static void*
kicker(void* arg)
{
	(void)arg;
	uint64_t start = now_ms();

	while (g_kick && now_ms() - start < KICK_MAX_MS) {
		pthread_kill(g_kick_target, SIGUSR1);
		usleep(20000);
	}

	return NULL;
}

// Interrupts the calling thread with SIGUSR1 every 20 ms, without SA_RESTART.
static void
kicker_start(pthread_t* t, struct sigaction* old)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGUSR1, &sa, old);

	g_kick_target = pthread_self();
	g_signals = 0;
	g_kick = 1;

	int rv = pthread_create(t, NULL, kicker, NULL);
	assert(rv == 0);
}

static void
kicker_stop(pthread_t t, struct sigaction* old)
{
	g_kick = 0;
	pthread_join(t, NULL);
	sigaction(SIGUSR1, old, NULL);
	printf("signals: %d\n", (int)g_signals);
}

static void
timed_fetch(const char* addr, const char* port, const char* ca_name, bool tls, int timeout,
		sa_err* err, uint64_t* elapsed_ms)
{
	uint64_t start = now_ms();
	*err = fetch(addr, port, ca_name, tls, timeout, "secrets:pass:pass");
	*elapsed_ms = now_ms() - start;
	printf("elapsed: %llu ms, code: %d\n", (unsigned long long)*elapsed_ms, err->code);
}

// verify_err is the X509_V_ERR_* the client must report, or X509_V_OK when it must succeed.
static void
tls_case(const char* listen_ip, const char* cert, const char* addr, const char* ca_name,
		long verify_err, const char* expected_sni)
{
	fake_agent a;

	if (!agent_start(&a, listen_ip, cert, SECRET_RESPONSE)) {
		skip("cannot listen on %s", listen_ip);
		return;
	}

	sa_err err = fetch(addr, a.port, ca_name, true, 3000, "secrets:pass:pass");
	agent_stop(&a);

	if (verify_err == X509_V_OK) {
		assert(err.code == SA_OK);
		assert(a.answered);
		assert(!strcmp(expected_sni, a.sni));
		return;
	}

	char line[256];
	snprintf(line, sizeof(line), "ERR: SSL_connect certificate verify failed: %s (%ld)\n",
			X509_verify_cert_error_string(verify_err), verify_err);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(!a.answered);
	assert(strstr(g_log, line) != NULL);
}

// Checks the agent's certificate against host over a socketpair, so host need not resolve.
static sa_err
handshake_as(const char* host, const char* cert, fake_agent* a)
{
	int sv[2];
	int rv = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	assert(rv == 0);

	memset(a, 0, sizeof(fake_agent));
	a->fd = -1;
	a->conn = sv[1];
	a->response = SECRET_RESPONSE;
	a->ctx = agent_tls_ctx(cert);
	rv = pthread_create(&a->thread, NULL, agent_serve, a);
	assert(rv == 0);

	sa_tls_cfg tls;
	sa_tls_cfg_init(&tls);
	tls.enabled = true;
	tls.ca_string = readCertFile("ca");

	sa_socket sock = {
		.fd = sv[0],
		.ssl = NULL,
		.tls_cfg = &tls
	};

	fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);
	sa_set_log_function(&mylog);
	sa_init_openssl();

	sa_err err;
	err.code = SA_FAILED_INTERNAL;

	if (sa_wrap_socket(&sock, host) == 0) {
		err = sa_tls_connect(&sock, 2000);
	}

	if (err.code == SA_OK) {
		char* resp = NULL;
		err = sa_request_secret(&resp, &sock, "pass", 4, "pass", 4, 2000);
		free(resp);
	}

	SSL_free(sock.ssl);
	close(sv[0]);
	agent_stop(a);
	free(tls.ca_string);
	return err;
}

static void
handshake_case(const char* host, const char* cert, long verify_err, const char* expected_sni)
{
	fake_agent a;
	g_log[0] = 0;
	sa_err err = handshake_as(host, cert, &a);

	if (verify_err == X509_V_OK) {
		assert(err.code == SA_OK);
		assert(a.answered);
		assert(!strcmp(expected_sni, a.sni));
		return;
	}

	char line[256];
	snprintf(line, sizeof(line), "ERR: SSL_connect certificate verify failed: %s (%ld)\n",
			X509_verify_cert_error_string(verify_err), verify_err);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(!a.answered);
	assert(strstr(g_log, line) != NULL);
}

//==========================================================
// Tests.
//

void test_sa_secret_get_bytes()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, SECRET_RESPONSE);
	assert(started);

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 2000, "secrets:pass:pass");
	agent_stop(&a);

	assert(err.code == SA_OK);
	assert(a.answered);
	assert(a.has_resource && !strcmp("pass", a.resource) && !strcmp("pass", a.key));
}

void test_sa_secret_get_bytes_bad_address()
{
	// bad ip
	sa_err err = fetch("256.0.0.0", "3005", NULL, false, 2000, "secrets:pass:pass");

	assert(err.code == SA_FAILED_BAD_CONFIG);
}

void test_sa_secret_get_bytes_bad_port()
{
	// bad port
	sa_err err = fetch("127.0.0.1", "0", NULL, false, 2000, "secrets:pass:pass");

	assert(err.code == SA_FAILED_BAD_CONFIG);
}

void test_sa_secret_get_bytes_bad_secret()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, ERROR_RESPONSE);
	assert(started);

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 1000, "secrets:pass:fakesecret");
	agent_stop(&a);

	assert(err.code == SA_FAILED_BAD_REQUEST);
	assert(a.has_resource && !strcmp("pass", a.resource) && !strcmp("fakesecret", a.key));
}

void test_sa_secret_get_bytes_missing_resource_name()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, ERROR_RESPONSE);
	assert(started);

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 1000, "secrets:pass");
	agent_stop(&a);

	assert(err.code == SA_FAILED_BAD_REQUEST);
	assert(!a.has_resource && !strcmp("pass", a.key));
}

void test_request_resource_with_colons()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, SECRET_RESPONSE);
	assert(started);

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 2000, "secrets:a:b:pass");
	agent_stop(&a);

	assert(err.code == SA_OK);
	assert(a.has_resource && !strcmp("a:b", a.resource) && !strcmp("pass", a.key));
}

void test_request_escaping()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, SECRET_RESPONSE);
	assert(started);

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 2000, "secrets:a\"b\\c:d\"e\\f");
	agent_stop(&a);

	assert(err.code == SA_OK);
	assert(a.has_resource && !strcmp("a\"b\\c", a.resource) && !strcmp("d\"e\\f", a.key));
}

static void
truncated_reply_case(const char* cert, size_t cut_at, size_t chunk_len)
{
	bool tls = cert != NULL;
	size_t body_len = strlen(SECRET_RESPONSE);
	bool in_header = cut_at < SA_HEADER_SIZE;

	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", cert, SECRET_RESPONSE);
	assert(started);
	a.truncate_reply_at = cut_at;
	a.chunk_len = chunk_len;

	g_log[0] = 0;
	sa_err err = fetch("127.0.0.1", a.port, tls ? "ca" : NULL, tls, 2000, "secrets:pass:pass");
	agent_stop(&a);

	char closed_line[128];
	snprintf(closed_line, sizeof(closed_line), "ERR: socket closed after %zu of %zu bytes",
			in_header ? cut_at : cut_at - SA_HEADER_SIZE, in_header ? (size_t)SA_HEADER_SIZE : body_len);

	const char* read_line = in_header ? "ERR: failed reading secret header" : "ERR: failed reading secret";
	const char* const expected[] = {
		tls ? "ERR: SSL_read*" : closed_line,
		read_line,
		"ERR: failed to get secret response"
	};

	char want[256];
	snprintf(want, sizeof(want), "%s\n%s\n", tls ? "" : closed_line, read_line);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(strstr(g_log, want) != NULL);
	assert_log_lines(expected, sizeof(expected) / sizeof(expected[0]));
}

// The agent closes the connection partway through the header, at its end, partway through
// the body and one byte short of the end, over plain TCP and TLS, sending it whole or in pieces.
void test_truncated_reply()
{
	size_t body_len = strlen(SECRET_RESPONSE);
	size_t cut_at[] = { 4, SA_HEADER_SIZE, SA_HEADER_SIZE + 10, SA_HEADER_SIZE + body_len - 1 };
	const char* certs[] = { NULL, "agent" };
	size_t chunk_lens[] = { 0, 3 };

	for (size_t c = 0; c < sizeof(certs) / sizeof(certs[0]); c++) {
		for (size_t i = 0; i < sizeof(cut_at) / sizeof(cut_at[0]); i++) {
			for (size_t k = 0; k < sizeof(chunk_lens) / sizeof(chunk_lens[0]); k++) {
				truncated_reply_case(certs[c], cut_at[i], chunk_lens[k]);
			}
		}
	}
}

// The agent sends a header with a zero-length body. Only the bad JSON is reported, not a read error.
void test_empty_reply()
{
	const char* certs[] = { NULL, "agent" };
	const char* const expected[] = {
		"ERR: failed to parse response JSON line *",
		"ERR: unable to fetch secret"
	};

	for (size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++) {
		bool tls = certs[i] != NULL;
		fake_agent a;
		bool started = agent_start(&a, "127.0.0.1", certs[i], "");
		assert(started);

		g_log[0] = 0;
		sa_err err = fetch("127.0.0.1", a.port, tls ? "ca" : NULL, tls, 2000, "secrets:pass:pass");
		agent_stop(&a);

		assert(err.code == SA_FAILED_BAD_REQUEST);
		assert(strstr(g_log, "ERR: failed to parse response JSON line") != NULL);
		assert_log_lines(expected, sizeof(expected) / sizeof(expected[0]));
	}
}

// The agent closes right after a full reply. Repeated so the close races the client's last read.
void test_success_logs_nothing()
{
	const char* certs[] = { NULL, "agent" };

	for (size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++) {
		for (int run = 0; run < 25; run++) {
			bool tls = certs[i] != NULL;
			fake_agent a;
			bool started = agent_start(&a, "127.0.0.1", certs[i], SECRET_RESPONSE);
			assert(started);

			g_log[0] = 0;
			sa_err err = fetch("127.0.0.1", a.port, tls ? "ca" : NULL, tls, 2000, "secrets:pass:pass");
			agent_stop(&a);

			assert(err.code == SA_OK);
			assert(a.answered);
			assert(g_log[0] == '\0');
		}
	}
}

// The agent writes its reply a few bytes at a time, so the client puts it together from several reads.
void test_reply_in_pieces()
{
	const char* certs[] = { NULL, "agent" };

	for (size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++) {
		bool tls = certs[i] != NULL;
		fake_agent a;
		bool started = agent_start(&a, "127.0.0.1", certs[i], SECRET_RESPONSE);
		assert(started);
		a.chunk_len = 5;

		g_log[0] = 0;
		g_client_reads = 0;
		g_count_reads = true;
		sa_err err = fetch("127.0.0.1", a.port, tls ? "ca" : NULL, tls, 2000, "secrets:pass:pass");
		g_count_reads = false;
		agent_stop(&a);

		printf("client reads: %d\n", g_client_reads);
		assert(err.code == SA_OK);
		assert(a.answered);
		assert(g_log[0] == '\0');
		assert(tls || g_client_reads > 2);
	}
}

// The agent keeps the connection open after replying. The client returns once it has the reply,
// without waiting for the agent to close, including when the body is empty.
void test_reply_held_open()
{
	const char* responses[] = { SECRET_RESPONSE, "" };
	const char* certs[] = { NULL, "agent" };
	const char* const empty_lines[] = {
		"ERR: failed to parse response JSON line *",
		"ERR: unable to fetch secret"
	};

	for (size_t r = 0; r < sizeof(responses) / sizeof(responses[0]); r++) {
		for (size_t i = 0; i < sizeof(certs) / sizeof(certs[0]); i++) {
			bool tls = certs[i] != NULL;
			fake_agent a;
			bool started = agent_start(&a, "127.0.0.1", certs[i], responses[r]);
			assert(started);
			a.hold_open_ms = HOLD_OPEN_MS;

			g_log[0] = 0;
			sa_err err;
			uint64_t elapsed;
			timed_fetch("127.0.0.1", a.port, tls ? "ca" : NULL, tls, 2 * HOLD_OPEN_MS, &err, &elapsed);
			agent_stop(&a);

			bool empty = responses[r][0] == '\0';

			assert(err.code == (empty ? SA_FAILED_BAD_REQUEST : SA_OK));
			assert(elapsed < HOLD_OPEN_MS / 2);
			assert(empty || g_log[0] == '\0');
			assert_log_lines(empty_lines, sizeof(empty_lines) / sizeof(empty_lines[0]));
		}
	}
}

// The agent rejects the oversized request and closes the connection while it is still being written.
// The 16 MB key is larger than the default stack, so this also checks the request is not built there.
void test_request_write_failure_log()
{
	const char* prefix = "secrets:res:";
	size_t key_len = 16 * 1024 * 1024;
	char* path = malloc(strlen(prefix) + key_len + 1);
	strcpy(path, prefix);
	memset(path + strlen(prefix), 'K', key_len);
	path[strlen(prefix) + key_len] = '\0';

	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, SECRET_RESPONSE);
	assert(started);

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 2000, path);
	agent_stop(&a);
	free(path);

	const char* const expected[] = {
		"ERR: socket write failed, return value: -1, errno: *",
		"ERR: socket poll failed on write, return value: *",
		"ERR: no sockets ready, revent: *",
		"ERR: failed asking for secret",
		"ERR: failed to get secret response"
	};

	assert(err.code != SA_OK);
	assert(!a.answered);
	assert(strstr(g_log, "ERR: failed asking for secret\n") != NULL);
	assert(strstr(g_log, "KKKK") == NULL);
	assert(strstr(g_log, "\x51\xde\xc1\xcc") == NULL);
	assert_log_lines(expected, sizeof(expected) / sizeof(expected[0]));
}

void test_sa_secret_get_bytes_tls()
{
	tls_case("127.0.0.1", "agent", "localhost", "ca", X509_V_OK, "localhost");
}

void test_tls_ipv4_literal()
{
	tls_case("127.0.0.1", "agent", "127.0.0.1", "ca", X509_V_OK, "");
}

void test_tls_ipv6_literal()
{
	tls_case("::1", "agent", "::1", "ca", X509_V_OK, "");
}

void test_tls_ipv6_literal_bracketed_rejected()
{
	sa_err err = fetch("[::1]", "3005", "ca", true, 3000, "secrets:pass:pass");

	assert(err.code == SA_FAILED_BAD_CONFIG);
}

void test_tls_unrelated_ca()
{
	tls_case("127.0.0.1", "agent", "localhost", "other-ca",
			X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, NULL);
}

void test_tls_no_ca()
{
	tls_case("127.0.0.1", "agent", "localhost", NULL,
			X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, NULL);
}

void test_tls_hostname_mismatch()
{
	tls_case("127.0.0.1", "wrong-name", "localhost", "ca", X509_V_ERR_HOSTNAME_MISMATCH, NULL);
}

void test_tls_ip_not_in_san()
{
	tls_case("127.0.0.1", "wrong-name", "127.0.0.1", "ca", X509_V_ERR_IP_ADDRESS_MISMATCH, NULL);
}

void test_connect_timeout_blackhole()
{
	blackhole b;

	if (!blackhole_start(&b)) {
		skip("no address that drops SYNs found");
		return;
	}

	printf("blackhole: %s:%s\n", b.addr, b.port);

	sa_err err;
	uint64_t elapsed;
	timed_fetch(b.addr, b.port, NULL, false, CONNECT_TIMEOUT_MS, &err, &elapsed);

	sa_err tls_err;
	uint64_t tls_elapsed;
	timed_fetch(b.addr, b.port, "ca", true, CONNECT_TIMEOUT_MS, &tls_err, &tls_elapsed);

	blackhole_stop(&b);

	assert(err.code == SA_FAILED_TIMEOUT && tls_err.code == SA_FAILED_TIMEOUT);
	assert(elapsed >= CONNECT_TIMEOUT_MS - 10 && elapsed < CONNECT_TIMEOUT_MS + TIMING_MARGIN_MS);
	assert(tls_elapsed >= CONNECT_TIMEOUT_MS - 10 && tls_elapsed < CONNECT_TIMEOUT_MS + TIMING_MARGIN_MS);
	assert(strstr(g_log, "ERR: connect timed out\n") != NULL);
}

// TEST-NET-1 is either blackholed or unreachable, depending on the network.
void test_connect_unroutable_address()
{
	sa_err err;
	uint64_t elapsed;
	timed_fetch("192.0.2.1", "3005", NULL, false, CONNECT_TIMEOUT_MS, &err, &elapsed);

	assert(err.code == SA_FAILED_TIMEOUT || err.code == SA_FAILED_INTERNAL);
	assert(elapsed < CONNECT_TIMEOUT_MS + TIMING_MARGIN_MS);
}

void test_connect_refused_fails_fast()
{
	char port[8];
	int lfd = listen_on("127.0.0.1", 1, port, sizeof(port));
	assert(lfd >= 0);
	close(lfd);

	sa_err err;
	uint64_t elapsed;
	timed_fetch("127.0.0.1", port, NULL, false, 5000, &err, &elapsed);

	char line[128];
	snprintf(line, sizeof(line), "ERR: connect failed, errno: %d\n", ECONNREFUSED);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(elapsed < TIMING_MARGIN_MS);
	assert(strstr(g_log, line) != NULL);
}

// The deadline passes while the first address is refused, so the others are never tried.
void test_connect_deadline_after_refused()
{
	struct addrinfo hints;
	struct addrinfo* res;
	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;

	if (getaddrinfo("localhost", NULL, &hints, &res) != 0) {
		skip("localhost does not resolve");
		return;
	}

	bool several = res->ai_next != NULL;
	freeaddrinfo(res);

	if (!several) {
		skip("localhost resolves to one address");
		return;
	}

	char port[8];
	int lfd = listen_on("127.0.0.1", 1, port, sizeof(port));
	assert(lfd >= 0);
	close(lfd);

	sa_err err;
	uint64_t elapsed;

	g_delayed_sockets = 0;
	g_socket_delay_ms = 300;
	timed_fetch("localhost", port, NULL, false, 200, &err, &elapsed);
	g_socket_delay_ms = 0;

	assert(g_delayed_sockets == 1);
	assert(err.code == SA_FAILED_TIMEOUT);
	assert(strstr(g_log, "ERR: connect timed out\n") != NULL);
}

// 0 leaves no time to dial, so a refused port still reports a timeout.
void test_zero_timeout()
{
	char port[8];
	int lfd = listen_on("127.0.0.1", 1, port, sizeof(port));
	assert(lfd >= 0);
	close(lfd);

	sa_err err;
	uint64_t elapsed;
	timed_fetch("127.0.0.1", port, NULL, false, 0, &err, &elapsed);

	assert(err.code == SA_FAILED_TIMEOUT);
	assert(elapsed < TIMING_MARGIN_MS);
	assert(strstr(g_log, "ERR: connect timed out\n") != NULL);
}

// The agent answers after the 1000 ms default, so a negative timeout must mean no limit.
void test_negative_timeout()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", "agent", SECRET_RESPONSE);
	assert(started);
	a.delay_ms = 1200;

	sa_err err;
	uint64_t elapsed;
	timed_fetch("127.0.0.1", a.port, "ca", true, -1, &err, &elapsed);
	agent_stop(&a);

	assert(err.code == SA_OK);
	assert(a.answered);
	assert(elapsed >= 1200);
}

void test_tls_handshake_timeout()
{
	char port[8];
	int lfd = listen_on("127.0.0.1", 8, port, sizeof(port));
	assert(lfd >= 0);

	sa_err err;
	uint64_t elapsed;
	timed_fetch("127.0.0.1", port, "ca", true, CONNECT_TIMEOUT_MS, &err, &elapsed);

	close(lfd);

	const char* const expected[] = {
		"ERR: socket poll timed out",
		"ERR: socket poll failed on tls connect, return value: 4, revent: 0",
		"ERR: tls connection failed: 4",
		"ERR: failed to create socket"
	};

	assert(err.code == SA_FAILED_TIMEOUT);
	assert(elapsed >= CONNECT_TIMEOUT_MS - 10 && elapsed < CONNECT_TIMEOUT_MS + TIMING_MARGIN_MS);
	assert_log_lines(expected, sizeof(expected) / sizeof(expected[0]));
}

// A poll timeout sets no errno, so the lines logged after it must not print one.
static void
read_timeout_case(const char* cert, const char* poll_line)
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", cert, SECRET_RESPONSE);
	assert(started);
	a.delay_ms = 600;

	g_log[0] = 0;
	sa_err err = fetch("127.0.0.1", a.port, cert != NULL ? "ca" : NULL, cert != NULL, 200,
			"secrets:pass:pass");
	agent_stop(&a);

	const char* const expected[] = {
		"ERR: socket poll timed out",
		poll_line,
		"ERR: failed reading secret header",
		"ERR: failed to get secret response"
	};

	assert(err.code == SA_FAILED_TIMEOUT);
	assert_log_lines(expected, sizeof(expected) / sizeof(expected[0]));
}

void test_read_timeout_log()
{
	read_timeout_case(NULL, "ERR: socket poll failed on read, return value: 4, revent: 0");
	read_timeout_case("agent", "ERR: socket poll failed on tls read, return value: 4, revent: 0");
}

void test_bad_response_not_logged()
{
	const char* responses[] = {
		"{\"SecretValue\":\"" LEAK_SECRET_B64,
		"{\"SecretValue\":\"" LEAK_SECRET_B64 "\\q\"}",
		"\"" LEAK_SECRET_B64 "\"",
	};

	for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
		fake_agent a;
		bool started = agent_start(&a, "127.0.0.1", NULL, responses[i]);
		assert(started);

		g_log[0] = 0;
		sa_err err = fetch("127.0.0.1", a.port, NULL, false, 2000, "secrets:pass:pass");
		agent_stop(&a);

		assert(err.code == SA_FAILED_BAD_REQUEST);
		assert(strstr(g_log, "ERR: failed to parse response JSON line") != NULL);
		assert(strstr(g_log, "czNjcjN0") == NULL);
		assert(strstr(g_log, LEAK_SECRET_B64) == NULL);
		assert(strstr(g_log, LEAK_SECRET) == NULL);
	}
}

void test_connect_eintr()
{
	blackhole b;

	if (!blackhole_start(&b)) {
		skip("no address that drops SYNs found");
		return;
	}

	pthread_t t;
	struct sigaction old;
	sa_err err;
	uint64_t elapsed;

	kicker_start(&t, &old);
	timed_fetch(b.addr, b.port, NULL, false, CONNECT_TIMEOUT_MS, &err, &elapsed);
	kicker_stop(t, &old);
	blackhole_stop(&b);

	assert(err.code == SA_FAILED_TIMEOUT);
	assert(elapsed >= CONNECT_TIMEOUT_MS - 10 && elapsed < CONNECT_TIMEOUT_MS + TIMING_MARGIN_MS);
	assert(g_signals > 1);
}

void test_tls_handshake_eintr()
{
	char port[8];
	int lfd = listen_on("127.0.0.1", 8, port, sizeof(port));
	assert(lfd >= 0);

	pthread_t t;
	struct sigaction old;
	sa_err err;
	uint64_t elapsed;

	kicker_start(&t, &old);
	timed_fetch("127.0.0.1", port, "ca", true, CONNECT_TIMEOUT_MS, &err, &elapsed);
	kicker_stop(t, &old);
	close(lfd);

	assert(err.code == SA_FAILED_TIMEOUT);
	assert(elapsed >= CONNECT_TIMEOUT_MS - 10 && elapsed < CONNECT_TIMEOUT_MS + TIMING_MARGIN_MS);
	assert(g_signals > 1);
}

void test_read_eintr()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", "agent", SECRET_RESPONSE);
	assert(started);
	a.delay_ms = 300;

	pthread_t t;
	struct sigaction old;
	sa_err err;
	uint64_t elapsed;

	kicker_start(&t, &old);
	timed_fetch("127.0.0.1", a.port, "ca", true, 2000, &err, &elapsed);
	kicker_stop(t, &old);
	agent_stop(&a);

	assert(err.code == SA_OK);
	assert(a.answered);
	assert(g_signals > 1);
}

// A host name that can't match a certificate, such as one with a scope or a
// trailing dot, is refused. Some OpenSSL releases, as on the macos-15 runner,
// refuse the name when it's set; others, such as 3.0, take it and the
// certificate doesn't match. Either way the connection is refused. With fetch
// set, the name is connected to through the agent at 127.0.0.1, so it must
// resolve there.
static void
peer_name_refused(const char* host, bool fetch_it)
{
	fake_agent a;
	sa_err err;
	g_log[0] = 0;

	if (fetch_it) {
		bool started = agent_start(&a, "127.0.0.1", "agent", SECRET_RESPONSE);
		assert(started);
		err = fetch(host, a.port, "ca", true, 3000, "secrets:pass:pass");
		agent_stop(&a);
	}
	else {
		err = handshake_as(host, "agent", &a);
	}

	char set_line[256];
	snprintf(set_line, sizeof(set_line), "ERR: unable to set TLS peer name: %s\n", host);

	char verify_line[256];
	snprintf(verify_line, sizeof(verify_line),
			"ERR: SSL_connect certificate verify failed: %s (%ld)\n",
			X509_verify_cert_error_string(X509_V_ERR_HOSTNAME_MISMATCH),
			(long)X509_V_ERR_HOSTNAME_MISMATCH);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(!a.answered);
	assert(strstr(g_log, set_line) != NULL || strstr(g_log, verify_line) != NULL);
}

void test_tls_peer_name_forms()
{
	handshake_case("localhost", "agent", X509_V_OK, "localhost");
	handshake_case("127.0.0.1", "agent", X509_V_OK, "");
	handshake_case("::1", "agent", X509_V_OK, "");
	handshake_case("::ffff:127.0.0.1", "agent", X509_V_ERR_IP_ADDRESS_MISMATCH, NULL);
	peer_name_refused("127.0.0.1%lo", false);
	peer_name_refused("localhost%lo", false);
}

// A name with a trailing dot is checked as a DNS name as is, so it does not match.
void test_tls_trailing_dot()
{
	peer_name_refused("localhost.", false);
	peer_name_refused("127.0.0.1.", false);

	// "127.0.0.1." is not numeric to getaddrinfo, so resolving it depends on DNS.
	struct addrinfo* res;

	if (getaddrinfo("127.0.0.1.", NULL, NULL, &res) != 0) {
		skip("the resolver does not resolve 127.0.0.1.");
		return;
	}

	freeaddrinfo(res);
	peer_name_refused("127.0.0.1.", true);
}

// An IPv6 literal with a zone is not an IP literal to the certificate check, so TLS fails.
// OpenSSL 3 rejects it as a peer name, older versions report a hostname mismatch.
static void
scoped_ipv6_fails(const char* listen_ip, const char* addr, const char* cert)
{
	fake_agent a;
	sa_err err;

	if (listen_ip == NULL) {
		err = handshake_as(addr, cert, &a);
	}
	else {
		bool started = agent_start(&a, listen_ip, cert, SECRET_RESPONSE);
		assert(started);
		err = fetch(addr, a.port, "ca", true, 3000, "secrets:pass:pass");
		agent_stop(&a);
	}

	assert(err.code == SA_FAILED_INTERNAL);
	assert(!a.answered);
}

void test_tls_scoped_ipv6()
{
	scoped_ipv6_fails(NULL, "fe80::1%lo0", "agent");
	scoped_ipv6_fails(NULL, "fe80::1%lo0", "wrong-name");
}

// Needs fe80::1 on the loopback interface, which macOS has by default.
void test_tls_scoped_ipv6_connect()
{
	char ifname[IF_NAMESIZE];
	char ip[64];
	char bracketed[sizeof(ip) + 2];
	char port[8];

	if (if_indextoname(1, ifname) == NULL) {
		ifname[0] = '\0';
	}

	snprintf(ip, sizeof(ip), "fe80::1%%%s", ifname);
	snprintf(bracketed, sizeof(bracketed), "[%s]", ip);

	int lfd = listen_on(ip, 1, port, sizeof(port));

	if (lfd < 0) {
		skip("cannot listen on %s", ip);
		return;
	}

	close(lfd);
	scoped_ipv6_fails(ip, ip, "agent");
	scoped_ipv6_fails(ip, ip, "wrong-name");

	sa_err err = fetch(bracketed, port, "ca", true, 3000, "secrets:pass:pass");
	assert(err.code == SA_FAILED_BAD_CONFIG);
}

void test_tls_partial_wildcard()
{
	handshake_case("ab.example.test", "partial", X509_V_ERR_HOSTNAME_MISMATCH, NULL);
}

// glibc dials 010.0.0.1 as 8.0.0.1, so a certificate for 10.0.0.1 must not match it.
void test_tls_octal_ipv4()
{
	handshake_case("10.0.0.1", "ip-only", X509_V_OK, "");

	fake_agent a;
	sa_err err = handshake_as("010.0.0.1", "ip-only", &a);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(!a.answered);
}

void test_tls_ignores_system_trust_store()
{
	char ca_file[1024];
	snprintf(ca_file, sizeof(ca_file), "%s/ca.pem", g_cert_dir);
	setenv("SSL_CERT_FILE", ca_file, 1);
	setenv("SSL_CERT_DIR", g_cert_dir, 1);

	tls_case("127.0.0.1", "agent", "localhost", "other-ca",
			X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, NULL);
	tls_case("127.0.0.1", "agent", "localhost", NULL,
			X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, NULL);

	unsetenv("SSL_CERT_FILE");
	unsetenv("SSL_CERT_DIR");
}

typedef struct trickle_s {
	int lfd;
	char port[8];
	const char* upstream_port;
	pthread_t thread;
} trickle;

// Passes the client's bytes on at once, but the agent's 128 bytes every 40 ms.
static void*
trickle_serve(void* arg)
{
	trickle* t = (trickle*)arg;
	struct pollfd lp = {
		.fd = t->lfd,
		.events = POLLIN
	};

	if (poll(&lp, 1, 5000) != 1) {
		return NULL;
	}

	int c = accept(t->lfd, NULL, NULL);
	int u = socket(AF_INET, SOCK_STREAM, 0);

	struct sockaddr_in sin;
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons((uint16_t)atoi(t->upstream_port));
	inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

	if (c >= 0 && u >= 0 && connect(u, (struct sockaddr*)&sin, sizeof(sin)) == 0) {
		struct pollfd p[2] = {
			{ .fd = c, .events = POLLIN },
			{ .fd = u, .events = POLLIN }
		};
		char buf[4096];

		while (poll(p, 2, 5000) > 0) {
			if (p[0].revents != 0) {
				ssize_t n = read(c, buf, sizeof(buf));

				if (n <= 0 || write(u, buf, (size_t)n) != n) {
					break;
				}
			}

			if (p[1].revents != 0) {
				ssize_t n = read(u, buf, 128);

				if (n <= 0) {
					break;
				}

				usleep(40000);

				if (write(c, buf, (size_t)n) != n) {
					break;
				}
			}
		}
	}

	close(c);
	close(u);
	return NULL;
}

// Each byte of the handshake arrives well within the timeout. Each wait gets its own timeout,
// so the handshake completes although it takes longer than the timeout as a whole.
void test_tls_handshake_wait_timeout()
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", "agent", SECRET_RESPONSE);
	assert(started);

	trickle t;
	t.lfd = listen_on("127.0.0.1", 8, t.port, sizeof(t.port));
	t.upstream_port = a.port;
	assert(t.lfd >= 0);

	int rv = pthread_create(&t.thread, NULL, trickle_serve, &t);
	assert(rv == 0);

	sa_err err;
	uint64_t elapsed;
	timed_fetch("127.0.0.1", t.port, "ca", true, CONNECT_TIMEOUT_MS, &err, &elapsed);

	pthread_join(t.thread, NULL);
	close(t.lfd);
	agent_stop(&a);

	assert(err.code == SA_OK);
	assert(elapsed > CONNECT_TIMEOUT_MS);
	assert(a.answered);
}

// Connecting takes 400 ms of the 800 ms timeout. The handshake wait still gets the full 800 ms.
void test_tls_handshake_after_slow_connect()
{
	char port[8];
	int lfd = listen_on("127.0.0.1", 8, port, sizeof(port));
	assert(lfd >= 0);

	sa_err err;
	uint64_t elapsed;

	g_delayed_sockets = 0;
	g_socket_delay_ms = 400;
	timed_fetch("127.0.0.1", port, "ca", true, 800, &err, &elapsed);
	g_socket_delay_ms = 0;
	close(lfd);

	// fails if the library's socket() calls bypass the wrapper, e.g. when linked as a shared library
	assert(g_delayed_sockets >= 1);
	assert(err.code == SA_FAILED_TIMEOUT);
	assert(elapsed >= 1190 && elapsed < 1200 + TIMING_MARGIN_MS);
	assert(strstr(g_log, "ERR: socket poll timed out\n") != NULL);
}

static int
count_fds()
{
	int n = 0;

	for (int fd = 0; fd < 1024; fd++) {
		if (fcntl(fd, F_GETFD) != -1) {
			n++;
		}
	}

	return n;
}

static void
failure_paths(blackhole* b)
{
	const char* path = "secrets:pass:pass";
	char port[8];
	int lfd = listen_on("127.0.0.1", 1, port, sizeof(port));
	assert(lfd >= 0);
	close(lfd);

	fetch("127.0.0.1", port, NULL, false, 1000, path);
	fetch("localhost", port, NULL, false, 1000, path);
	fetch("256.0.0.0", port, NULL, false, 1000, path);
	fetch("127.0.0.1", port, NULL, false, 0, path);

	lfd = listen_on("127.0.0.1", 8, port, sizeof(port));
	assert(lfd >= 0);
	fetch("127.0.0.1", port, "ca", true, 30, path);
	fetch_ca("127.0.0.1", port, "", true, 1000, path);
	close(lfd);

	tls_case("127.0.0.1", "wrong-name", "localhost", "ca", X509_V_ERR_HOSTNAME_MISMATCH, NULL);

	if (b != NULL) {
		fetch(b->addr, b->port, NULL, false, 30, path);
		fetch(b->addr, b->port, "ca", true, 30, path);
	}
}

void test_no_fd_leak()
{
	blackhole b;
	bool have_blackhole = blackhole_start(&b);

	// the first round opens anything OpenSSL keeps open
	failure_paths(have_blackhole ? &b : NULL);
	int before = count_fds();

	for (int i = 0; i < 10; i++) {
		failure_paths(have_blackhole ? &b : NULL);
	}

	int after = count_fds();

	if (have_blackhole) {
		blackhole_stop(&b);
	}

	printf("fds before: %d, after: %d\n", before, after);
	assert(after == before);
}

void test_sa_wipe()
{
	char buf[] = "abc";

	sa_wipe(buf, 3);
	assert(buf[0] == 0 && buf[1] == 0 && buf[2] == 0);
}

#if SA_TEST_SCAN_FREES
// Fetches WIPE_SECRET from a fake agent serving response_len bytes of response
// (strlen(response) if 0), cut short at truncate_at if it's not 0, and returns
// how many blocks freed meanwhile still held part of the secret or its base64.
static int
secret_frees(const char* cert, const char* response, size_t response_len, size_t truncate_at,
		bool ok)
{
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", cert, response);
	assert(started);
	a.response_len = response_len;
	a.truncate_reply_at = truncate_at;

	char* ca_string = cert != NULL ? readCertFile("ca") : NULL;
	sa_cfg cfg;
	sa_cfg_init(&cfg);
	cfg.addr = "127.0.0.1";
	cfg.port = a.port;
	cfg.timeout = 2000;
	cfg.tls.enabled = cert != NULL;
	cfg.tls.ca_string = ca_string;

	sa_client c;
	sa_client_init(&c, &cfg);
	sa_set_log_function(&mylog);
	sa_init_openssl();

	size_t size = 0;
	uint8_t* secret = NULL;

	g_secret_frees = 0;
	g_scan_frees = true;
	sa_err err = sa_secret_get_bytes(&c, "secrets:pass:pass", &secret, &size);

	if (err.code == SA_OK) {
		assert(size == sizeof(WIPE_SECRET) - 1);
		assert(memcmp(secret, WIPE_SECRET, size) == 0);
		sa_wipe(secret, size);
		free(secret);
	}

	g_scan_frees = false;
	agent_stop(&a);
	free(ca_string);

	assert((err.code == SA_OK) == ok);
	return g_secret_frees;
}
#endif

// No block the client frees still holds part of the secret or its base64: not
// the reply, not jansson's copies, not a reply cut short, a reply with a NUL
// byte, or a secret that isn't valid base64.
void test_secret_copies_wiped()
{
#if SA_TEST_SANITIZER
	skip("free() is not interposed under a sanitizer");
#elif ! SA_TEST_SCAN_FREES
	skip("free() can be interposed only on glibc");
#else
	// the check itself: a block freed as it is counts, and so does one that
	// holds only the tail of the base64, as a wipe of half a copy leaves it
	static const char* const freed_as_is[] = {
		WIPE_SECRET_B64,
		WIPE_SECRET_B64 + sizeof(WIPE_SECRET_B64) - 1 - 10
	};

	for (size_t i = 0; i < sizeof(freed_as_is) / sizeof(freed_as_is[0]); i++) {
		char* copy = strdup(freed_as_is[i]);
		g_secret_frees = 0;
		g_scan_frees = true;
		free(copy);
		g_scan_frees = false;
		assert(g_secret_frees == 1);
	}

	static const char nul_response[] = "{\"SecretValue\":\"" WIPE_SECRET_B64 "\"}\0";

	assert(secret_frees(NULL, WIPE_RESPONSE, 0, 0, true) == 0);
	assert(secret_frees(NULL, WIPE_RESPONSE, 0,
			SA_HEADER_SIZE + strlen(WIPE_RESPONSE) - 1, false) == 0);
	assert(secret_frees(NULL, nul_response, sizeof(nul_response) - 1, 0, false) == 0);
	assert(secret_frees(NULL, "{\"SecretValue\":\"" WIPE_SECRET_B64 "!\"}", 0, 0,
			false) == 0);
#endif
}

// Over TLS, no block the client frees still holds part of the secret or its
// base64, not OpenSSL's decrypted record either.
void test_tls_secret_copies_wiped()
{
#if SA_TEST_SANITIZER
	skip("free() is not interposed under a sanitizer");
#elif ! SA_TEST_SCAN_FREES
	skip("free() can be interposed only on glibc");
#elif !defined(SSL_OP_CLEANSE_PLAINTEXT)
	skip("OpenSSL has no SSL_OP_CLEANSE_PLAINTEXT");
#else
	assert(secret_frees("agent", WIPE_RESPONSE, 0, 0, true) == 0);
#endif
}

// A reply with a NUL byte isn't JSON, and is refused before it's parsed.
void test_reply_with_nul_refused()
{
	static const char response[] = "{\"SecretValue\":\"MTI3\0LjAuMC4x\"}";
	fake_agent a;
	bool started = agent_start(&a, "127.0.0.1", NULL, response);
	assert(started);
	a.response_len = sizeof(response) - 1;

	sa_err err = fetch("127.0.0.1", a.port, NULL, false, 2000, "secrets:pass:pass");
	agent_stop(&a);

	assert(err.code == SA_FAILED_INTERNAL);
	assert(strstr(g_log, "ERR: response contains a NUL byte\n") != NULL);
	// the reply wasn't empty
	assert(strstr(g_log, "empty secret json response") == NULL);
}

#define PARSE_ROUNDS 5000

static void*
parse_rounds(void* arg)
{
	(void)arg;

	for (int i = 0; i < PARSE_ROUNDS; i++) {
		size_t size = 0;
		uint8_t* secret = sa_parse_json(SECRET_RESPONSE, &size);

		assert(secret != NULL);
		assert(size == sizeof(SECRET) - 1);
		assert(memcmp(secret, SECRET, size) == 0);
		sa_wipe(secret, size);
		free(secret);
	}

	return NULL;
}

// sa_parse_json() swaps jansson's global allocator while it runs. Two threads
// parsing at once each get the secret, and leave jansson's allocator as it was.
void test_concurrent_parse()
{
	json_malloc_t malloc_before;
	json_free_t free_before;
	json_get_alloc_funcs(&malloc_before, &free_before);

	sa_set_log_function(&mylog);

	pthread_t threads[2];

	for (size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); i++) {
		int rv = pthread_create(&threads[i], NULL, parse_rounds, NULL);
		assert(rv == 0);
	}

	for (size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); i++) {
		int rv = pthread_join(threads[i], NULL);
		assert(rv == 0);
	}

	json_malloc_t malloc_after;
	json_free_t free_after;
	json_get_alloc_funcs(&malloc_after, &free_after);

	assert(malloc_after == malloc_before && free_after == free_before);
}

#define REQUEST_ROUNDS 2000
#define REQUEST_BODY "{\"Resource\":\"pass\",\"SecretKey\":\"pass\"}"

static volatile bool g_stop_parsing;

static void*
parse_until_stopped(void* arg)
{
	(void)arg;

	while (!g_stop_parsing) {
		size_t size = 0;
		uint8_t* secret = sa_parse_json(SECRET_RESPONSE, &size);

		assert(secret != NULL);
		assert(size == sizeof(SECRET) - 1);
		sa_wipe(secret, size);
		free(secret);
	}

	return NULL;
}

// sa_request_secret() builds the request with jansson. While other threads
// parse, and swap jansson's allocator, each request is still built and sent.
void test_request_during_parse()
{
	int sv[2];
	int rv = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
	assert(rv == 0);
	fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL) | O_NONBLOCK);

	sa_tls_cfg tls;
	sa_tls_cfg_init(&tls);

	sa_socket sock = {
		.fd = sv[0],
		.ssl = NULL,
		.tls_cfg = &tls
	};

	sa_set_log_function(&mylog);
	g_stop_parsing = false;

	pthread_t threads[2];

	for (size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); i++) {
		rv = pthread_create(&threads[i], NULL, parse_until_stopped, NULL);
		assert(rv == 0);
	}

	uint32_t reply_header[2] = { htonl(SA_MAGIC), htonl(sizeof(SECRET_RESPONSE) - 1) };
	char reply[sizeof(reply_header) + sizeof(SECRET_RESPONSE) - 1];
	memcpy(reply, reply_header, sizeof(reply_header));
	memcpy(reply + sizeof(reply_header), SECRET_RESPONSE, sizeof(SECRET_RESPONSE) - 1);

	for (int i = 0; i < REQUEST_ROUNDS; i++) {
		// the reply waits in the socket, so no agent thread uses jansson
		bool sent = agent_io(sv[1], NULL, reply, sizeof(reply), true);
		assert(sent);

		char* resp = NULL;
		sa_err err = sa_request_secret(&resp, &sock, "pass", 4, "pass", 4, 2000);

		assert(err.code == SA_OK);
		assert(strcmp(resp, SECRET_RESPONSE) == 0);
		free(resp);

		uint32_t req_header[2];
		char req[sizeof(REQUEST_BODY)];

		bool got = agent_io(sv[1], NULL, req_header, sizeof(req_header), false);
		assert(got);
		assert(ntohl(req_header[0]) == SA_MAGIC);
		assert(ntohl(req_header[1]) == sizeof(REQUEST_BODY) - 1);
		got = agent_io(sv[1], NULL, req, sizeof(REQUEST_BODY) - 1, false);
		assert(got);
		assert(memcmp(req, REQUEST_BODY, sizeof(REQUEST_BODY) - 1) == 0);
	}

	g_stop_parsing = true;

	for (size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); i++) {
		rv = pthread_join(threads[i], NULL);
		assert(rv == 0);
	}

	close(sv[0]);
	close(sv[1]);
	assert(g_log[0] == 0);
}

typedef void (*test_func)();

static void
on_watchdog(int sig)
{
	(void)sig;
	ssize_t rv = write(STDOUT_FILENO, g_timeout_msg, strlen(g_timeout_msg));
	(void)rv;
	abort();
}

void run_test(test_func f, char* name) {
	printf("\nRunning test: %s\n", name);
	g_test_name = name;
	snprintf(g_timeout_msg, sizeof(g_timeout_msg), "\nTIMED OUT after %d s: %s\n", TEST_TIMEOUT_S, name);
	g_log[0] = 0;
	alarm(TEST_TIMEOUT_S);
	f();
	alarm(0);
}

int main(int argc, char const *argv[])
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s <cert-dir from gen-certs.sh>\n", argv[0]);
		return 1;
	}

	g_cert_dir = argv[1];
	g_main_thread = pthread_self();
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGALRM, on_watchdog);

	run_test(&test_sa_secret_get_bytes, "test_sa_secret_get_bytes");
	run_test(&test_sa_secret_get_bytes_bad_address, "test_sa_secret_get_bytes_bad_address");
	run_test(&test_sa_secret_get_bytes_bad_port, "test_sa_secret_get_bytes_bad_port");
	run_test(&test_sa_secret_get_bytes_bad_secret, "test_sa_secret_get_bytes_bad_secret");
	run_test(&test_sa_secret_get_bytes_missing_resource_name, "test_sa_secret_get_bytes_missing_resource_name");
	run_test(&test_request_resource_with_colons, "test_request_resource_with_colons");
	run_test(&test_request_escaping, "test_request_escaping");
	run_test(&test_truncated_reply, "test_truncated_reply");
	run_test(&test_empty_reply, "test_empty_reply");
	run_test(&test_success_logs_nothing, "test_success_logs_nothing");
	run_test(&test_reply_in_pieces, "test_reply_in_pieces");
	run_test(&test_reply_held_open, "test_reply_held_open");
	run_test(&test_request_write_failure_log, "test_request_write_failure_log");
	run_test(&test_sa_secret_get_bytes_tls, "test_sa_secret_get_bytes_tls");
	run_test(&test_tls_ipv4_literal, "test_tls_ipv4_literal");
	run_test(&test_tls_ipv6_literal, "test_tls_ipv6_literal");
	run_test(&test_tls_ipv6_literal_bracketed_rejected, "test_tls_ipv6_literal_bracketed_rejected");
	run_test(&test_tls_unrelated_ca, "test_tls_unrelated_ca");
	run_test(&test_tls_no_ca, "test_tls_no_ca");
	run_test(&test_tls_hostname_mismatch, "test_tls_hostname_mismatch");
	run_test(&test_tls_ip_not_in_san, "test_tls_ip_not_in_san");
	run_test(&test_tls_peer_name_forms, "test_tls_peer_name_forms");
	run_test(&test_tls_trailing_dot, "test_tls_trailing_dot");
	run_test(&test_tls_scoped_ipv6, "test_tls_scoped_ipv6");
	run_test(&test_tls_scoped_ipv6_connect, "test_tls_scoped_ipv6_connect");
	run_test(&test_tls_partial_wildcard, "test_tls_partial_wildcard");
	run_test(&test_tls_octal_ipv4, "test_tls_octal_ipv4");
	run_test(&test_tls_ignores_system_trust_store, "test_tls_ignores_system_trust_store");
	run_test(&test_connect_timeout_blackhole, "test_connect_timeout_blackhole");
	run_test(&test_connect_unroutable_address, "test_connect_unroutable_address");
	run_test(&test_connect_refused_fails_fast, "test_connect_refused_fails_fast");
	run_test(&test_connect_deadline_after_refused, "test_connect_deadline_after_refused");
	run_test(&test_zero_timeout, "test_zero_timeout");
	run_test(&test_negative_timeout, "test_negative_timeout");
	run_test(&test_tls_handshake_timeout, "test_tls_handshake_timeout");
	run_test(&test_read_timeout_log, "test_read_timeout_log");
	run_test(&test_bad_response_not_logged, "test_bad_response_not_logged");
	run_test(&test_connect_eintr, "test_connect_eintr");
	run_test(&test_tls_handshake_eintr, "test_tls_handshake_eintr");
	run_test(&test_read_eintr, "test_read_eintr");
	run_test(&test_tls_handshake_wait_timeout, "test_tls_handshake_wait_timeout");
	run_test(&test_tls_handshake_after_slow_connect, "test_tls_handshake_after_slow_connect");
	run_test(&test_no_fd_leak, "test_no_fd_leak");
	run_test(&test_sa_wipe, "test_sa_wipe");
	run_test(&test_secret_copies_wiped, "test_secret_copies_wiped");
	run_test(&test_tls_secret_copies_wiped, "test_tls_secret_copies_wiped");
	run_test(&test_reply_with_nul_refused, "test_reply_with_nul_refused");
	run_test(&test_concurrent_parse, "test_concurrent_parse");
	run_test(&test_request_during_parse, "test_request_during_parse");

	printf("TESTS SUCCEEDED%s%s\n", g_skipped[0] != '\0' ? ", skipped: " : "", g_skipped);

	return 0;
}
