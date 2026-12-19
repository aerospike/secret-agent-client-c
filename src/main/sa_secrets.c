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

//==========================================================
// Includes.
//

#include "sa_b64.h"
#include "sa_error.h"
#include "sa_secrets.h"
#include "sa_socket.h"
#include "sa_logging.h"

#include <arpa/inet.h>
#include <errno.h>
#include <unistd.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <pthread.h>

#include "jansson.h"


//==========================================================
// Typedefs & constants.
//

#define SA_HEADER_SIZE 8
#define SA_MAGIC 0x51dec1cc // "sidekick" in hexspeak
#define SA_MAX_RECV_JSON_SIZE (100 * 1024) // 100KB

//==========================================================
// Globals.
//

static const char TRAILING_WHITESPACE[] = " \t\n\r\f\v";

// While sa_parse_json() runs, jansson allocates through these, which keep each
// block's size in a header in front of it, so that every block jansson frees
// is wiped first: its lexer buffers and its string values hold the secret in
// base64. The header keeps the block's alignment.
#define SA_ALLOC_HEADER 16

static json_malloc_t g_prev_malloc;
static json_free_t g_prev_free;

// Serializes the library's own use of jansson, so that no fetch swaps the
// allocator while another allocates or frees.
static pthread_mutex_t g_json_lock = PTHREAD_MUTEX_INITIALIZER;

//==========================================================
// Forward declarations.
//

static void* wiping_malloc(size_t size);
static void wiping_free(void* ptr);
static uint8_t* parse_json(const char* json_buf, size_t* size_r);

//==========================================================
// Public API.
//

sa_err
sa_request_secret(char** resp, sa_socket* sock, const char* rsrc_substr, uint32_t rsrc_substr_len,
		const char* secret_key, uint32_t secret_key_len, int timeout_ms)
{
	sa_err err;
	err.code = SA_OK;

	pthread_mutex_lock(&g_json_lock);

	json_t* doc = rsrc_substr_len == 0 ?
			json_pack("{s:s%}", "SecretKey", secret_key, (size_t)secret_key_len) :
			json_pack("{s:s%, s:s%}", "Resource", rsrc_substr, (size_t)rsrc_substr_len,
					"SecretKey", secret_key, (size_t)secret_key_len);
	char* json = doc != NULL ? json_dumps(doc, JSON_COMPACT) : NULL;
	json_decref(doc);

	pthread_mutex_unlock(&g_json_lock);

	if (json == NULL) {
		sa_g_log_function("ERR: failed to build request JSON");
		err.code = SA_FAILED_BAD_REQUEST;
		return err;
	}

	uint32_t json_sz = (uint32_t)strlen(json);
	char* req = malloc(SA_HEADER_SIZE + json_sz);

	if (req == NULL) {
		free(json);
		sa_g_log_function("ERR: could not allocate memory for request");
		err.code = SA_FAILED_INTERNAL;
		return err;
	}

	*(uint32_t*)&req[0] = htonl(SA_MAGIC);
	*(uint32_t*)&req[4] = htonl(json_sz);
	memcpy(&req[SA_HEADER_SIZE], json, json_sz);
	free(json);

	err = sa_write_n_bytes(sock, SA_HEADER_SIZE + json_sz, req, timeout_ms);
	free(req);

	if (err.code != SA_OK) {
		sa_g_log_function("ERR: failed asking for secret");
		return err;
	}

	char header[SA_HEADER_SIZE];

	err = sa_read_n_bytes(sock, SA_HEADER_SIZE, header, timeout_ms);
	if (err.code != SA_OK) {
		sa_g_log_function("ERR: failed reading secret header");
		return err;
	}

	uint32_t recv_magic = ntohl(*(uint32_t*)&header[0]);

	if (recv_magic != SA_MAGIC) {
		sa_g_log_function("ERR: bad magic");
		err.code = SA_FAILED_INTERNAL;
		return err;
	}

	uint32_t recv_json_sz = ntohl(*(uint32_t*)&header[4]);

	if (recv_json_sz > SA_MAX_RECV_JSON_SIZE) {
		sa_g_log_function("ERR: response too big");
		err.code = SA_FAILED_INTERNAL;
		return err;
	}

	char *recv_json = malloc(recv_json_sz + 1);

	if (recv_json == NULL) {
		sa_g_log_function("ERR: could not allocate memory for response");
		err.code = SA_FAILED_INTERNAL;
		return err;
	}

	err = sa_read_n_bytes(sock, recv_json_sz, recv_json, timeout_ms);
	if (err.code != SA_OK) {
		sa_g_log_function("ERR: failed reading secret");
		sa_wipe(recv_json, recv_json_sz + 1);
		free(recv_json);
		return err;
	}

	// JSON has no NUL byte, and the caller wipes the reply up to its first one
	if (memchr(recv_json, '\0', recv_json_sz) != NULL) {
		sa_g_log_function("ERR: response contains a NUL byte");
		sa_wipe(recv_json, recv_json_sz + 1);
		free(recv_json);
		err.code = SA_FAILED_INTERNAL;
		return err;
	}

	recv_json[recv_json_sz] = '\0';
	*resp = recv_json;

	return err;
}

// jansson's allocator is global: the library serializes its own use of jansson,
// and nothing else in the process may use jansson while a secret is fetched.
uint8_t*
sa_parse_json(const char* json_buf, size_t* size_r)
{
	if (json_buf == NULL) {
		return NULL;
	}

	pthread_mutex_lock(&g_json_lock);

	json_get_alloc_funcs(&g_prev_malloc, &g_prev_free);
	json_set_alloc_funcs(wiping_malloc, wiping_free);

	uint8_t* buf = parse_json(json_buf, size_r);

	json_set_alloc_funcs(g_prev_malloc, g_prev_free);

	pthread_mutex_unlock(&g_json_lock);
	return buf;
}

void
sa_wipe(void* p, size_t size)
{
	volatile uint8_t* v = (volatile uint8_t*)p;

	while (size-- != 0) {
		*v++ = 0;
	}
}

//==========================================================
// Local helpers.
//

static void*
wiping_malloc(size_t size)
{
	if (size > SIZE_MAX - SA_ALLOC_HEADER) {
		return NULL;
	}

	uint8_t* p = g_prev_malloc(size + SA_ALLOC_HEADER);

	if (p == NULL) {
		return NULL;
	}

	memcpy(p, &size, sizeof(size));
	return p + SA_ALLOC_HEADER;
}

static void
wiping_free(void* ptr)
{
	if (ptr == NULL) {
		return;
	}

	uint8_t* p = (uint8_t*)ptr - SA_ALLOC_HEADER;
	size_t size;

	memcpy(&size, p, sizeof(size));
	sa_wipe(ptr, size);
	g_prev_free(p);
}

// Every block jansson allocates here is freed here, with doc
static uint8_t*
parse_json(const char* json_buf, size_t* size_r)
{
	json_error_t err;

	json_t* doc = json_loads(json_buf, 0, &err);

	if (doc == NULL) {
		// err.text can quote the response, which may hold the secret
		sa_g_log_function("ERR: failed to parse response JSON line %d, column %d, position %d",
				err.line, err.column, err.position);
		return NULL;
	}

	const char* payload_str;
	size_t payload_len;

	int unpack_err = json_unpack(doc, "{s:s%}", "Error", &payload_str,
			&payload_len);

	// If secret agent faced an error it will convey the reason.
	if (unpack_err == 0) {
		sa_g_log_function("ERR: response: %.*s",
				(int)payload_len, payload_str);
		json_decref(doc);
		return NULL;
	}

	unpack_err = json_unpack(doc, "{s:s%}", "SecretValue", &payload_str,
			&payload_len);

	if (unpack_err != 0) {
		sa_g_log_function("ERR: failed to find \"SecretValue\" in response");
		json_decref(doc);
		return NULL;
	}

	if (payload_len == 0) {
		sa_g_log_function("ERR: empty secret");
		json_decref(doc);
		return NULL;
	}

	while (strchr(TRAILING_WHITESPACE, payload_str[payload_len - 1]) != NULL) {
		payload_len--;

		if (payload_len == 0) {
			sa_g_log_function("ERR: whitespace-only secret");
			json_decref(doc);
			return NULL;
		}
	}

	// Extra byte - if this is a string, the caller will add '\0'.
	uint32_t size = sa_b64_decoded_buf_size((uint32_t)payload_len) + 1;

	uint32_t buf_size = size;
	uint8_t* buf = malloc(buf_size);

	if (buf == NULL) {
		sa_g_log_function("ERR: could not allocate memory for secret");
		json_decref(doc);
		return NULL;
	}

	if (! sa_b64_validate_and_decode(payload_str, (uint32_t)payload_len, buf,
			&size)) {
		sa_g_log_function("ERR: failed to base64-decode secret");
		// decoding validates before it writes, so this is a guard
		sa_wipe(buf, buf_size);
		free(buf);
		json_decref(doc);
		return NULL;
	}

	json_decref(doc);

	*size_r = size;
	return buf;
}