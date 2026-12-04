/* audit-chain.c -- Hash chains and precise gap detection for audit logs
 *
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "config.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "audit-chain.h"

/* SHA-256 implementation.  The chain uses a domain-separated canonical
 * serialization so sequence width, empty genesis values, and payload
 * lengths cannot be confused with one another.
 */

struct chain_sha256 {
	uint32_t state[8];
	uint64_t bit_length;
	size_t buffer_length;
	uint8_t buffer[64];
};

static const uint32_t sha256_k[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
	0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
	0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
	0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
	0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
	0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
	0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
	0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
	0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
	0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
	0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
	0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
	0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
	0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t sha256_rotr(uint32_t value, unsigned int bits)
{
	return (value >> bits) | (value << (32 - bits));
}

static void sha256_transform(struct chain_sha256 *context,
		const uint8_t block[64])
{
	uint32_t words[64];
	uint32_t a, b, c, d, e, f, g, h;
	unsigned int i;

	for (i = 0; i < 16; i++) {
		words[i] = ((uint32_t)block[i * 4] << 24) |
			((uint32_t)block[i * 4 + 1] << 16) |
			((uint32_t)block[i * 4 + 2] << 8) |
			(uint32_t)block[i * 4 + 3];
	}
	for (i = 16; i < 64; i++) {
		uint32_t s0 = sha256_rotr(words[i - 15], 7) ^
			sha256_rotr(words[i - 15], 18) ^
			(words[i - 15] >> 3);
		uint32_t s1 = sha256_rotr(words[i - 2], 17) ^
			sha256_rotr(words[i - 2], 19) ^
			(words[i - 2] >> 10);
		words[i] = words[i - 16] + s0 + words[i - 7] + s1;
	}

	a = context->state[0];
	b = context->state[1];
	c = context->state[2];
	d = context->state[3];
	e = context->state[4];
	f = context->state[5];
	g = context->state[6];
	h = context->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t sum1 = sha256_rotr(e, 6) ^
			sha256_rotr(e, 11) ^ sha256_rotr(e, 25);
		uint32_t choice = (e & f) ^ ((~e) & g);
		uint32_t temp1 = h + sum1 + choice + sha256_k[i] + words[i];
		uint32_t sum0 = sha256_rotr(a, 2) ^
			sha256_rotr(a, 13) ^ sha256_rotr(a, 22);
		uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = sum0 + majority;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	context->state[0] += a;
	context->state[1] += b;
	context->state[2] += c;
	context->state[3] += d;
	context->state[4] += e;
	context->state[5] += f;
	context->state[6] += g;
	context->state[7] += h;
}

static void sha256_init(struct chain_sha256 *context)
{
	memset(context, 0, sizeof(*context));
	context->state[0] = 0x6a09e667U;
	context->state[1] = 0xbb67ae85U;
	context->state[2] = 0x3c6ef372U;
	context->state[3] = 0xa54ff53aU;
	context->state[4] = 0x510e527fU;
	context->state[5] = 0x9b05688cU;
	context->state[6] = 0x1f83d9abU;
	context->state[7] = 0x5be0cd19U;
}

static void sha256_update(struct chain_sha256 *context,
		const uint8_t *data, size_t length)
{
	size_t i;

	for (i = 0; i < length; i++) {
		context->buffer[context->buffer_length++] = data[i];
		if (context->buffer_length == sizeof(context->buffer)) {
			sha256_transform(context, context->buffer);
			context->buffer_length = 0;
		}
	}
	context->bit_length += (uint64_t)length * 8U;
}

static void sha256_final(struct chain_sha256 *context,
		unsigned char digest[AUDIT_CHAIN_DIGEST_SIZE])
{
	uint64_t bit_length = context->bit_length;
	uint8_t padding = 0x80;
	uint8_t zero = 0;
	uint8_t length_buffer[8];
	unsigned int i;

	sha256_update(context, &padding, 1);
	while (context->buffer_length != 56)
		sha256_update(context, &zero, 1);

	for (i = 0; i < 8; i++)
		length_buffer[i] = (uint8_t)(bit_length >> (56 - 8 * i));
	sha256_update(context, length_buffer, sizeof(length_buffer));

	for (i = 0; i < 8; i++) {
		digest[i * 4] = (uint8_t)(context->state[i] >> 24);
		digest[i * 4 + 1] = (uint8_t)(context->state[i] >> 16);
		digest[i * 4 + 2] = (uint8_t)(context->state[i] >> 8);
		digest[i * 4 + 3] = (uint8_t)context->state[i];
	}
}

static int chain_hex_value(char character)
{
	if (character >= '0' && character <= '9')
		return character - '0';
	if (character >= 'a' && character <= 'f')
		return character - 'a' + 10;
	if (character >= 'A' && character <= 'F')
		return character - 'A' + 10;
	return -1;
}

int audit_chain_hex_encode(const unsigned char *digest, char *out,
		size_t out_size)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	if (digest == NULL || out == NULL ||
	    out_size < AUDIT_CHAIN_HEX_SIZE + 1)
		return -1;
	for (i = 0; i < AUDIT_CHAIN_DIGEST_SIZE; i++) {
		out[i * 2] = digits[digest[i] >> 4];
		out[i * 2 + 1] = digits[digest[i] & 0x0f];
	}
	out[AUDIT_CHAIN_HEX_SIZE] = '\0';
	return 0;
}

int audit_chain_hex_decode(const char *hex, size_t hex_len,
		unsigned char *out, size_t out_size)
{
	size_t i;

	if (hex == NULL || out == NULL || hex_len != AUDIT_CHAIN_HEX_SIZE ||
	    out_size < AUDIT_CHAIN_DIGEST_SIZE)
		return -1;
	for (i = 0; i < AUDIT_CHAIN_DIGEST_SIZE; i++) {
		int high = chain_hex_value(hex[i * 2]);
		int low = chain_hex_value(hex[i * 2 + 1]);

		if (high < 0 || low < 0)
			return -1;
		out[i] = (unsigned char)((high << 4) | low);
	}
	return 0;
}

int audit_chain_compute(uint32_t seq, const unsigned char *prev,
		size_t prev_len, const void *payload, size_t payload_len,
		unsigned char digest[AUDIT_CHAIN_DIGEST_SIZE])
{
	struct chain_sha256 context;
	static const char domain[] = "audit-userspace-chain-v1\n";
	uint8_t seq_buffer[4];
	uint8_t prev_length_buffer[2];
	uint8_t payload_length_buffer[8];
	uint64_t payload_length = (uint64_t)payload_len;
	unsigned int i;

	if (digest == NULL || (payload == NULL && payload_len != 0) ||
	    (prev_len != 0 && prev_len != AUDIT_CHAIN_DIGEST_SIZE) ||
	    (prev_len != 0 && prev == NULL))
		return AUDIT_CHAIN_E_INVALID_ARG;

	sha256_init(&context);
	sha256_update(&context, (const uint8_t *)domain,
		sizeof(domain) - 1);

	for (i = 0; i < 4; i++)
		seq_buffer[i] = (uint8_t)(seq >> (8 * i));
	sha256_update(&context, seq_buffer, sizeof(seq_buffer));

	prev_length_buffer[0] = (uint8_t)(prev_len & 0xff);
	prev_length_buffer[1] = (uint8_t)((prev_len >> 8) & 0xff);
	sha256_update(&context, prev_length_buffer,
		sizeof(prev_length_buffer));
	if (prev_len != 0)
		sha256_update(&context, prev, prev_len);

	for (i = 0; i < 8; i++)
		payload_length_buffer[i] =
			(uint8_t)(payload_length >> (8 * i));
	sha256_update(&context, payload_length_buffer,
		sizeof(payload_length_buffer));
	if (payload_len != 0)
		sha256_update(&context, payload, payload_len);

	sha256_final(&context, digest);
	return AUDIT_CHAIN_OK;
}

void audit_chain_state_init(struct audit_chain_state *state,
		uint32_t first_seq)
{
	if (state == NULL)
		return;
	memset(state, 0, sizeof(*state));
	state->next_seq = first_seq;
	state->prev_empty = 1;
}

static uint32_t chain_next_sequence(uint32_t seq)
{
	return seq == UINT32_MAX ? 0 : seq + 1;
}

int audit_chain_format_line(uint32_t seq, const unsigned char *prev,
		size_t prev_len, const char *payload, size_t payload_len,
		char **line_out)
{
	unsigned char digest[AUDIT_CHAIN_DIGEST_SIZE];
	char prev_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	char hash_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	char *line;
	int suffix_length;

	if (line_out == NULL || payload == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	if (audit_chain_compute(seq, prev, prev_len, payload, payload_len,
				digest) != AUDIT_CHAIN_OK)
		return AUDIT_CHAIN_E_INVALID_ARG;

	if (prev_len == 0)
		prev_hex[0] = '\0';
	else if (audit_chain_hex_encode(prev, prev_hex,
					sizeof(prev_hex)) != 0)
		return AUDIT_CHAIN_E_INVALID_ARG;
	if (audit_chain_hex_encode(digest, hash_hex, sizeof(hash_hex)) != 0)
		return AUDIT_CHAIN_E_INVALID_ARG;

	suffix_length = snprintf(NULL, 0,
		" " AUDIT_CHAIN_SEQ_FIELD "=%" PRIu32 " "
		AUDIT_CHAIN_PREV_FIELD "=%s "
		AUDIT_CHAIN_HASH_FIELD "=%s",
		seq, prev_hex, hash_hex);
	if (suffix_length < 0)
		return AUDIT_CHAIN_E_IO;

	line = malloc(payload_len + (size_t)suffix_length + 1);
	if (line == NULL)
		return AUDIT_CHAIN_E_IO;
	memcpy(line, payload, payload_len);
	snprintf(line + payload_len, (size_t)suffix_length + 1,
		" " AUDIT_CHAIN_SEQ_FIELD "=%" PRIu32 " "
		AUDIT_CHAIN_PREV_FIELD "=%s "
		AUDIT_CHAIN_HASH_FIELD "=%s",
		seq, prev_hex, hash_hex);
	*line_out = line;
	return AUDIT_CHAIN_OK;
}

int audit_chain_append_suffix(struct audit_chain_state *state,
		const char *payload, size_t payload_len, char **line_out)
{
	char *line;
	char *hash_value;
	int rc;

	if (state == NULL || line_out == NULL || payload == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;

	rc = audit_chain_format_line(state->next_seq,
		state->prev_empty ? NULL : state->prev,
		state->prev_empty ? 0 : AUDIT_CHAIN_DIGEST_SIZE,
		payload, payload_len, &line);
	if (rc != AUDIT_CHAIN_OK)
		return rc;

	/* The final equals sign introduces the current chain value. */
	hash_value = strrchr(line, '=') + 1;
	if (audit_chain_hex_decode(hash_value, AUDIT_CHAIN_HEX_SIZE,
			state->prev, sizeof(state->prev)) != 0) {
		free(line);
		return AUDIT_CHAIN_E_FORMAT;
	}
	state->prev_empty = 0;
	state->last_seq = state->next_seq;
	state->has_record = 1;
	state->next_seq = chain_next_sequence(state->next_seq);
	state->count++;
	*line_out = line;
	return AUDIT_CHAIN_OK;
}

int audit_chain_write_anchor(FILE *stream, struct audit_chain_state *state)
{
	char head_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	char payload[256];
	char *anchor_line;
	int payload_length;
	int rc;

	if (stream == NULL || state == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	if (state->prev_empty)
		head_hex[0] = '\0';
	else if (audit_chain_hex_encode(state->prev, head_hex,
					sizeof(head_hex)) != 0)
		return AUDIT_CHAIN_E_INVALID_ARG;

	payload_length = snprintf(payload, sizeof(payload),
		AUDIT_CHAIN_END_TYPE " chain_count=%" PRIu64
		" chain_head=%s", state->count, head_hex);
	if (payload_length < 0 ||
	    (size_t)payload_length >= sizeof(payload))
		return AUDIT_CHAIN_E_INVALID_ARG;

	rc = audit_chain_append_suffix(state, payload,
		(size_t)payload_length, &anchor_line);
	if (rc != AUDIT_CHAIN_OK)
		return rc;
	if (fputs(anchor_line, stream) == EOF || fputc('\n', stream) == EOF) {
		free(anchor_line);
		return AUDIT_CHAIN_E_IO;
	}
	free(anchor_line);
	return AUDIT_CHAIN_OK;
}

/* Find the last occurrence of a field name in a bounded buffer. */
static const char *find_last_field(const char *buffer, size_t length,
		const char *name, size_t name_length, size_t *position)
{
	size_t start = 0;
	const char *found = NULL;
	size_t found_position = 0;

	if (buffer == NULL || name == NULL || length < name_length)
		return NULL;
	while (start + name_length <= length) {
		void *match = memmem(buffer + start, length - start,
			name, name_length);
		if (match == NULL)
			break;
		found = match;
		found_position = (size_t)((const char *)match - buffer);
		start = found_position + name_length;
	}
	if (found != NULL && position != NULL)
		*position = found_position;
	return found;
}

static int parse_bounded_u64(const char *value, size_t length,
		uint64_t *result)
{
	uint64_t number = 0;
	size_t i;

	if (value == NULL || result == NULL || length == 0)
		return -1;
	for (i = 0; i < length; i++) {
		if (value[i] < '0' || value[i] > '9')
			return -1;
		number = number * 10 + (uint64_t)(value[i] - '0');
		if (number > UINT32_MAX && length <= 10)
			return -1;
	}
	*result = number;
	return 0;
}

/* Extract a key=value token whose value ends at whitespace or buffer end. */
static int parse_named_token(const char *buffer, size_t length,
		const char *name, size_t name_length, char *value,
		size_t value_size)
{
	size_t marker_position;
	const char *marker = find_last_field(buffer, length, name,
		name_length, &marker_position);
	const char *start;
	size_t token_length = 0;

	if (marker == NULL)
		return -1;
	start = marker + name_length;
	while ((size_t)(start - buffer) < length &&
	       !isspace((unsigned char)*start)) {
		token_length++;
		start++;
	}
	if (token_length >= value_size)
		return -1;
	memcpy(value, marker + name_length, token_length);
	value[token_length] = '\0';
	return 0;
}

int audit_chain_parse_line(const char *line, size_t len,
		struct audit_chain_record *record, const char **payload,
		size_t *payload_len)
{
	size_t hash_position, prev_position, seq_position;
	const char *hash_marker, *prev_marker, *seq_marker;
	const char *hash_value, *prev_value, *seq_value;
	size_t prev_value_length, seq_value_length;
	uint64_t sequence;
	char count_text[32];
	char head_text[AUDIT_CHAIN_HEX_SIZE + 1];

	if (line == NULL || record == NULL || payload == NULL ||
	    payload_len == NULL || len == 0)
		return AUDIT_CHAIN_E_INVALID_ARG;

	memset(record, 0, sizeof(*record));

	hash_marker = find_last_field(line, len,
		AUDIT_CHAIN_HASH_FIELD "=",
		sizeof(AUDIT_CHAIN_HASH_FIELD "=") - 1, &hash_position);
	if (hash_marker == NULL)
		return AUDIT_CHAIN_E_NO_CHAIN;
	hash_value = hash_marker + sizeof(AUDIT_CHAIN_HASH_FIELD "=") - 1;
	if ((size_t)(line + len - hash_value) != AUDIT_CHAIN_HEX_SIZE ||
	    audit_chain_hex_decode(hash_value, AUDIT_CHAIN_HEX_SIZE,
			record->hash, sizeof(record->hash)) != 0 ||
	    audit_chain_hex_encode(record->hash, record->hash_hex,
			sizeof(record->hash_hex)) != 0)
		return AUDIT_CHAIN_E_FORMAT;

	prev_marker = find_last_field(line, hash_position,
		AUDIT_CHAIN_PREV_FIELD "=",
		sizeof(AUDIT_CHAIN_PREV_FIELD "=") - 1, &prev_position);
	if (prev_marker == NULL)
		return AUDIT_CHAIN_E_FORMAT;
	prev_value = prev_marker + sizeof(AUDIT_CHAIN_PREV_FIELD "=") - 1;
	prev_value_length = 0;
	while ((size_t)(prev_value - line) + prev_value_length <
	       hash_position &&
	       !isspace((unsigned char)prev_value[prev_value_length]))
		prev_value_length++;

	if (prev_value_length == 0) {
		record->prev_empty = 1;
	} else if (prev_value_length == AUDIT_CHAIN_HEX_SIZE &&
		   audit_chain_hex_decode(prev_value, prev_value_length,
			   record->prev, sizeof(record->prev)) == 0 &&
		   audit_chain_hex_encode(record->prev, record->prev_hex,
			   sizeof(record->prev_hex)) == 0) {
		record->prev_empty = 0;
	} else {
		return AUDIT_CHAIN_E_FORMAT;
	}
	if (hash_position == 0 || line[hash_position - 1] != ' ' ||
	    (size_t)(prev_value - line) + prev_value_length !=
	    hash_position - 1)
		return AUDIT_CHAIN_E_FORMAT;

	seq_marker = find_last_field(line, prev_position,
		AUDIT_CHAIN_SEQ_FIELD "=",
		sizeof(AUDIT_CHAIN_SEQ_FIELD "=") - 1, &seq_position);
	if (seq_marker == NULL)
		return AUDIT_CHAIN_E_FORMAT;
	seq_value = seq_marker + sizeof(AUDIT_CHAIN_SEQ_FIELD "=") - 1;
	seq_value_length = 0;
	while ((size_t)(seq_value - line) + seq_value_length <
	       prev_position &&
	       !isspace((unsigned char)seq_value[seq_value_length]))
		seq_value_length++;
	if (parse_bounded_u64(seq_value, seq_value_length, &sequence) != 0 ||
	    sequence > UINT32_MAX)
		return AUDIT_CHAIN_E_FORMAT;
	record->seq = (uint32_t)sequence;
	if (prev_position == 0 || line[prev_position - 1] != ' ' ||
	    (size_t)(seq_value - line) + seq_value_length !=
	    prev_position - 1)
		return AUDIT_CHAIN_E_FORMAT;

	if (seq_position == 0 || line[seq_position - 1] != ' ')
		return AUDIT_CHAIN_E_FORMAT;
	*payload = line;
	*payload_len = seq_position - 1;
	record->payload = *payload;
	record->payload_len = *payload_len;

	if (*payload_len >= sizeof(AUDIT_CHAIN_END_TYPE) - 1 &&
	    memcmp(*payload, AUDIT_CHAIN_END_TYPE,
		   sizeof(AUDIT_CHAIN_END_TYPE) - 1) == 0 &&
	    (*payload_len == sizeof(AUDIT_CHAIN_END_TYPE) - 1 ||
	     (*payload)[sizeof(AUDIT_CHAIN_END_TYPE) - 1] == ' ')) {
		record->is_anchor = 1;
		if (parse_named_token(*payload, *payload_len,
				"chain_count=", sizeof("chain_count=") - 1,
				count_text, sizeof(count_text)) != 0 ||
		    parse_bounded_u64(count_text, strlen(count_text),
				&record->anchor_count) != 0)
			return AUDIT_CHAIN_E_ANCHOR;
		if (parse_named_token(*payload, *payload_len,
				"chain_head=", sizeof("chain_head=") - 1,
				head_text, sizeof(head_text)) != 0 ||
		    audit_chain_hex_decode(head_text, strlen(head_text),
				record->anchor_head,
				sizeof(record->anchor_head)) != 0 ||
		    audit_chain_hex_encode(record->anchor_head,
				record->anchor_head_hex,
				sizeof(record->anchor_head_hex)) != 0)
			return AUDIT_CHAIN_E_ANCHOR;
	}

	return AUDIT_CHAIN_OK;
}

const char *audit_chain_strerror(int status)
{
	switch (status) {
	case AUDIT_CHAIN_OK:
		return "chain verified";
	case AUDIT_CHAIN_E_IO:
		return "input/output error";
	case AUDIT_CHAIN_E_FORMAT:
		return "malformed chain record";
	case AUDIT_CHAIN_E_NO_CHAIN:
		return "no chain record found";
	case AUDIT_CHAIN_E_SEQUENCE:
		return "sequence mismatch";
	case AUDIT_CHAIN_E_LINK:
		return "previous chain value mismatch";
	case AUDIT_CHAIN_E_HASH:
		return "chain value mismatch";
	case AUDIT_CHAIN_E_GAP:
		return "missing log records";
	case AUDIT_CHAIN_E_TRUNCATED:
		return "truncated log or missing terminal anchor";
	case AUDIT_CHAIN_E_ANCHOR:
		return "terminal anchor mismatch";
	case AUDIT_CHAIN_E_INVALID_ARG:
		return "invalid chain argument";
	default:
		return "unknown chain error";
	}
}

void audit_chain_finding_print(const struct audit_chain_finding *finding,
		FILE *stream)
{
	if (finding == NULL || stream == NULL)
		return;
	fprintf(stream, "%s\n", finding->message);
	if (finding->line != 0)
		fprintf(stream, "  location: line %lu, byte offset %lld\n",
			finding->line, (long long)finding->offset);
	if (finding->missing != 0)
		fprintf(stream, "  sequence gap: expected %" PRIu32
			", found %" PRIu32 ", missing %" PRIu32 "\n",
			finding->expected_seq, finding->actual_seq,
			finding->missing);
	if (finding->expected_prev[0] != '\0' ||
	    finding->actual_prev[0] != '\0')
		fprintf(stream, "  previous values: expected %s found %s\n",
			finding->expected_prev[0] ?
				finding->expected_prev : "<empty>",
			finding->actual_prev[0] ?
				finding->actual_prev : "<empty>");
	if (finding->expected_hash[0] != '\0' ||
	    finding->actual_hash[0] != '\0')
		fprintf(stream, "  chain values: expected %s found %s\n",
			finding->expected_hash[0] ?
				finding->expected_hash : "<empty>",
			finding->actual_hash[0] ?
				finding->actual_hash : "<empty>");
}

static void finding_init(struct audit_chain_finding *finding, int code,
		unsigned long line, off_t offset)
{
	memset(finding, 0, sizeof(*finding));
	finding->code = code;
	finding->line = line;
	finding->offset = offset;
}

static void finding_message(struct audit_chain_finding *finding,
		const char *format, ...)
{
	va_list arguments;

	va_start(arguments, format);
	vsnprintf(finding->message, sizeof(finding->message), format,
		arguments);
	va_end(arguments);
}

static int read_sidecar_anchor(const char *path,
		uint64_t *count, uint32_t *seq, unsigned char head[32])
{
	FILE *stream;
	char line[256];
	int saw_magic = 0;

	stream = fopen(path, "r");
	if (stream == NULL)
		return -1;
	while (fgets(line, sizeof(line), stream) != NULL) {
		uint64_t value;
		char hex[AUDIT_CHAIN_HEX_SIZE + 1];

		if (strncmp(line, "audit-chain-anchor-v1", 21) == 0) {
			saw_magic = 1;
			continue;
		}
		if (strncmp(line, "count=", 6) == 0) {
			if (parse_bounded_u64(line + 6, strlen(line + 6) - 1,
					&value) != 0)
				goto bad;
			*count = value;
		} else if (strncmp(line, "seq=", 4) == 0) {
			if (parse_bounded_u64(line + 4, strlen(line + 4) - 1,
					&value) != 0 || value > UINT32_MAX)
				goto bad;
			*seq = (uint32_t)value;
		} else if (strncmp(line, "head=", 5) == 0) {
			strncpy(hex, line + 5, sizeof(hex) - 1);
			hex[sizeof(hex) - 1] = '\0';
			hex[strcspn(hex, "\r\n")] = '\0';
			if (audit_chain_hex_decode(hex, strlen(hex), head,
					AUDIT_CHAIN_DIGEST_SIZE) != 0)
				goto bad;
		}
	}
	fclose(stream);
	return saw_magic ? 0 : -1;

bad:
	fclose(stream);
	return -1;
}

static void apply_sidecar_anchor(const char *sidecar_path,
		struct audit_chain_report *report)
{
	uint64_t expected_count = 0;
	uint32_t expected_seq = 0;
	unsigned char expected_head[AUDIT_CHAIN_DIGEST_SIZE] = {0};
	char expected_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	uint32_t missing;

	if (read_sidecar_anchor(sidecar_path, &expected_count, &expected_seq,
				expected_head) != 0)
		return;
	report->sidecar_used = 1;
	audit_chain_hex_encode(expected_head, expected_hex,
		sizeof(expected_hex));

	if (report->status == AUDIT_CHAIN_OK && report->has_anchor) {
		if (expected_count != report->anchor_count ||
		    memcmp(expected_head, report->head,
				AUDIT_CHAIN_DIGEST_SIZE) != 0) {
			report->status = AUDIT_CHAIN_E_ANCHOR;
			finding_init(&report->finding, AUDIT_CHAIN_E_ANCHOR,
				report->lines, (off_t)report->bytes);
			finding_message(&report->finding,
				"sidecar anchor %s conflicts with terminal "
				"anchor", sidecar_path);
		}
		return;
	}

	if (expected_count == report->records &&
	    memcmp(expected_head, report->head,
			AUDIT_CHAIN_DIGEST_SIZE) == 0) {
		report->status = AUDIT_CHAIN_OK;
		memset(&report->finding, 0, sizeof(report->finding));
		return;
	}

	missing = expected_seq - report->last_seq;
	report->status = AUDIT_CHAIN_E_GAP;
	finding_init(&report->finding, AUDIT_CHAIN_E_GAP, report->lines,
		(off_t)report->bytes);
	report->finding.previous_seq = report->last_seq;
	report->finding.expected_seq = expected_seq;
	report->finding.actual_seq = report->last_seq;
	report->finding.missing = missing;
	memcpy(report->finding.expected_hash, expected_hex,
		sizeof(report->finding.expected_hash));
	memcpy(report->finding.actual_hash, report->head_hex,
		sizeof(report->finding.actual_hash));
	finding_message(&report->finding,
		"tail gap located by sidecar anchor %s: log ends at line "
		"%lu sequence %" PRIu32 " head %s; anchor expects %" PRIu64
		" records ending at sequence %" PRIu32 " head %s; "
		"%" PRIu32 " tail record(s) are missing",
		sidecar_path, report->lines, report->last_seq,
		report->head_hex[0] ? report->head_hex : "<empty>",
		expected_count, expected_seq, expected_hex, missing);
}

int audit_chain_verify_stream(FILE *stream, const char *name,
		const struct audit_chain_verify_options *options,
		struct audit_chain_report *report)
{
	static const struct audit_chain_verify_options default_options = {
		.require_anchor = 1,
		.allow_unchained = 0,
		.first_seq_set = 0,
		.first_seq = 1,
		.sidecar_path = NULL,
		.no_default_sidecar = 0
	};
	const struct audit_chain_verify_options *opts;
	struct audit_chain_record record;
	char *line = NULL;
	size_t line_capacity = 0;
	size_t consumed = 0;
	unsigned long line_number = 0;
	unsigned long last_line = 0;
	off_t last_offset = 0;
	uint32_t last_seq = 0;
	unsigned char last_hash[AUDIT_CHAIN_DIGEST_SIZE] = {0};
	char last_hash_hex[AUDIT_CHAIN_HEX_SIZE + 1] = {0};
	int have_previous = 0;
	int saw_anchor = 0;
	int last_had_newline = 1;
	int rc = AUDIT_CHAIN_OK;
	struct timespec start_time, end_time;

	(void)name;
	if (stream == NULL || report == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	opts = options != NULL ? options : &default_options;
	memset(report, 0, sizeof(*report));
	report->status = AUDIT_CHAIN_OK;
	clock_gettime(CLOCK_MONOTONIC, &start_time);

	for (;;) {
		ssize_t read_length;
		size_t parse_length;
		off_t line_offset;
		int had_newline = 0;
		const char *payload;
		size_t payload_length;
		int parse_rc;
		unsigned char calculated_hash[AUDIT_CHAIN_DIGEST_SIZE];
		char calculated_hex[AUDIT_CHAIN_HEX_SIZE + 1];

		errno = 0;
		read_length = getline(&line, &line_capacity, stream);
		if (read_length < 0) {
			if (ferror(stream)) {
				rc = AUDIT_CHAIN_E_IO;
				finding_init(&report->finding, rc,
					line_number, (off_t)consumed);
				finding_message(&report->finding,
					"error reading %s: %s",
					name ? name : "<stream>",
					strerror(errno));
				goto out;
			}
			break;
		}

		line_number++;
		line_offset = (off_t)consumed;
		consumed += (size_t)read_length;
		parse_length = (size_t)read_length;
		if (parse_length > 0 && line[parse_length - 1] == '\n') {
			parse_length--;
			had_newline = 1;
		}

		parse_rc = audit_chain_parse_line(line, parse_length,
			&record, &payload, &payload_length);
		if (parse_rc == AUDIT_CHAIN_E_NO_CHAIN) {
			if (opts->allow_unchained && !report->chained) {
				/*
				 * A legacy prefix may predate chain enablement.
				 * Verification starts at the first chained record.
				 */
				continue;
			}
			rc = AUDIT_CHAIN_E_FORMAT;
			finding_init(&report->finding, rc, line_number,
				line_offset);
			finding_message(&report->finding,
				"line %lu does not contain the required "
				"chain_seq/chain_prev/chain_hash record",
				line_number);
			goto out;
		}
		if (parse_rc != AUDIT_CHAIN_OK) {
			rc = parse_rc == AUDIT_CHAIN_E_ANCHOR ?
				AUDIT_CHAIN_E_ANCHOR : AUDIT_CHAIN_E_FORMAT;
			finding_init(&report->finding, rc, line_number,
				line_offset);
			finding_message(&report->finding,
				"malformed chain tuple on line %lu%s",
				line_number,
				had_newline ? "" :
					" (line is incomplete; possible tail "
					"truncation)");
			goto out;
		}

		report->chained = 1;
		report->lines = line_number;
		record.line_number = line_number;
		record.line_offset = line_offset;

		if (saw_anchor) {
			rc = AUDIT_CHAIN_E_ANCHOR;
			finding_init(&report->finding, rc, line_number,
				line_offset);
			finding_message(&report->finding,
				"chain record after terminal anchor on "
				"line %lu", line_number);
			goto out;
		}

		if (audit_chain_compute(record.seq,
				record.prev_empty ? NULL : record.prev,
				record.prev_empty ? 0 :
					AUDIT_CHAIN_DIGEST_SIZE,
				payload, payload_length,
				calculated_hash) != AUDIT_CHAIN_OK ||
		    audit_chain_hex_encode(calculated_hash,
				calculated_hex, sizeof(calculated_hex)) != 0) {
			rc = AUDIT_CHAIN_E_IO;
			finding_init(&report->finding, rc, line_number,
				line_offset);
			finding_message(&report->finding,
				"internal chain calculation failure");
			goto out;
		}
		if (memcmp(calculated_hash, record.hash,
				AUDIT_CHAIN_DIGEST_SIZE) != 0) {
			rc = AUDIT_CHAIN_E_HASH;
			finding_init(&report->finding, rc, line_number,
				line_offset);
			report->finding.expected_seq = record.seq;
			report->finding.actual_seq = record.seq;
			memcpy(report->finding.expected_hash,
				calculated_hex,
				sizeof(report->finding.expected_hash));
			memcpy(report->finding.actual_hash,
				record.hash_hex,
				sizeof(report->finding.actual_hash));
			finding_message(&report->finding,
				"chain value mismatch on line %lu sequence "
				"%" PRIu32 ": record content or chain tuple "
				"was modified", line_number, record.seq);
			goto out;
		}

		if (!have_previous) {
			uint32_t expected_first = opts->first_seq_set ?
				opts->first_seq : 1;

			if (record.seq != expected_first) {
				rc = AUDIT_CHAIN_E_SEQUENCE;
				finding_init(&report->finding, rc,
					line_number, line_offset);
				report->finding.expected_seq = expected_first;
				report->finding.actual_seq = record.seq;
				finding_message(&report->finding,
					"first sequence on line %lu is "
					"%" PRIu32 ", expected %" PRIu32,
					line_number, record.seq,
					expected_first);
				goto out;
			}
			if (!record.prev_empty) {
				rc = AUDIT_CHAIN_E_LINK;
				finding_init(&report->finding, rc,
					line_number, line_offset);
				memcpy(report->finding.actual_prev,
					record.prev_hex,
					sizeof(report->finding.actual_prev));
				finding_message(&report->finding,
					"genesis record on line %lu sequence "
					"%" PRIu32 " has a non-empty previous "
					"chain value", line_number,
					record.seq);
				goto out;
			}
			have_previous = 1;
		} else {
			uint32_t expected_seq = chain_next_sequence(last_seq);
			uint32_t missing;

			if (record.seq != expected_seq) {
				missing = record.seq - expected_seq;
				rc = AUDIT_CHAIN_E_GAP;
				finding_init(&report->finding, rc,
					line_number, line_offset);
				report->finding.previous_seq = last_seq;
				report->finding.expected_seq = expected_seq;
				report->finding.actual_seq = record.seq;
				report->finding.missing = missing;
				memcpy(report->finding.expected_prev,
					last_hash_hex,
					sizeof(report->finding.expected_prev));
				memcpy(report->finding.actual_prev,
					record.prev_hex,
					sizeof(report->finding.actual_prev));
				finding_message(&report->finding,
					"gap located at line %lu after line "
					"%lu sequence %" PRIu32 ": expected "
					"sequence %" PRIu32 " and previous "
					"value %s, found sequence %" PRIu32
					" and previous value %s; %" PRIu32
					" record(s) missing; first missing "
					"sequence is %" PRIu32,
					line_number, last_line, last_seq,
					expected_seq,
					last_hash_hex[0] ? last_hash_hex :
						"<empty>",
					record.seq,
					record.prev_hex[0] ? record.prev_hex :
						"<empty>",
					missing, expected_seq);
				goto out;
			}
			if (record.prev_empty ||
			    memcmp(record.prev, last_hash,
				AUDIT_CHAIN_DIGEST_SIZE) != 0) {
				rc = AUDIT_CHAIN_E_LINK;
				finding_init(&report->finding, rc,
					line_number, line_offset);
				report->finding.expected_seq = expected_seq;
				report->finding.actual_seq = record.seq;
				memcpy(report->finding.expected_prev,
					last_hash_hex,
					sizeof(report->finding.expected_prev));
				memcpy(report->finding.actual_prev,
					record.prev_hex,
					sizeof(report->finding.actual_prev));
				finding_message(&report->finding,
					"chain link mismatch on line %lu "
					"sequence %" PRIu32 ": expected previous "
					"value %s, found %s; an empty previous "
					"value is valid only for the genesis "
					"record", line_number, record.seq,
					last_hash_hex,
					record.prev_empty ? "<empty>" :
						record.prev_hex);
				goto out;
			}
		}

		if (record.is_anchor) {
			report->anchors++;
			report->has_anchor = 1;
			report->anchor_seq = record.seq;
			report->anchor_count = record.anchor_count;
			if (record.anchor_count != report->records ||
			    memcmp(record.anchor_head, report->head,
				AUDIT_CHAIN_DIGEST_SIZE) != 0) {
				rc = AUDIT_CHAIN_E_ANCHOR;
				finding_init(&report->finding, rc,
					line_number, line_offset);
				finding_message(&report->finding,
					"terminal anchor on line %lu does not "
					"match the last data record: anchor "
					"count %" PRIu64 " head %s, observed "
					"count %lu head %s", line_number,
					record.anchor_count,
					record.anchor_head_hex,
					report->records, report->head_hex);
				goto out;
			}
			memcpy(report->head, record.anchor_head,
				AUDIT_CHAIN_DIGEST_SIZE);
			memcpy(report->head_hex, record.anchor_head_hex,
				sizeof(report->head_hex));
			saw_anchor = 1;
		} else {
			report->records++;
			if (report->records == 1)
				report->first_seq = record.seq;
			report->last_seq = record.seq;
			memcpy(report->head, record.hash,
				AUDIT_CHAIN_DIGEST_SIZE);
			audit_chain_hex_encode(report->head,
				report->head_hex, sizeof(report->head_hex));
			last_seq = record.seq;
			memcpy(last_hash, record.hash,
				AUDIT_CHAIN_DIGEST_SIZE);
			audit_chain_hex_encode(last_hash, last_hash_hex,
				sizeof(last_hash_hex));
		}
		last_line = line_number;
		last_offset = line_offset;
		last_had_newline = had_newline;
	}

	free(line);
	line = NULL;
	report->bytes = (unsigned long long)consumed;

	if (report->chained && !last_had_newline) {
		rc = AUDIT_CHAIN_E_TRUNCATED;
		finding_init(&report->finding, rc, last_line, last_offset);
		finding_message(&report->finding,
			"final record on line %lu is not newline-terminated; "
			"the file may have been tail-truncated", last_line);
		goto out;
	}

	if (report->chained && opts->require_anchor && !saw_anchor) {
		rc = AUDIT_CHAIN_E_TRUNCATED;
		finding_init(&report->finding, rc, report->lines,
			(off_t)consumed);
		report->finding.previous_seq = report->last_seq;
		report->finding.expected_seq = have_previous ?
			chain_next_sequence(last_seq) :
			(opts->first_seq_set ? opts->first_seq : 1);
		report->finding.actual_seq = report->last_seq;
		memcpy(report->finding.expected_prev, last_hash_hex,
			sizeof(report->finding.expected_prev));
		finding_message(&report->finding,
			"missing terminal chain anchor after %lu data "
			"record(s); last sequence %" PRIu32 " and chain head "
			"%s; a complete tail or the anchor may have been "
			"removed", report->records, report->last_seq,
			last_hash_hex[0] ? last_hash_hex : "<empty>");
		goto out;
	}

	rc = AUDIT_CHAIN_OK;
out:
	free(line);
	clock_gettime(CLOCK_MONOTONIC, &end_time);
	report->elapsed_seconds =
		(double)(end_time.tv_sec - start_time.tv_sec) +
		(double)(end_time.tv_nsec - start_time.tv_nsec) /
		1000000000.0;
	report->status = rc;
	return rc;
}

int audit_chain_verify_file(const char *path,
		const struct audit_chain_verify_options *options,
		struct audit_chain_report *report)
{
	struct audit_chain_verify_options local_options;
	int fd;
	FILE *stream;
	char sidecar_path[PATH_MAX];
	int have_sidecar = 0;

	if (path == NULL || report == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	if (options != NULL)
		local_options = *options;
	else
		memset(&local_options, 0, sizeof(local_options));

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		memset(report, 0, sizeof(*report));
		report->status = AUDIT_CHAIN_E_IO;
		finding_init(&report->finding, AUDIT_CHAIN_E_IO, 0, 0);
		finding_message(&report->finding, "cannot open %s: %s", path,
			strerror(errno));
		return AUDIT_CHAIN_E_IO;
	}
	stream = fdopen(fd, "r");
	if (stream == NULL) {
		int saved_errno = errno;
		close(fd);
		memset(report, 0, sizeof(*report));
		report->status = AUDIT_CHAIN_E_IO;
		finding_init(&report->finding, AUDIT_CHAIN_E_IO, 0, 0);
		finding_message(&report->finding, "cannot read %s: %s", path,
			strerror(saved_errno));
		return AUDIT_CHAIN_E_IO;
	}

	(void)audit_chain_verify_stream(stream, path, &local_options, report);
	fclose(stream);

	if (local_options.sidecar_path != NULL) {
		if (strlen(local_options.sidecar_path) <
		    sizeof(sidecar_path)) {
			strcpy(sidecar_path, local_options.sidecar_path);
			have_sidecar = 1;
		}
	} else if (!local_options.no_default_sidecar &&
		   strlen(path) + sizeof(AUDIT_CHAIN_SIDECAR_SUFFIX) <=
		   sizeof(sidecar_path)) {
		snprintf(sidecar_path, sizeof(sidecar_path), "%s%s",
			path, AUDIT_CHAIN_SIDECAR_SUFFIX);
		if (access(sidecar_path, R_OK) == 0)
			have_sidecar = 1;
	}

	if (have_sidecar &&
	    (report->status == AUDIT_CHAIN_OK ||
	     report->status == AUDIT_CHAIN_E_TRUNCATED))
		apply_sidecar_anchor(sidecar_path, report);

	return report->status;
}

int audit_chain_seal_stream(FILE *input, FILE *output, uint32_t first_seq,
		int add_anchor, struct audit_chain_seal_result *result)
{
	struct audit_chain_state state;
	char *line = NULL;
	size_t capacity = 0;
	int rc = AUDIT_CHAIN_OK;

	if (input == NULL || output == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	audit_chain_state_init(&state, first_seq);
	if (result != NULL)
		memset(result, 0, sizeof(*result));

	for (;;) {
		ssize_t read_length = getline(&line, &capacity, input);
		size_t length;
		const char *payload;
		size_t payload_length;
		struct audit_chain_record existing;
		const char *existing_payload;
		size_t existing_length;
		int parse_rc;
		char *sealed;

		if (read_length < 0) {
			if (ferror(input)) {
				rc = AUDIT_CHAIN_E_IO;
				break;
			}
			break;
		}

		length = (size_t)read_length;
		if (length > 0 && line[length - 1] == '\n')
			length--;
		payload = line;
		payload_length = length;

		/* Re-sealing an already sealed line keeps the original payload. */
		parse_rc = audit_chain_parse_line(line, length, &existing,
			&existing_payload, &existing_length);
		if (parse_rc == AUDIT_CHAIN_OK) {
			payload = existing_payload;
			payload_length = existing_length;
		} else if (parse_rc != AUDIT_CHAIN_E_NO_CHAIN) {
			rc = parse_rc;
			break;
		}

		rc = audit_chain_append_suffix(&state, payload,
			payload_length, &sealed);
		if (rc != AUDIT_CHAIN_OK)
			break;
		if (fputs(sealed, output) == EOF ||
		    fputc('\n', output) == EOF) {
			free(sealed);
			rc = AUDIT_CHAIN_E_IO;
			break;
		}
		free(sealed);
	}
	free(line);

	if (rc == AUDIT_CHAIN_OK && ferror(output))
		rc = AUDIT_CHAIN_E_IO;

	if (result != NULL && rc == AUDIT_CHAIN_OK) {
		result->records = state.count;
		result->first_seq = first_seq;
		result->last_seq = state.last_seq;
		memcpy(result->head, state.prev, sizeof(result->head));
		if (state.prev_empty)
			result->head_hex[0] = '\0';
		else
			audit_chain_hex_encode(state.prev, result->head_hex,
				sizeof(result->head_hex));
	}

	if (rc == AUDIT_CHAIN_OK && add_anchor)
		rc = audit_chain_write_anchor(output, &state);
	return rc;
}

int audit_chain_write_sidecar(const char *log_path,
		const struct audit_chain_seal_result *result)
{
	char *sidecar_path = NULL;
	char *temp_path = NULL;
	FILE *stream;
	int fd;
	int rc = AUDIT_CHAIN_OK;
	size_t path_length;

	if (log_path == NULL || result == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	path_length = strlen(log_path) + sizeof(AUDIT_CHAIN_SIDECAR_SUFFIX);
	sidecar_path = malloc(path_length);
	temp_path = malloc(path_length + 32);
	if (sidecar_path == NULL || temp_path == NULL) {
		free(sidecar_path);
		free(temp_path);
		return AUDIT_CHAIN_E_IO;
	}
	snprintf(sidecar_path, path_length, "%s%s", log_path,
		AUDIT_CHAIN_SIDECAR_SUFFIX);
	snprintf(temp_path, path_length + 32, "%s.tmp.%ld", sidecar_path,
		(long)getpid());

	fd = open(temp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) {
		rc = AUDIT_CHAIN_E_IO;
		goto out;
	}
	stream = fdopen(fd, "w");
	if (stream == NULL) {
		close(fd);
		unlink(temp_path);
		rc = AUDIT_CHAIN_E_IO;
		goto out;
	}
	if (fprintf(stream, "audit-chain-anchor-v1\n") < 0 ||
	    fprintf(stream, "count=%" PRIu64 "\n", result->records) < 0 ||
	    fprintf(stream, "seq=%u\n", result->last_seq) < 0 ||
	    fprintf(stream, "head=%s\n",
			result->head_hex[0] ? result->head_hex : "") < 0 ||
	    fflush(stream) != 0 || fsync(fileno(stream)) != 0) {
		fclose(stream);
		unlink(temp_path);
		rc = AUDIT_CHAIN_E_IO;
		goto out;
	}
	if (fclose(stream) != 0) {
		unlink(temp_path);
		rc = AUDIT_CHAIN_E_IO;
		goto out;
	}
	if (rename(temp_path, sidecar_path) != 0) {
		unlink(temp_path);
		rc = AUDIT_CHAIN_E_IO;
		goto out;
	}

out:
	free(sidecar_path);
	free(temp_path);
	return rc;
}

int audit_chain_seal_file(const char *input_path, const char *output_path,
		uint32_t first_seq, int add_anchor, int write_sidecar,
		struct audit_chain_seal_result *result)
{
	FILE *input, *output;
	struct stat input_stat, output_stat;
	struct audit_chain_seal_result seal_result;
	int rc;

	if (input_path == NULL || output_path == NULL)
		return AUDIT_CHAIN_E_INVALID_ARG;
	if (result == NULL)
		result = &seal_result;

	if (stat(input_path, &input_stat) == 0 &&
	    stat(output_path, &output_stat) == 0 &&
	    input_stat.st_dev == output_stat.st_dev &&
	    input_stat.st_ino == output_stat.st_ino)
		return AUDIT_CHAIN_E_INVALID_ARG;

	input = fopen(input_path, "r");
	if (input == NULL)
		return AUDIT_CHAIN_E_IO;
	output = fopen(output_path, "w");
	if (output == NULL) {
		fclose(input);
		return AUDIT_CHAIN_E_IO;
	}

	rc = audit_chain_seal_stream(input, output, first_seq, add_anchor,
		result);
	if (fclose(output) != 0 && rc == AUDIT_CHAIN_OK)
		rc = AUDIT_CHAIN_E_IO;
	fclose(input);

	if (rc == AUDIT_CHAIN_OK && write_sidecar)
		rc = audit_chain_write_sidecar(output_path, result);
	return rc;
}
