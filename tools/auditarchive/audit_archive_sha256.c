/* audit_archive_sha256.c -- standalone SHA-256 (FIPS 180-4) */

#include "audit_archive.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const uint32_t aa_sha256_k[64] = {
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

static uint32_t rotr32(uint32_t value, unsigned int bits)
{
	return (value >> bits) | (value << (32 - bits));
}

static uint32_t be32_load(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void be32_store(unsigned char *p, uint32_t value)
{
	p[0] = (unsigned char)(value >> 24);
	p[1] = (unsigned char)(value >> 16);
	p[2] = (unsigned char)(value >> 8);
	p[3] = (unsigned char)value;
}

static void be64_store(unsigned char *p, uint64_t value)
{
	unsigned int i;

	for (i = 0; i < 8; i++)
		p[i] = (unsigned char)((value >> (56 - i * 8)) & 0xff);
}

void aa_sha256_init(struct aa_sha256_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	ctx->state[0] = 0x6a09e667U;
	ctx->state[1] = 0xbb67ae85U;
	ctx->state[2] = 0x3c6ef372U;
	ctx->state[3] = 0xa54ff53aU;
	ctx->state[4] = 0x510e527fU;
	ctx->state[5] = 0x9b05688cU;
	ctx->state[6] = 0x1f83d9abU;
	ctx->state[7] = 0x5be0cd19U;
}

static void aa_sha256_transform(struct aa_sha256_ctx *ctx,
				const unsigned char block[64])
{
	uint32_t w[64], a, b, c, d, e, f, g, h;
	unsigned int i;

	for (i = 0; i < 16; i++)
		w[i] = be32_load(block + i * 4);
	for (i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i - 15], 7) ^
			rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = rotr32(w[i - 2], 17) ^
			rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0]; b = ctx->state[1];
	c = ctx->state[2]; d = ctx->state[3];
	e = ctx->state[4]; f = ctx->state[5];
	g = ctx->state[6]; h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^
			rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + aa_sha256_k[i] + w[i];
		uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^
			rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}

	ctx->state[0] += a; ctx->state[1] += b;
	ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f;
	ctx->state[6] += g; ctx->state[7] += h;
}

void aa_sha256_update(struct aa_sha256_ctx *ctx, const void *data,
		      size_t length)
{
	const unsigned char *p = data;
	size_t available = sizeof(ctx->buffer) - ctx->buffer_len;

	ctx->bit_length += (uint64_t)length * 8;
	if (ctx->buffer_len && length >= available) {
		memcpy(ctx->buffer + ctx->buffer_len, p, available);
		aa_sha256_transform(ctx, ctx->buffer);
		p += available;
		length -= available;
		ctx->buffer_len = 0;
	}
	while (length >= 64) {
		aa_sha256_transform(ctx, p);
		p += 64;
		length -= 64;
	}
	if (length) {
		memcpy(ctx->buffer + ctx->buffer_len, p, length);
		ctx->buffer_len += length;
	}
}

void aa_sha256_final(struct aa_sha256_ctx *ctx, unsigned char digest[32])
{
	unsigned char padding[64];
	size_t padding_len;
	unsigned int i;
	uint64_t message_bit_length = ctx->bit_length;

	padding[0] = 0x80;
	memset(padding + 1, 0, sizeof(padding) - 1);
	padding_len = ctx->buffer_len < 56 ?
		56 - ctx->buffer_len : 120 - ctx->buffer_len;
	aa_sha256_update(ctx, padding, padding_len);
	/* The final update above consumed padding but not the length block. */
	be64_store(ctx->buffer + 56, message_bit_length);
	aa_sha256_transform(ctx, ctx->buffer);

	for (i = 0; i < 8; i++)
		be32_store(digest + i * 4, ctx->state[i]);
}

void aa_sha256_hex(const void *data, size_t length, char hex[65])
{
	struct aa_sha256_ctx ctx;
	unsigned char digest[32];
	unsigned int i;

	aa_sha256_init(&ctx);
	aa_sha256_update(&ctx, data, length);
	aa_sha256_final(&ctx, digest);
	for (i = 0; i < 32; i++)
		snprintf(hex + i * 2, 3, "%02x", digest[i]);
	hex[64] = '\0';
}

int aa_sha256_stream(FILE *fp, char hex[65])
{
	struct aa_sha256_ctx ctx;
	unsigned char digest[32], buffer[65536];
	size_t count;

	aa_sha256_init(&ctx);
	while ((count = fread(buffer, 1, sizeof(buffer), fp)) > 0)
		aa_sha256_update(&ctx, buffer, count);
	if (ferror(fp))
		return AA_ERR_IO;
	aa_sha256_final(&ctx, digest);
	for (size_t i = 0; i < 32; i++)
		snprintf(hex + i * 2, 3, "%02x", digest[i]);
	hex[64] = '\0';
	return AA_OK;
}

int aa_sha256_file(const char *path, char hex[65])
{
	FILE *fp = fopen(path, "rb");
	int rc;

	if (fp == NULL)
		return AA_ERR_IO;
	rc = aa_sha256_stream(fp, hex);
	if (fclose(fp) != 0 && rc == AA_OK)
		rc = AA_ERR_IO;
	return rc;
}
