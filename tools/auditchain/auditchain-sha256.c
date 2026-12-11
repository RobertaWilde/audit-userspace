/*
 * auditchain-sha256.c - FIPS 180-4 SHA-256 implementation.
 */

#include "auditchain-sha256.h"

#include <string.h>

static const uint32_t ac_sha256_k[64] = {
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

#define AC_ROTR32(value, bits) \
	(((value) >> (bits)) | ((value) << (32U - (bits))))

static uint32_t ac_load_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void ac_store_be32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)(value >> 24);
	p[1] = (uint8_t)(value >> 16);
	p[2] = (uint8_t)(value >> 8);
	p[3] = (uint8_t)value;
}

static void ac_sha256_transform(struct ac_sha256_ctx *ctx,
	const uint8_t block[AC_SHA256_BLOCK_SIZE])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	unsigned int i;

	for (i = 0; i < 16; i++)
		w[i] = ac_load_be32(block + i * 4);
	for (i = 16; i < 64; i++) {
		uint32_t s0 = AC_ROTR32(w[i - 15], 7) ^
			AC_ROTR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = AC_ROTR32(w[i - 2], 17) ^
			AC_ROTR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = AC_ROTR32(e, 6) ^ AC_ROTR32(e, 11) ^
			AC_ROTR32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t temp1 = h + s1 + ch + ac_sha256_k[i] + w[i];
		uint32_t s0 = AC_ROTR32(a, 2) ^ AC_ROTR32(a, 13) ^
			AC_ROTR32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

void ac_sha256_init(struct ac_sha256_ctx *ctx)
{
	if (ctx == NULL)
		return;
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

void ac_sha256_update(struct ac_sha256_ctx *ctx, const void *data,
	size_t length)
{
	const uint8_t *p = data;
	size_t i;

	if (ctx == NULL || data == NULL || length == 0)
		return;
	ctx->bit_length += (uint64_t)length * 8U;
	for (i = 0; i < length; i++) {
		ctx->buffer[ctx->buffer_length++] = p[i];
		if (ctx->buffer_length == AC_SHA256_BLOCK_SIZE) {
			ac_sha256_transform(ctx, ctx->buffer);
			ctx->buffer_length = 0;
		}
	}
}

void ac_sha256_final(struct ac_sha256_ctx *ctx,
	uint8_t digest[AC_SHA256_DIGEST_SIZE])
{
	uint64_t bit_length;
	unsigned int i;

	if (ctx == NULL || digest == NULL)
		return;
	bit_length = ctx->bit_length;
	ctx->buffer[ctx->buffer_length++] = 0x80U;
	if (ctx->buffer_length > 56U) {
		while (ctx->buffer_length < AC_SHA256_BLOCK_SIZE)
			ctx->buffer[ctx->buffer_length++] = 0;
		ac_sha256_transform(ctx, ctx->buffer);
		ctx->buffer_length = 0;
	}
	while (ctx->buffer_length < 56U)
		ctx->buffer[ctx->buffer_length++] = 0;
	for (i = 0; i < 8; i++)
		ctx->buffer[56 + i] =
			(uint8_t)(bit_length >> (56 - i * 8));
	ac_sha256_transform(ctx, ctx->buffer);
	for (i = 0; i < 8; i++)
		ac_store_be32(digest + i * 4, ctx->state[i]);
}

void ac_sha256_hash(const void *data, size_t length,
	uint8_t digest[AC_SHA256_DIGEST_SIZE])
{
	struct ac_sha256_ctx ctx;

	ac_sha256_init(&ctx);
	ac_sha256_update(&ctx, data, length);
	ac_sha256_final(&ctx, digest);
}

void ac_sha256_hex(const uint8_t digest[AC_SHA256_DIGEST_SIZE],
	char hex[AC_SHA256_HEX_SIZE])
{
	static const char digits[] = "0123456789abcdef";
	unsigned int i;

	if (digest == NULL || hex == NULL)
		return;
	for (i = 0; i < AC_SHA256_DIGEST_SIZE; i++) {
		hex[i * 2] = digits[digest[i] >> 4];
		hex[i * 2 + 1] = digits[digest[i] & 0x0f];
	}
	hex[AC_SHA256_DIGEST_SIZE * 2] = '\0';
}
