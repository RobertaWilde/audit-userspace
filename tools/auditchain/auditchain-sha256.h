/*
 * auditchain-sha256.h - SHA-256 digest for the auditchain hash chain.
 *
 * This implementation is intentionally self-contained so the audit chain
 * utility does not require an OpenSSL development package.
 */
#ifndef AUDITCHAIN_SHA256_H
#define AUDITCHAIN_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define AC_SHA256_DIGEST_SIZE 32U
#define AC_SHA256_HEX_SIZE 65U
#define AC_SHA256_BLOCK_SIZE 64U

struct ac_sha256_ctx {
	uint32_t state[8];
	uint64_t bit_length;
	uint8_t buffer[AC_SHA256_BLOCK_SIZE];
	size_t buffer_length;
};

/* Initialize a SHA-256 context with the FIPS 180-4 initial values. */
void ac_sha256_init(struct ac_sha256_ctx *ctx);

/* Add arbitrary bytes to a SHA-256 context. */
void ac_sha256_update(struct ac_sha256_ctx *ctx, const void *data,
	size_t length);

/* Finalize a SHA-256 context and write the 32-byte digest. */
void ac_sha256_final(struct ac_sha256_ctx *ctx,
	uint8_t digest[AC_SHA256_DIGEST_SIZE]);

/* Compute SHA-256 over one contiguous buffer. */
void ac_sha256_hash(const void *data, size_t length,
	uint8_t digest[AC_SHA256_DIGEST_SIZE]);

/* Encode a 32-byte digest as 64 lowercase hex characters plus NUL. */
void ac_sha256_hex(const uint8_t digest[AC_SHA256_DIGEST_SIZE],
	char hex[AC_SHA256_HEX_SIZE]);

#endif
