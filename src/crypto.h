#ifndef AMISMB_CRYPTO_H
#define AMISMB_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* MD4 (RFC 1320) - used for NTLM password hash */
void md4_hash(const uint8_t *data, size_t len, uint8_t out[16]);

/* MD5 (RFC 1321) and HMAC-MD5 (RFC 2104) - used for NTLMv2 */
void md5_hash(const uint8_t *data, size_t len, uint8_t out[16]);
void hmac_md5(const uint8_t *key, size_t key_len,
              const uint8_t *data, size_t data_len,
              uint8_t out[16]);

/* SHA-256 (FIPS 180-4) and HMAC-SHA256 - used for SMB 2.x signing and SMB 3.x KDF */
typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buf[64];
} sha256_ctx_t;

void sha256_init(sha256_ctx_t *ctx);
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]);
void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32]);
void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out[32]);

/* SHA-512 (FIPS 180-4) - used for SMB 3.1.1 preauth integrity hash */
void sha512_hash(const uint8_t *data, size_t len, uint8_t out[64]);
void smb311_preauth_update(uint8_t hash[64], const uint8_t *msg, size_t msg_len);

/* AES-128 block cipher and AES-128-CMAC (RFC 4493) - used for SMB 3.x signing */
typedef struct {
    uint32_t rk[44];
} aes128_ctx_t;

void aes128_set_key(aes128_ctx_t *ctx, const uint8_t key[16]);
void aes128_encrypt_block(const aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
void aes128_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16]);

/* NIST SP800-108 Counter Mode KDF using HMAC-SHA256 (SMB 3.x key derivation) */
void sp800_108_kdf_sha256(const uint8_t key[16],
                          const char *label, size_t label_len,
                          const uint8_t *context, size_t context_len,
                          uint8_t out[16]);

/* Simple constant-time comparison */
int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

#endif /* AMISMB_CRYPTO_H */
