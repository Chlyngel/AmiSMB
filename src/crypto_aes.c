#include "crypto.h"
#include "endian.h"
#include <string.h>

/* Compact AES-128 implementation (FIPS 197) + AES-128-CMAC (RFC 4493) + SP800-108 KDF */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_rcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint32_t sub_word(uint32_t w)
{
    return ((uint32_t)aes_sbox[(w >> 24) & 0xFFU] << 24) |
           ((uint32_t)aes_sbox[(w >> 16) & 0xFFU] << 16) |
           ((uint32_t)aes_sbox[(w >> 8) & 0xFFU] << 8) |
           ((uint32_t)aes_sbox[w & 0xFFU]);
}

void aes128_set_key(aes128_ctx_t *ctx, const uint8_t key[16])
{
    int i;
    for (i = 0; i < 4; i++) {
        ctx->rk[i] = rd_be32(key + i * 4);
    }
    for (i = 4; i < 44; i++) {
        uint32_t temp = ctx->rk[i - 1];
        if ((i & 3) == 0) {
            temp = (temp << 8) | (temp >> 24);
            temp = sub_word(temp) ^ ((uint32_t)aes_rcon[i >> 2] << 24);
        }
        ctx->rk[i] = ctx->rk[i - 4] ^ temp;
    }
}

static inline uint8_t gf_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1bU : 0x00U));
}

static void add_round_key(uint8_t st[16], const uint32_t rk[4])
{
    int c;
    for (c = 0; c < 4; c++) {
        st[c * 4 + 0] ^= (uint8_t)(rk[c] >> 24);
        st[c * 4 + 1] ^= (uint8_t)(rk[c] >> 16);
        st[c * 4 + 2] ^= (uint8_t)(rk[c] >> 8);
        st[c * 4 + 3] ^= (uint8_t)(rk[c]);
    }
}

void aes128_encrypt_block(const aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    uint8_t t;
    int round, i, c;

    memcpy(s, in, 16);
    add_round_key(s, &ctx->rk[0]);

    for (round = 1; round <= 10; round++) {
        /* SubBytes */
        for (i = 0; i < 16; i++) {
            s[i] = aes_sbox[s[i]];
        }
        /* ShiftRows */
        t = s[1];  s[1] = s[5];   s[5] = s[9];   s[9] = s[13];  s[13] = t;
        t = s[2];  s[2] = s[10];  s[10] = t;
        t = s[6];  s[6] = s[14];  s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7];  s[7] = s[3];   s[3] = t;

        /* MixColumns (skip on final round) */
        if (round < 10) {
            for (c = 0; c < 4; c++) {
                uint8_t *col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t xr = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                col[0] ^= (uint8_t)(xr ^ gf_xtime((uint8_t)(a0 ^ a1)));
                col[1] ^= (uint8_t)(xr ^ gf_xtime((uint8_t)(a1 ^ a2)));
                col[2] ^= (uint8_t)(xr ^ gf_xtime((uint8_t)(a2 ^ a3)));
                col[3] ^= (uint8_t)(xr ^ gf_xtime((uint8_t)(a3 ^ a0)));
            }
        }
        add_round_key(s, &ctx->rk[round * 4]);
    }

    memcpy(out, s, 16);
}

static void cmac_leftshift_1bit(const uint8_t in[16], uint8_t out[16])
{
    uint8_t overflow = 0;
    int i;
    for (i = 15; i >= 0; i--) {
        uint8_t b = in[i];
        out[i] = (uint8_t)((b << 1) | overflow);
        overflow = (b & 0x80U) ? 1U : 0U;
    }
}

void aes128_cmac(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t mac[16])
{
    aes128_ctx_t ctx;
    uint8_t zero[16], l[16], k1[16], k2[16];
    uint8_t x[16], y[16], m_last[16];
    size_t n, i, j;
    int flag;

    aes128_set_key(&ctx, key);
    memset(zero, 0, 16);
    aes128_encrypt_block(&ctx, zero, l);

    cmac_leftshift_1bit(l, k1);
    if (l[0] & 0x80U) k1[15] ^= 0x87U;

    cmac_leftshift_1bit(k1, k2);
    if (k1[0] & 0x80U) k2[15] ^= 0x87U;

    n = (len + 15) / 16;
    if (n == 0) {
        n = 1;
        flag = 0;
    } else {
        flag = ((len % 16) == 0);
    }

    if (flag) {
        for (j = 0; j < 16; j++) {
            m_last[j] = (uint8_t)(msg[(n - 1) * 16 + j] ^ k1[j]);
        }
    } else {
        size_t rem = len % 16;
        uint8_t padded[16];
        memset(padded, 0, 16);
        if (rem > 0) {
            memcpy(padded, msg + (n - 1) * 16, rem);
        }
        padded[rem] = 0x80U;
        for (j = 0; j < 16; j++) {
            m_last[j] = (uint8_t)(padded[j] ^ k2[j]);
        }
    }

    memset(x, 0, 16);
    for (i = 0; i < n - 1; i++) {
        for (j = 0; j < 16; j++) {
            y[j] = (uint8_t)(x[j] ^ msg[i * 16 + j]);
        }
        aes128_encrypt_block(&ctx, y, x);
    }
    for (j = 0; j < 16; j++) {
        y[j] = (uint8_t)(m_last[j] ^ x[j]);
    }
    aes128_encrypt_block(&ctx, y, mac);
}

/* SMB 3.x KDF: Counter Mode KDF from NIST SP800-108 with HMAC-SHA256, L=128 bits */
void sp800_108_kdf_sha256(const uint8_t key[16],
                          const char *label, size_t label_len,
                          const uint8_t *context, size_t context_len,
                          uint8_t out[16])
{
    uint8_t buf[256];
    uint8_t digest[32];
    size_t pos = 0;

    if (4 + label_len + 1 + context_len + 4 > sizeof(buf)) {
        memset(out, 0, 16);
        return;
    }

    /* [i]_2 = 1 (big-endian uint32) */
    wr_be32(buf + pos, 1U);
    pos += 4;
    /* Label (including trailing NUL if caller didn't include it) */
    memcpy(buf + pos, label, label_len);
    pos += label_len;
    /* 0x00 separator */
    buf[pos++] = 0x00U;
    /* Context */
    if (context_len > 0 && context != NULL) {
        memcpy(buf + pos, context, context_len);
        pos += context_len;
    }
    /* [L]_2 = 128 (big-endian uint32) */
    wr_be32(buf + pos, 128U);
    pos += 4;

    hmac_sha256(key, 16, buf, pos, digest);
    memcpy(out, digest, 16);
}
