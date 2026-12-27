#include "crypto.h"
#include "endian.h"
#include <string.h>

static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
    return (x << n) | (x >> (32U - n));
}

static inline uint32_t rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static inline uint64_t rotr64(uint64_t x, unsigned int n)
{
    return (x >> n) | (x << (64U - n));
}

int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff;
}

/* ========================= MD4 (RFC 1320) ========================= */

static inline uint32_t md4_f(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (~x & z); }
static inline uint32_t md4_g(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (x & z) | (y & z); }
static inline uint32_t md4_h(uint32_t x, uint32_t y, uint32_t z) { return x ^ y ^ z; }

static void md4_block(uint32_t st[4], const uint8_t blk[64])
{
    uint32_t x[16];
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    int i;

    for (i = 0; i < 16; i++) {
        x[i] = rd_le32(blk + i * 4);
    }

    /* Round 1 */
    static const uint8_t r1s[4] = { 3, 7, 11, 19 };
    for (i = 0; i < 16; i++) {
        uint32_t t = rotl32(a + md4_f(b, c, d) + x[i], r1s[i & 3]);
        a = d; d = c; c = b; b = t;
    }

    /* Round 2 */
    static const uint8_t r2i[16] = { 0,4,8,12, 1,5,9,13, 2,6,10,14, 3,7,11,15 };
    static const uint8_t r2s[4] = { 3, 5, 9, 13 };
    for (i = 0; i < 16; i++) {
        uint32_t t = rotl32(a + md4_g(b, c, d) + x[r2i[i]] + 0x5A827999U, r2s[i & 3]);
        a = d; d = c; c = b; b = t;
    }

    /* Round 3 */
    static const uint8_t r3i[16] = { 0,8,4,12, 2,10,6,14, 1,9,5,13, 3,11,7,15 };
    static const uint8_t r3s[4] = { 3, 9, 11, 15 };
    for (i = 0; i < 16; i++) {
        uint32_t t = rotl32(a + md4_h(b, c, d) + x[r3i[i]] + 0x6ED9EBA1U, r3s[i & 3]);
        a = d; d = c; c = b; b = t;
    }

    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
}

void md4_hash(const uint8_t *data, size_t len, uint8_t out[16])
{
    uint32_t st[4] = { 0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U };
    uint8_t buf[64];
    size_t pos = 0, rem;
    uint64_t bits = (uint64_t)len * 8ULL;

    while (len - pos >= 64) {
        md4_block(st, data + pos);
        pos += 64;
    }

    rem = len - pos;
    memset(buf, 0, sizeof(buf));
    if (rem > 0) {
        memcpy(buf, data + pos, rem);
    }
    buf[rem++] = 0x80U;
    if (rem > 56) {
        md4_block(st, buf);
        memset(buf, 0, sizeof(buf));
    }
    wr_le64(buf + 56, bits);
    md4_block(st, buf);

    wr_le32(out + 0, st[0]);
    wr_le32(out + 4, st[1]);
    wr_le32(out + 8, st[2]);
    wr_le32(out + 12, st[3]);
}

/* ========================= MD5 (RFC 1321) ========================= */

static const uint32_t md5_k[64] = {
    0xd76aa478U,0xe8c7b756U,0x242070dbU,0xc1bdceeeU,
    0xf57c0fafU,0x4787c62aU,0xa8304613U,0xfd469501U,
    0x698098d8U,0x8b44f7afU,0xffff5bb1U,0x895cd7beU,
    0x6b901122U,0xfd987193U,0xa679438eU,0x49b40821U,
    0xf61e2562U,0xc040b340U,0x265e5a51U,0xe9b6c7aaU,
    0xd62f105dU,0x02441453U,0xd8a1e681U,0xe7d3fbc8U,
    0x21e1cde6U,0xc33707d6U,0xf4d50d87U,0x455a14edU,
    0xa9e3e905U,0xfcefa3f8U,0x676f02d9U,0x8d2a4c8aU,
    0xfffa3942U,0x8771f681U,0x6d9d6122U,0xfde5380cU,
    0xa4beea44U,0x4bdecfa9U,0xf6bb4b60U,0xbebfbc70U,
    0x289b7ec6U,0xeaa127faU,0xd4ef3085U,0x04881d05U,
    0xd9d4d039U,0xe6db99e5U,0x1fa27cf8U,0xc4ac5665U,
    0xf4292244U,0x432aff97U,0xab9423a7U,0xfc93a039U,
    0x655b59c3U,0x8f0ccc92U,0xffeff47dU,0x85845dd1U,
    0x6fa87e4fU,0xfe2ce6e0U,0xa3014314U,0x4e0811a1U,
    0xf7537e82U,0xbd3af235U,0x2ad7d2bbU,0xeb86d391U
};

static const uint8_t md5_s[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};

typedef struct {
    uint32_t st[4];
    uint64_t count;
    uint8_t buf[64];
} md5_ctx_t;

static void md5_block(uint32_t st[4], const uint8_t blk[64])
{
    uint32_t m[16];
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    int i;

    for (i = 0; i < 16; i++) {
        m[i] = rd_le32(blk + i * 4);
    }

    for (i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = (uint32_t)i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (uint32_t)((5 * i + 1) & 15);
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (uint32_t)((3 * i + 5) & 15);
        } else {
            f = c ^ (b | ~d);
            g = (uint32_t)((7 * i) & 15);
        }
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + rotl32(a + f + md5_k[i] + m[g], md5_s[i]);
        a = tmp;
    }

    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
}

static void md5_init(md5_ctx_t *ctx)
{
    ctx->st[0] = 0x67452301U;
    ctx->st[1] = 0xefcdab89U;
    ctx->st[2] = 0x98badcfeU;
    ctx->st[3] = 0x10325476U;
    ctx->count = 0;
}

static void md5_update(md5_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->count += len;

    while (len > 0) {
        size_t take = 64 - idx;
        if (take > len) take = len;
        memcpy(ctx->buf + idx, data, take);
        data += take;
        len -= take;
        idx += take;
        if (idx == 64) {
            md5_block(ctx->st, ctx->buf);
            idx = 0;
        }
    }
}

static void md5_final(md5_ctx_t *ctx, uint8_t out[16])
{
    uint64_t bits = ctx->count * 8ULL;
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->buf[idx++] = 0x80U;
    if (idx > 56) {
        memset(ctx->buf + idx, 0, 64 - idx);
        md5_block(ctx->st, ctx->buf);
        idx = 0;
    }
    memset(ctx->buf + idx, 0, 56 - idx);
    wr_le64(ctx->buf + 56, bits);
    md5_block(ctx->st, ctx->buf);

    wr_le32(out + 0, ctx->st[0]);
    wr_le32(out + 4, ctx->st[1]);
    wr_le32(out + 8, ctx->st[2]);
    wr_le32(out + 12, ctx->st[3]);
}

void md5_hash(const uint8_t *data, size_t len, uint8_t out[16])
{
    md5_ctx_t ctx;
    md5_init(&ctx);
    md5_update(&ctx, data, len);
    md5_final(&ctx, out);
}

void hmac_md5(const uint8_t *key, size_t key_len,
              const uint8_t *data, size_t data_len,
              uint8_t out[16])
{
    uint8_t kpad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[16];
    md5_ctx_t ctx;
    size_t i;

    memset(kpad, 0, sizeof(kpad));
    if (key_len > 64) {
        md5_hash(key, key_len, kpad);
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }

    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36U);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5cU);
    }

    md5_init(&ctx);
    md5_update(&ctx, ipad, 64);
    md5_update(&ctx, data, data_len);
    md5_final(&ctx, inner);

    md5_init(&ctx);
    md5_update(&ctx, opad, 64);
    md5_update(&ctx, inner, 16);
    md5_final(&ctx, out);
}

/* ========================= SHA-256 (FIPS 180-4) ========================= */

static const uint32_t sha256_k[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static void sha256_block(uint32_t st[8], const uint8_t blk[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = rd_be32(blk + i * 4);
    }
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = st[0]; b = st[1]; c = st[2]; d = st[3];
    e = st[4]; f = st[5]; g = st[6]; h = st[7];

    for (i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t temp1 = h + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void sha256_init(sha256_ctx_t *ctx)
{
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->count = 0;
}

void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t idx = (size_t)(ctx->count & 63U);
    ctx->count += len;

    while (len > 0) {
        size_t take = 64 - idx;
        if (take > len) take = len;
        memcpy(ctx->buf + idx, data, take);
        data += take;
        len -= take;
        idx += take;
        if (idx == 64) {
            sha256_block(ctx->state, ctx->buf);
            idx = 0;
        }
    }
}

void sha256_final(sha256_ctx_t *ctx, uint8_t out[32])
{
    uint64_t bits = ctx->count * 8ULL;
    size_t idx = (size_t)(ctx->count & 63U);
    int i;

    ctx->buf[idx++] = 0x80U;
    if (idx > 56) {
        memset(ctx->buf + idx, 0, 64 - idx);
        sha256_block(ctx->state, ctx->buf);
        idx = 0;
    }
    memset(ctx->buf + idx, 0, 56 - idx);
    wr_be64(ctx->buf + 56, bits);
    sha256_block(ctx->state, ctx->buf);

    for (i = 0; i < 8; i++) {
        wr_be32(out + i * 4, ctx->state[i]);
    }
}

void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32])
{
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

void hmac_sha256(const uint8_t *key, size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t out[32])
{
    uint8_t kpad[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    sha256_ctx_t ctx;
    size_t i;

    memset(kpad, 0, sizeof(kpad));
    if (key_len > 64) {
        sha256_hash(key, key_len, kpad);
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }

    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36U);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5cU);
    }

    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
}

/* ========================= SHA-512 (FIPS 180-4) ========================= */

static const uint64_t sha512_k[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

static inline uint64_t rd_be64(const uint8_t *p)
{
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

typedef struct {
    uint64_t st[8];
    uint64_t count;
    uint8_t buf[128];
} sha512_ctx_t;

static void sha512_block(uint64_t st[8], const uint8_t blk[128])
{
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = rd_be64(blk + i * 8);
    }
    for (i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = st[0]; b = st[1]; c = st[2]; d = st[3];
    e = st[4]; f = st[5]; g = st[6]; h = st[7];

    for (i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t temp1 = h + S1 + ch + sha512_k[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

static void sha512_init(sha512_ctx_t *ctx)
{
    ctx->st[0] = 0x6a09e667f3bcc908ULL;
    ctx->st[1] = 0xbb67ae8584caa73bULL;
    ctx->st[2] = 0x3c6ef372fe94f82bULL;
    ctx->st[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->st[4] = 0x510e527fade682d1ULL;
    ctx->st[5] = 0x9b05688c2b3e6c1fULL;
    ctx->st[6] = 0x1f83d9abfb41bd6bULL;
    ctx->st[7] = 0x5be0cd19137e2179ULL;
    ctx->count = 0;
}

static void sha512_update(sha512_ctx_t *ctx, const uint8_t *data, size_t len)
{
    size_t idx = (size_t)(ctx->count & 127U);
    ctx->count += len;

    while (len > 0) {
        size_t take = 128 - idx;
        if (take > len) take = len;
        memcpy(ctx->buf + idx, data, take);
        data += take;
        len -= take;
        idx += take;
        if (idx == 128) {
            sha512_block(ctx->st, ctx->buf);
            idx = 0;
        }
    }
}

static void sha512_final(sha512_ctx_t *ctx, uint8_t out[64])
{
    uint64_t bits_lo = ctx->count << 3;
    uint64_t bits_hi = ctx->count >> 61;
    size_t idx = (size_t)(ctx->count & 127U);
    int i;

    ctx->buf[idx++] = 0x80U;
    if (idx > 112) {
        memset(ctx->buf + idx, 0, 128 - idx);
        sha512_block(ctx->st, ctx->buf);
        idx = 0;
    }
    memset(ctx->buf + idx, 0, 112 - idx);
    wr_be64(ctx->buf + 112, bits_hi);
    wr_be64(ctx->buf + 120, bits_lo);
    sha512_block(ctx->st, ctx->buf);

    for (i = 0; i < 8; i++) {
        wr_be64(out + i * 8, ctx->st[i]);
    }
}

void sha512_hash(const uint8_t *data, size_t len, uint8_t out[64])
{
    sha512_ctx_t ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, data, len);
    sha512_final(&ctx, out);
}

void smb311_preauth_update(uint8_t hash[64], const uint8_t *msg, size_t msg_len)
{
    sha512_ctx_t ctx;
    sha512_init(&ctx);
    sha512_update(&ctx, hash, 64);
    sha512_update(&ctx, msg, msg_len);
    sha512_final(&ctx, hash);
}
