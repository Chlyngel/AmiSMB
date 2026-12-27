#include "ntlm.h"
#include "crypto.h"
#include "endian.h"
#include <string.h>
#include <ctype.h>

/* NTLMSSP Negotiate flags */
#define NTLMSSP_NEGOTIATE_UNICODE        0x00000001U
#define NTLMSSP_REQUEST_TARGET           0x00000004U
#define NTLMSSP_NEGOTIATE_SIGN           0x00000010U
#define NTLMSSP_NEGOTIATE_NTLM           0x00000200U
#define NTLMSSP_NEGOTIATE_ALWAYS_SIGN    0x00008000U
#define NTLMSSP_NEGOTIATE_EXTENDED_SEC   0x00080000U
#define NTLMSSP_NEGOTIATE_TARGET_INFO    0x00800000U
#define NTLMSSP_NEGOTIATE_128            0x20000000U
#define NTLMSSP_NEGOTIATE_56             0x80000000U
#define NTLMSSP_NEGOTIATE_KEY_EXCH       0x40000000U

/* MsvAvId values */
#define MSV_AV_EOL         0
#define MSV_AV_TIMESTAMP   7

static const uint8_t ntlmssp_sig[8] = { 'N','T','L','M','S','S','P',0 };

/* OID for NTLMSSP: 1.3.6.1.4.1.311.2.2.10 */
static const uint8_t oid_ntlmssp[12] = {
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a
};

/* OID for SPNEGO: 1.3.6.1.5.5.2 */
static const uint8_t oid_spnego[8] = {
    0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02
};

size_t utf8_to_utf16le(const char *src, uint8_t *dst, size_t dst_cap, int uppercase)
{
    size_t out = 0;
    const unsigned char *p = (const unsigned char *)src;
    if (!src || !dst) return 0;

    while (*p && out + 2 <= dst_cap) {
        uint16_t ch = *p++;
        if (uppercase && ch >= 'a' && ch <= 'z') {
            ch = (uint16_t)(ch - 32);
        }
        /* Handle basic 2-byte UTF-8 if present */
        if ((ch & 0xE0U) == 0xC0U && (p[0] & 0xC0U) == 0x80U) {
            ch = (uint16_t)(((ch & 0x1FU) << 6) | (p[0] & 0x3FU));
            p++;
        } else if ((ch & 0xF0U) == 0xE0U && (p[0] & 0xC0U) == 0x80U && (p[1] & 0xC0U) == 0x80U) {
            ch = (uint16_t)(((ch & 0x0FU) << 12) | ((p[0] & 0x3FU) << 6) | (p[1] & 0x3FU));
            p += 2;
        }
        wr_le16(dst + out, ch);
        out += 2;
    }
    return out;
}

size_t utf16le_to_utf8(const uint8_t *src, size_t src_bytes, char *dst, size_t dst_cap)
{
    size_t in = 0, out = 0;
    if (!dst || dst_cap == 0) return 0;
    while (in + 1 < src_bytes && out + 1 < dst_cap) {
        uint16_t ch = rd_le16(src + in);
        in += 2;
        if (ch == 0) break;
        if (ch < 0x100U) {
            dst[out++] = (char)ch;
        } else {
            dst[out++] = '?';
        }
    }
    dst[out] = '\0';
    return out;
}

/* Safe string copy helper */
static void copy_str(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void ntlm_init(ntlm_ctx_t *ctx, const char *domain, const char *user,
               const char *password, const char *workstation, int anonymous)
{
    memset(ctx, 0, sizeof(*ctx));
    copy_str(ctx->domain, sizeof(ctx->domain), domain ? domain : "");
    copy_str(ctx->user, sizeof(ctx->user), user ? user : "");
    copy_str(ctx->password, sizeof(ctx->password), password ? password : "");
    copy_str(ctx->workstation, sizeof(ctx->workstation), workstation ? workstation : "AMIGA");
    ctx->anonymous = anonymous ? 1 : 0;
}

/* DER length encoder */
static size_t der_put_len(uint8_t *out, size_t len)
{
    if (len < 128) {
        out[0] = (uint8_t)len;
        return 1;
    } else if (len < 256) {
        out[0] = 0x81U;
        out[1] = (uint8_t)len;
        return 2;
    } else {
        out[0] = 0x82U;
        out[1] = (uint8_t)((len >> 8) & 0xFFU);
        out[2] = (uint8_t)(len & 0xFFU);
        return 3;
    }
}

static size_t der_len_size(size_t len)
{
    if (len < 128) return 1;
    if (len < 256) return 2;
    return 3;
}

static size_t spnego_wrap_init(const uint8_t *tok, size_t tok_len, uint8_t *out, size_t cap)
{
    /* [2] mechToken ::= [2] OCTET STRING */
    size_t oct_inner = tok_len;
    size_t oct_total = 1 + der_len_size(oct_inner) + oct_inner;
    size_t a2_total = 1 + der_len_size(oct_total) + oct_total;

    /* [0] mechTypes ::= [0] SEQUENCE OF OID (ntlmssp) */
    size_t seq_oid_inner = sizeof(oid_ntlmssp);
    size_t seq_oid_total = 1 + der_len_size(seq_oid_inner) + seq_oid_inner;
    size_t a0_total = 1 + der_len_size(seq_oid_total) + seq_oid_total;

    /* NegTokenInit ::= SEQUENCE { a0, a2 } */
    size_t init_inner = a0_total + a2_total;
    size_t init_total = 1 + der_len_size(init_inner) + init_inner;
    size_t ctx0_total = 1 + der_len_size(init_total) + init_total;

    /* InitialContextToken ::= [APPLICATION 0] IMPLICIT SEQUENCE { oid_spnego, ctx0 } */
    size_t app_inner = sizeof(oid_spnego) + ctx0_total;
    size_t app_total = 1 + der_len_size(app_inner) + app_inner;

    size_t p = 0;
    if (app_total > cap) return 0;

    out[p++] = 0x60U; p += der_put_len(out + p, app_inner);
    memcpy(out + p, oid_spnego, sizeof(oid_spnego)); p += sizeof(oid_spnego);
    out[p++] = 0xA0U; p += der_put_len(out + p, init_total);
    out[p++] = 0x30U; p += der_put_len(out + p, init_inner);
    out[p++] = 0xA0U; p += der_put_len(out + p, seq_oid_total);
    out[p++] = 0x30U; p += der_put_len(out + p, seq_oid_inner);
    memcpy(out + p, oid_ntlmssp, sizeof(oid_ntlmssp)); p += sizeof(oid_ntlmssp);
    out[p++] = 0xA2U; p += der_put_len(out + p, oct_total);
    out[p++] = 0x04U; p += der_put_len(out + p, oct_inner);
    memcpy(out + p, tok, tok_len); p += tok_len;
    return p;
}

static size_t spnego_wrap_resp(const uint8_t *tok, size_t tok_len, uint8_t *out, size_t cap)
{
    /* NegTokenResp ::= [1] SEQUENCE { [2] responseToken OCTET STRING } */
    size_t oct_total = 1 + der_len_size(tok_len) + tok_len;
    size_t a2_total = 1 + der_len_size(oct_total) + oct_total;
    size_t seq_total = 1 + der_len_size(a2_total) + a2_total;
    size_t total = 1 + der_len_size(seq_total) + seq_total;

    size_t p = 0;
    if (total > cap) return 0;

    out[p++] = 0xA1U; p += der_put_len(out + p, seq_total);
    out[p++] = 0x30U; p += der_put_len(out + p, a2_total);
    out[p++] = 0xA2U; p += der_put_len(out + p, oct_total);
    out[p++] = 0x04U; p += der_put_len(out + p, tok_len);
    memcpy(out + p, tok, tok_len); p += tok_len;
    return p;
}

size_t ntlm_build_negotiate(ntlm_ctx_t *ctx, uint8_t *out, size_t out_cap, int wrap_spnego)
{
    uint8_t msg[64];
    uint32_t flags = NTLMSSP_NEGOTIATE_UNICODE |
                     NTLMSSP_REQUEST_TARGET |
                     NTLMSSP_NEGOTIATE_SIGN |
                     NTLMSSP_NEGOTIATE_NTLM |
                     NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
                     NTLMSSP_NEGOTIATE_EXTENDED_SEC |
                     NTLMSSP_NEGOTIATE_128 |
                     NTLMSSP_NEGOTIATE_56;
    size_t msg_len = 32;

    memset(msg, 0, sizeof(msg));
    memcpy(msg, ntlmssp_sig, 8);
    wr_le32(msg + 8, 1U); /* Type 1: Negotiate */
    wr_le32(msg + 12, flags);
    /* DomainNameFields = empty (offset 32, len 0) */
    wr_le32(msg + 20, 32U);
    /* WorkstationFields = empty (offset 32, len 0) */
    wr_le32(msg + 28, 32U);
    (void)ctx;

    if (wrap_spnego) {
        return spnego_wrap_init(msg, msg_len, out, out_cap);
    }
    if (msg_len > out_cap) return 0;
    memcpy(out, msg, msg_len);
    return msg_len;
}

/* Locate raw NTLMSSP header inside raw or SPNEGO-wrapped buffer */
static const uint8_t *find_ntlmssp(const uint8_t *in, size_t in_len, size_t *rem_len)
{
    size_t i;
    if (!in || in_len < 12) return NULL;
    for (i = 0; i + 12 <= in_len; i++) {
        if (memcmp(in + i, ntlmssp_sig, 8) == 0 && rd_le32(in + i + 8) == 2U) {
            *rem_len = in_len - i;
            return in + i;
        }
    }
    return NULL;
}

int ntlm_parse_challenge(ntlm_ctx_t *ctx, const uint8_t *in, size_t in_len)
{
    size_t len = 0;
    const uint8_t *p = find_ntlmssp(in, in_len, &len);
    if (!p || len < 32) {
        return -1;
    }

    ctx->negotiated_flags = rd_le32(p + 20);
    memcpy(ctx->server_challenge, p + 24, 8);
    ctx->target_info_len = 0;
    ctx->timestamp = 0;

    if (len >= 48) {
        uint16_t ti_len = rd_le16(p + 40);
        uint32_t ti_off = rd_le32(p + 44);
        if (ti_len > 0 && ti_off + ti_len <= len && ti_len <= sizeof(ctx->target_info)) {
            memcpy(ctx->target_info, p + ti_off, ti_len);
            ctx->target_info_len = ti_len;

            /* Extract MsvAvTimestamp if server provided it */
            size_t off = 0;
            while (off + 4 <= ti_len) {
                uint16_t av_id = rd_le16(ctx->target_info + off);
                uint16_t av_len = rd_le16(ctx->target_info + off + 2);
                off += 4;
                if (av_id == MSV_AV_EOL || off + av_len > ti_len) break;
                if (av_id == MSV_AV_TIMESTAMP && av_len == 8) {
                    ctx->timestamp = rd_le64(ctx->target_info + off);
                }
                off += av_len;
            }
        }
    }

    return 0;
}

size_t ntlm_build_authenticate(ntlm_ctx_t *ctx,
                               const uint8_t client_challenge[8],
                               uint64_t filetime_now,
                               uint8_t *out, size_t out_cap,
                               int wrap_spnego)
{
    uint8_t msg[1280];
    uint8_t dom_u16[256];
    uint8_t user_u16[256];
    uint8_t user_up_u16[256];
    uint8_t dom_up_u16[256];
    uint8_t ws_u16[128];
    uint8_t pw_u16[256];

    size_t dom_len = 0, user_len = 0, ws_len = 0, pw_len = 0;
    size_t user_up_len = 0, dom_up_len = 0;

    uint8_t nt_resp[600];
    size_t nt_resp_len = 0;
    uint8_t lm_resp[24];
    size_t lm_resp_len = 24;

    memset(msg, 0, sizeof(msg));
    memset(lm_resp, 0, sizeof(lm_resp));
    ctx->has_session_key = 0;
    memset(ctx->session_key, 0, NTLM_KEY_LEN);

    ws_len = utf8_to_utf16le(ctx->workstation, ws_u16, sizeof(ws_u16), 0);

    if (ctx->anonymous || (ctx->user[0] == '\0' && ctx->password[0] == '\0')) {
        /* Anonymous / Guest NTLM Type 3 */
        nt_resp_len = 0;
        lm_resp_len = 0;
        dom_len = 0;
        user_len = 0;
    } else {
        uint8_t nt_hash[16];
        uint8_t ntlmv2_hash[16];
        uint8_t user_dom_buf[512];
        uint8_t temp_buf[600];
        uint8_t nt_proof[16];
        uint64_t ts = ctx->timestamp ? ctx->timestamp : filetime_now;
        size_t ti_len = ctx->target_info_len;
        size_t temp_len;

        dom_len = utf8_to_utf16le(ctx->domain, dom_u16, sizeof(dom_u16), 0);
        user_len = utf8_to_utf16le(ctx->user, user_u16, sizeof(user_u16), 0);
        user_up_len = utf8_to_utf16le(ctx->user, user_up_u16, sizeof(user_up_u16), 1);
        dom_up_len = utf8_to_utf16le(ctx->domain, dom_up_u16, sizeof(dom_up_u16), 0);
        pw_len = utf8_to_utf16le(ctx->password, pw_u16, sizeof(pw_u16), 0);

        /* NTOWFv1 = MD4(UNICODE(password)) */
        md4_hash(pw_u16, pw_len, nt_hash);

        /* NTOWFv2 = HMAC-MD5(NTOWFv1, UNICODE(UPPER(user) + domain)) */
        if (user_up_len + dom_up_len > sizeof(user_dom_buf)) return 0;
        memcpy(user_dom_buf, user_up_u16, user_up_len);
        memcpy(user_dom_buf + user_up_len, dom_up_u16, dom_up_len);
        hmac_md5(nt_hash, 16, user_dom_buf, user_up_len + dom_up_len, ntlmv2_hash);

        /* Build NTLMv2 temp blob:
         * 0: RespType=1, HiRespType=1, Reserved1=0, Reserved2=0 (8 bytes)
         * 8: TimeStamp (8 bytes LE)
         * 16: ClientChallenge (8 bytes)
         * 24: Reserved3=0 (4 bytes)
         * 28: TargetInfo (ti_len bytes) + 4 bytes EOL if needed
         */
        if (28 + ti_len + 4 > sizeof(temp_buf)) {
            ti_len = sizeof(temp_buf) - 32;
        }
        memset(temp_buf, 0, sizeof(temp_buf));
        temp_buf[0] = 0x01U;
        temp_buf[1] = 0x01U;
        wr_le64(temp_buf + 8, ts);
        memcpy(temp_buf + 16, client_challenge, 8);
        if (ti_len > 0) {
            memcpy(temp_buf + 28, ctx->target_info, ti_len);
        }
        temp_len = 28 + ti_len + 4;

        /* NTProofStr = HMAC-MD5(ResponseKeyNT, ServerChallenge || temp) */
        {
            uint8_t mac_in[8 + sizeof(temp_buf)];
            memcpy(mac_in, ctx->server_challenge, 8);
            memcpy(mac_in + 8, temp_buf, temp_len);
            hmac_md5(ntlmv2_hash, 16, mac_in, 8 + temp_len, nt_proof);
        }

        if (16 + temp_len > sizeof(nt_resp)) return 0;
        memcpy(nt_resp, nt_proof, 16);
        memcpy(nt_resp + 16, temp_buf, temp_len);
        nt_resp_len = 16 + temp_len;

        /* SessionBaseKey = HMAC-MD5(ResponseKeyNT, NTProofStr) */
        hmac_md5(ntlmv2_hash, 16, nt_proof, 16, ctx->session_key);
        ctx->has_session_key = 1;

        /* Clear sensitive password buffer */
        memset(pw_u16, 0, sizeof(pw_u16));
        memset(nt_hash, 0, sizeof(nt_hash));
        memset(ntlmv2_hash, 0, sizeof(ntlmv2_hash));
    }

    uint32_t flags = NTLMSSP_NEGOTIATE_UNICODE |
                     NTLMSSP_NEGOTIATE_SIGN |
                     NTLMSSP_NEGOTIATE_NTLM |
                     NTLMSSP_NEGOTIATE_ALWAYS_SIGN |
                     NTLMSSP_NEGOTIATE_EXTENDED_SEC |
                     NTLMSSP_NEGOTIATE_128 |
                     NTLMSSP_NEGOTIATE_56;

    size_t hdr_len = 64;
    size_t off = hdr_len;

    if (off + dom_len + user_len + ws_len + lm_resp_len + nt_resp_len > sizeof(msg)) {
        return 0;
    }

    memcpy(msg, ntlmssp_sig, 8);
    wr_le32(msg + 8, 3U); /* Type 3: Authenticate */

    /* LmChallengeResponseFields (offset 12) */
    wr_le16(msg + 12, (uint16_t)lm_resp_len);
    wr_le16(msg + 14, (uint16_t)lm_resp_len);
    wr_le32(msg + 16, (uint32_t)(off + dom_len + user_len + ws_len));

    /* NtChallengeResponseFields (offset 20) */
    wr_le16(msg + 20, (uint16_t)nt_resp_len);
    wr_le16(msg + 22, (uint16_t)nt_resp_len);
    wr_le32(msg + 24, (uint32_t)(off + dom_len + user_len + ws_len + lm_resp_len));

    /* DomainNameFields (offset 28) */
    wr_le16(msg + 28, (uint16_t)dom_len);
    wr_le16(msg + 30, (uint16_t)dom_len);
    wr_le32(msg + 32, (uint32_t)off);

    /* UserNameFields (offset 36) */
    wr_le16(msg + 36, (uint16_t)user_len);
    wr_le16(msg + 38, (uint16_t)user_len);
    wr_le32(msg + 40, (uint32_t)(off + dom_len));

    /* WorkstationFields (offset 44) */
    wr_le16(msg + 44, (uint16_t)ws_len);
    wr_le16(msg + 46, (uint16_t)ws_len);
    wr_le32(msg + 48, (uint32_t)(off + dom_len + user_len));

    /* EncryptedRandomSessionKeyFields (offset 52) = empty */
    wr_le16(msg + 52, 0);
    wr_le16(msg + 54, 0);
    wr_le32(msg + 56, (uint32_t)(off + dom_len + user_len + ws_len + lm_resp_len + nt_resp_len));

    /* NegotiateFlags (offset 60) */
    wr_le32(msg + 60, flags);

    if (dom_len > 0) { memcpy(msg + off, dom_u16, dom_len); off += dom_len; }
    if (user_len > 0) { memcpy(msg + off, user_u16, user_len); off += user_len; }
    if (ws_len > 0) { memcpy(msg + off, ws_u16, ws_len); off += ws_len; }
    if (lm_resp_len > 0) { memcpy(msg + off, lm_resp, lm_resp_len); off += lm_resp_len; }
    if (nt_resp_len > 0) { memcpy(msg + off, nt_resp, nt_resp_len); off += nt_resp_len; }

    if (wrap_spnego) {
        return spnego_wrap_resp(msg, off, out, out_cap);
    }
    if (off > out_cap) return 0;
    memcpy(out, msg, off);
    return off;
}
