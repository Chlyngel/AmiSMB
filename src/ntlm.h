#ifndef AMISMB_NTLM_H
#define AMISMB_NTLM_H

#include <stdint.h>
#include <stddef.h>

#define NTLM_KEY_LEN 16

typedef struct {
    char domain[128];
    char user[128];
    char password[128];
    char workstation[64];
    int anonymous;

    uint8_t server_challenge[8];
    uint32_t negotiated_flags;
    uint8_t session_key[NTLM_KEY_LEN];
    int has_session_key;
    uint64_t timestamp;
    uint8_t target_info[512];
    size_t target_info_len;
} ntlm_ctx_t;

void ntlm_init(ntlm_ctx_t *ctx, const char *domain, const char *user,
               const char *password, const char *workstation, int anonymous);

/* Build NTLMSSP Type 1 Negotiate message (raw, or SPNEGO-wrapped if wrap_spnego != 0) */
size_t ntlm_build_negotiate(ntlm_ctx_t *ctx, uint8_t *out, size_t out_cap, int wrap_spnego);

/* Parse NTLMSSP Type 2 Challenge (handles raw NTLMSSP or SPNEGO-wrapped) */
int ntlm_parse_challenge(ntlm_ctx_t *ctx, const uint8_t *in, size_t in_len);

/* Build NTLMSSP Type 3 Authenticate message with NTLMv2 response */
size_t ntlm_build_authenticate(ntlm_ctx_t *ctx,
                               const uint8_t client_challenge[8],
                               uint64_t filetime_now,
                               uint8_t *out, size_t out_cap,
                               int wrap_spnego);

/* Helper: ASCII/Latin-1 to UTF-16LE (returns byte length written) */
size_t utf8_to_utf16le(const char *src, uint8_t *dst, size_t dst_cap, int uppercase);
/* Helper: UTF-16LE to ASCII/Latin-1 (NUL-terminated, returns chars written) */
size_t utf16le_to_utf8(const uint8_t *src, size_t src_bytes, char *dst, size_t dst_cap);

#endif /* AMISMB_NTLM_H */
