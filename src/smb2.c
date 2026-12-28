#include "smb2.h"
#include "ntlm.h"
#include "crypto.h"
#include "endian.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* SMB2 header constants */
#define SMB2_HDR_LEN 64U
#define SMB2_FLAGS_SIGNED 0x00000008U

/* SMB2 commands */
#define SMB2_CMD_NEGOTIATE        0x0000U
#define SMB2_CMD_SESSION_SETUP    0x0001U
#define SMB2_CMD_LOGOFF           0x0002U
#define SMB2_CMD_TREE_CONNECT     0x0003U
#define SMB2_CMD_TREE_DISCONNECT  0x0004U
#define SMB2_CMD_CREATE           0x0005U
#define SMB2_CMD_CLOSE            0x0006U
#define SMB2_CMD_FLUSH            0x0007U
#define SMB2_CMD_READ             0x0008U
#define SMB2_CMD_WRITE            0x0009U
#define SMB2_CMD_ECHO             0x000DU
#define SMB2_CMD_QUERY_DIRECTORY  0x000EU
#define SMB2_CMD_QUERY_INFO       0x0010U
#define SMB2_CMD_SET_INFO         0x0011U

/* Desired access bits */
#define FILE_READ_DATA        0x00000001U
#define FILE_WRITE_DATA       0x00000002U
#define FILE_APPEND_DATA      0x00000004U
#define FILE_READ_EA          0x00000008U
#define FILE_WRITE_EA         0x00000010U
#define FILE_READ_ATTRIBUTES  0x00000080U
#define FILE_WRITE_ATTRIBUTES 0x00000100U
#define DELETE_ACCESS         0x00010000U
#define SYNCHRONIZE           0x00100000U
#define GENERIC_READ          0x80000000U
#define GENERIC_WRITE         0x40000000U

/* Share access */
#define FILE_SHARE_READ       0x00000001U
#define FILE_SHARE_WRITE      0x00000002U
#define FILE_SHARE_DELETE     0x00000004U

/* Create options */
#define FILE_DIRECTORY_FILE     0x00000001U
#define FILE_NON_DIRECTORY_FILE 0x00000040U
#define FILE_DELETE_ON_CLOSE    0x00001000U

/* Info types & classes */
#define SMB2_O_INFO_FILE        0x01U
#define SMB2_O_INFO_FILESYSTEM  0x02U
#define FILE_BASIC_INFO         4U
#define FILE_RENAME_INFO        10U
#define FILE_DISPOSITION_INFO   13U
#define FILE_END_OF_FILE_INFO   20U
#define FILE_BOTH_DIR_INFO      3U
#define FILE_FS_FULL_SIZE_INFO  7U

/* Windows FILETIME epoch offset to Unix epoch (1970-01-01) in 100ns ticks */
#define FILETIME_EPOCH_DIFF 116444736000000000ULL

uint64_t smb2_filetime_to_unix(uint64_t ft)
{
    if (ft < FILETIME_EPOCH_DIFF) return 0;
    return (ft - FILETIME_EPOCH_DIFF) / 10000000ULL;
}

uint64_t smb2_unix_to_filetime(uint64_t unix_sec)
{
    return unix_sec * 10000000ULL + FILETIME_EPOCH_DIFF;
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void set_error(smb2_client_t *c, uint32_t status, const char *msg)
{
    c->last_status = status;
    if (msg && msg[0]) {
        copy_str(c->last_error, sizeof(c->last_error), msg);
    } else {
        copy_str(c->last_error, sizeof(c->last_error), smb2_status_name(status));
    }
}

const char *smb2_last_error(const smb2_client_t *c)
{
    return c ? c->last_error : "invalid client";
}

const char *smb2_dialect_name(uint16_t dialect)
{
    switch (dialect) {
        case SMB2_DIALECT_0202: return "SMB 2.0.2";
        case SMB2_DIALECT_0210: return "SMB 2.1";
        case SMB2_DIALECT_0300: return "SMB 3.0";
        case SMB2_DIALECT_0302: return "SMB 3.0.2";
        case SMB2_DIALECT_0311: return "SMB 3.1.1";
        default:                return "SMB ?";
    }
}

const char *smb2_status_name(uint32_t status)
{
    switch (status) {
        case NT_STATUS_SUCCESS:                  return "Success";
        case NT_STATUS_MORE_PROCESSING_REQUIRED: return "More processing required";
        case NT_STATUS_NO_MORE_FILES:            return "No more files";
        case NT_STATUS_END_OF_FILE:              return "End of file";
        case NT_STATUS_ACCESS_DENIED:            return "Access denied";
        case NT_STATUS_OBJECT_NAME_NOT_FOUND:    return "Not found";
        case NT_STATUS_OBJECT_NAME_COLLISION:    return "Already exists";
        case NT_STATUS_OBJECT_PATH_NOT_FOUND:    return "Path not found";
        case NT_STATUS_LOGON_FAILURE:            return "Logon failure (bad credentials)";
        case NT_STATUS_BAD_NETWORK_NAME:         return "Share not found";
        case NT_STATUS_DIRECTORY_NOT_EMPTY:      return "Directory not empty";
        case NT_STATUS_NOT_A_DIRECTORY:          return "Not a directory";
        case NT_STATUS_FILE_IS_A_DIRECTORY:      return "Is a directory";
        default:                                 return "SMB error";
    }
}

void smb2_init(smb2_client_t *c, net_ctx_t *net)
{
    memset(c, 0, sizeof(*c));
    c->net = net;
    c->port = 445;
    c->max_read_size = SMB2_DEFAULT_CHUNK;
    c->max_write_size = SMB2_DEFAULT_CHUNK;
    c->max_transact_size = SMB2_DEFAULT_CHUNK;
    net_random_bytes(c->client_guid, 16);
}

/* Convert Amiga/POSIX path ('/' or '\\') to normalized SMB path ('\\', no leading/trailing slash) */
static size_t normalize_path(const char *in, char *out, size_t cap)
{
    size_t i = 0;
    const char *p = in ? in : "";
    while (*p == '/' || *p == '\\') p++;
    while (*p && i + 1 < cap) {
        char ch = *p++;
        if (ch == '/') ch = '\\';
        if (ch == '\\' && i > 0 && out[i - 1] == '\\') continue;
        out[i++] = ch;
    }
    while (i > 0 && out[i - 1] == '\\') i--;
    out[i] = '\0';
    return i;
}

static void sign_packet(smb2_client_t *c, uint8_t *pkt, size_t pkt_len, uint8_t sig_out[16])
{
    uint32_t flags = rd_le32(pkt + 16);
    wr_le32(pkt + 16, flags | SMB2_FLAGS_SIGNED);
    memset(pkt + 48, 0, 16);

    if (c->dialect >= SMB2_DIALECT_0300) {
        aes128_cmac(c->signing_key, pkt, pkt_len, sig_out);
    } else {
        uint8_t digest[32];
        hmac_sha256(c->signing_key, 16, pkt, pkt_len, digest);
        memcpy(sig_out, digest, 16);
    }
    memcpy(pkt + 48, sig_out, 16);
}

static void derive_signing_key(smb2_client_t *c)
{
    memset(c->signing_key, 0, 16);
    if (c->dialect == SMB2_DIALECT_0311) {
        /* MS-SMB2 3.1.4.2: Label includes trailing NUL (14 bytes) before KDF 0x00 separator */
        sp800_108_kdf_sha256(c->session_key, "SMBSigningKey", 14,
                             c->preauth_hash, 64, c->signing_key);
    } else if (c->dialect >= SMB2_DIALECT_0300) {
        /* MS-SMB2 3.1.4.2: Label includes trailing NUL (12 bytes), Context = "SmbSign\0" (8 bytes) */
        static const uint8_t ctx[] = { 'S','m','b','S','i','g','n',0 };
        sp800_108_kdf_sha256(c->session_key, "SMB2AESCMAC", 12,
                             ctx, sizeof(ctx), c->signing_key);
    } else {
        /* SMB 2.0.2 / 2.1: use session key directly for HMAC-SHA256 */
        memcpy(c->signing_key, c->session_key, 16);
    }
}

static void build_header(smb2_client_t *c, uint8_t *hdr, uint16_t cmd, uint16_t credits)
{
    memset(hdr, 0, SMB2_HDR_LEN);
    hdr[0] = 0xFEU; hdr[1] = 'S'; hdr[2] = 'M'; hdr[3] = 'B';
    wr_le16(hdr + 4, SMB2_HDR_LEN);
    wr_le16(hdr + 12, cmd);
    wr_le16(hdr + 14, credits ? credits : 1U);
    wr_le64(hdr + 24, c->message_id++);
    wr_le32(hdr + 36, c->tree_id);
    wr_le64(hdr + 40, c->session_id);
}

/* Send framed SMB2 request and receive SMB2 response.
 * Returns response packet length on success (>= SMB2_HDR_LEN), or -1 on transport error.
 */
static int transact(smb2_client_t *c, uint16_t cmd, const uint8_t *body, size_t body_len,
                    int sign_req, int update_preauth, uint32_t *status_out,
                    size_t *resp_len_out)
{
    size_t pkt_len = SMB2_HDR_LEN + body_len;
    uint8_t *tx_pkt = c->tx_buf + 4;
    uint8_t sig[16];
    uint8_t nb_hdr[4];
    uint32_t rx_len;

    if (pkt_len > SMB2_MAX_PACKET_SIZE - 4) {
        set_error(c, 0xC0000001U, "Request too large");
        return -1;
    }

    build_header(c, tx_pkt, cmd, 1);
    if (body_len > 0) {
        memcpy(tx_pkt + SMB2_HDR_LEN, body, body_len);
    }
    if (sign_req && c->signing_active) {
        sign_packet(c, tx_pkt, pkt_len, sig);
    }

    /* 4-byte Direct TCP NetBIOS header */
    wr_be32(c->tx_buf, (uint32_t)pkt_len);

    if (net_send_all(c->net, c->tx_buf, 4 + pkt_len) != 0) {
        set_error(c, 0xC00000B5U, net_last_error(c->net));
        return -1;
    }
    if (update_preauth) {
        smb311_preauth_update(c->preauth_hash, tx_pkt, pkt_len);
    }

    /* Receive response */
    if (net_recv_all(c->net, nb_hdr, 4) != 0) {
        set_error(c, 0xC00000B5U, net_last_error(c->net));
        return -1;
    }
    rx_len = rd_be32(nb_hdr) & 0x00FFFFFFU;
    if (rx_len < SMB2_HDR_LEN || rx_len > SMB2_MAX_PACKET_SIZE) {
        set_error(c, 0xC0000001U, "Invalid SMB2 response size");
        return -1;
    }
    if (net_recv_all(c->net, c->rx_buf, rx_len) != 0) {
        set_error(c, 0xC00000B5U, net_last_error(c->net));
        return -1;
    }

    if (c->rx_buf[0] != 0xFEU || c->rx_buf[1] != 'S' || c->rx_buf[2] != 'M' || c->rx_buf[3] != 'B') {
        set_error(c, 0xC0000001U, "Bad SMB2 signature");
        return -1;
    }

    uint32_t st = rd_le32(c->rx_buf + 8);
    if (update_preauth) {
        /* MS-SMB2 3.2.5.2 / 3.2.5.3: hash NEGOTIATE response, and SESSION_SETUP response
         * ONLY when Status == STATUS_MORE_PROCESSING_REQUIRED (never on final STATUS_SUCCESS). */
        if (cmd == SMB2_CMD_NEGOTIATE && st == NT_STATUS_SUCCESS) {
            smb311_preauth_update(c->preauth_hash, c->rx_buf, rx_len);
        } else if (cmd == SMB2_CMD_SESSION_SETUP && st == NT_STATUS_MORE_PROCESSING_REQUIRED) {
            smb311_preauth_update(c->preauth_hash, c->rx_buf, rx_len);
        }
    }

    if (status_out) *status_out = st;
    if (resp_len_out) *resp_len_out = rx_len;
    c->last_status = st;
    return 0;
}

static int smb2_negotiate(smb2_client_t *c)
{
    uint8_t body[256];
    uint32_t status = 0;
    size_t resp_len = 0;
    static const uint16_t dialects[5] = {
        SMB2_DIALECT_0202, SMB2_DIALECT_0210, SMB2_DIALECT_0300,
        SMB2_DIALECT_0302, SMB2_DIALECT_0311
    };
    size_t i;

    memset(body, 0, sizeof(body));
    memset(c->preauth_hash, 0, sizeof(c->preauth_hash));

    wr_le16(body + 0, 36U);       /* StructureSize */
    wr_le16(body + 2, 5U);        /* DialectCount */
    wr_le16(body + 4, 0x0001U);   /* SecurityMode: signing enabled */
    /* Capabilities: 0 (keep simple for wide compatibility) */
    memcpy(body + 12, c->client_guid, 16);

    /* NegotiateContextOffset (offset 28) & Count (offset 32) for SMB 3.1.1 */
    /* Dialects at offset 36 (10 bytes), pad to 8-byte aligned offset 48 (12 bytes after 64-byte hdr = 112) */
    for (i = 0; i < 5; i++) {
        wr_le16(body + 36 + i * 2, dialects[i]);
    }
    /* Pad 2 bytes -> body offset 48 -> total packet offset 112 (8-byte aligned) */
    wr_le32(body + 28, (uint32_t)(SMB2_HDR_LEN + 48U));
    wr_le16(body + 32, 1U); /* 1 NegotiateContext: PREAUTH_INTEGRITY_CAPABILITIES */

    /* NegotiateContext at body+48:
     * ContextType (2): 0x0001 (PREAUTH_INTEGRITY_CAPABILITIES)
     * DataLength (2): 38 (HashAlgCount 2 + SaltLen 2 + SHA512 2 + Salt 32)
     * Reserved (4): 0
     */
    wr_le16(body + 48, 0x0001U);
    wr_le16(body + 50, 38U);
    wr_le16(body + 56, 1U);      /* HashAlgorithmCount = 1 */
    wr_le16(body + 58, 32U);     /* SaltLength = 32 */
    wr_le16(body + 60, 0x0001U); /* SHA-512 */
    net_random_bytes(body + 62, 32);

    size_t body_len = 48 + 8 + 38; /* 94 bytes */

    if (transact(c, SMB2_CMD_NEGOTIATE, body, body_len, 0, 1, &status, &resp_len) != 0) {
        return -1;
    }
    if (status != NT_STATUS_SUCCESS || resp_len < SMB2_HDR_LEN + 64) {
        set_error(c, status, "SMB2 Negotiate failed");
        return -1;
    }

    const uint8_t *rb = c->rx_buf + SMB2_HDR_LEN;
    c->security_mode = rd_le16(rb + 2);
    c->dialect = rd_le16(rb + 4);
    uint32_t srv_max_trans = rd_le32(rb + 28);
    uint32_t srv_max_read = rd_le32(rb + 32);
    uint32_t srv_max_write = rd_le32(rb + 36);

    if (srv_max_read > 0 && srv_max_read < c->max_read_size) c->max_read_size = srv_max_read;
    if (srv_max_write > 0 && srv_max_write < c->max_write_size) c->max_write_size = srv_max_write;
    if (srv_max_trans > 0 && srv_max_trans < c->max_transact_size) c->max_transact_size = srv_max_trans;

    return 0;
}

static int smb2_session_setup(smb2_client_t *c)
{
    ntlm_ctx_t ntlm;
    uint8_t sec_buf[1400];
    uint8_t body[1440];
    uint8_t client_chal[8];
    size_t sec_len;
    uint32_t status = 0;
    size_t resp_len = 0;

    ntlm_init(&ntlm, c->domain, c->user, c->password, "AMIGA", c->anonymous);

    /* Step 1: NTLMSSP Type 1 Negotiate */
    sec_len = ntlm_build_negotiate(&ntlm, sec_buf, sizeof(sec_buf), 1);
    if (sec_len == 0) {
        set_error(c, 0xC0000001U, "Failed to build NTLM negotiate");
        return -1;
    }

    memset(body, 0, 24);
    wr_le16(body + 0, 25U); /* StructureSize */
    body[3] = 0x01U;        /* SecurityMode: signing enabled */
    wr_le16(body + 12, (uint16_t)(SMB2_HDR_LEN + 24U));
    wr_le16(body + 14, (uint16_t)sec_len);
    memcpy(body + 24, sec_buf, sec_len);

    if (transact(c, SMB2_CMD_SESSION_SETUP, body, 24 + sec_len,
                 0, (c->dialect == SMB2_DIALECT_0311), &status, &resp_len) != 0) {
        return -1;
    }
    if (status != NT_STATUS_MORE_PROCESSING_REQUIRED || resp_len < SMB2_HDR_LEN + 8) {
        set_error(c, status, "Session setup step 1 failed");
        return -1;
    }

    c->session_id = rd_le64(c->rx_buf + 40);
    const uint8_t *rb = c->rx_buf + SMB2_HDR_LEN;
    uint16_t ch_off = rd_le16(rb + 4);
    uint16_t ch_len = rd_le16(rb + 6);
    if (ch_off + ch_len > resp_len || ch_len < 12) {
        set_error(c, 0xC000006DU, "Invalid NTLM challenge");
        return -1;
    }

    if (ntlm_parse_challenge(&ntlm, c->rx_buf + ch_off, ch_len) != 0) {
        set_error(c, 0xC000006DU, "Failed to parse NTLM challenge");
        return -1;
    }

    /* Step 2: NTLMSSP Type 3 Authenticate */
    net_random_bytes(client_chal, 8);
    sec_len = ntlm_build_authenticate(&ntlm, client_chal,
                                      smb2_unix_to_filetime(net_unix_time()),
                                      sec_buf, sizeof(sec_buf), 1);
    if (sec_len == 0) {
        set_error(c, 0xC0000001U, "Failed to build NTLM authenticate");
        return -1;
    }

    memset(body, 0, 24);
    wr_le16(body + 0, 25U);
    body[3] = 0x01U;
    wr_le16(body + 12, (uint16_t)(SMB2_HDR_LEN + 24U));
    wr_le16(body + 14, (uint16_t)sec_len);
    memcpy(body + 24, sec_buf, sec_len);

    if (transact(c, SMB2_CMD_SESSION_SETUP, body, 24 + sec_len,
                 0, (c->dialect == SMB2_DIALECT_0311), &status, &resp_len) != 0) {
        return -1;
    }
    if (status != NT_STATUS_SUCCESS) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }

    c->session_id = rd_le64(c->rx_buf + 40);
    if (ntlm.has_session_key) {
        memcpy(c->session_key, ntlm.session_key, 16);
        derive_signing_key(c);
        c->signing_active = 1;
    } else {
        c->signing_active = 0;
    }
    return 0;
}

static int smb2_tree_connect(smb2_client_t *c)
{
    char unc[300];
    uint8_t unc_u16[600];
    uint8_t body[616];
    size_t unc_len;
    uint32_t status = 0;
    size_t resp_len = 0;

    snprintf(unc, sizeof(unc), "\\\\%s\\%s", c->host, c->share);
    unc_len = utf8_to_utf16le(unc, unc_u16, sizeof(unc_u16), 0);

    memset(body, 0, 8);
    wr_le16(body + 0, 9U); /* StructureSize */
    wr_le16(body + 4, (uint16_t)(SMB2_HDR_LEN + 8U));
    wr_le16(body + 6, (uint16_t)unc_len);
    memcpy(body + 8, unc_u16, unc_len);

    if (transact(c, SMB2_CMD_TREE_CONNECT, body, 8 + unc_len,
                 c->signing_active, 0, &status, &resp_len) != 0) {
        return -1;
    }
    if (status != NT_STATUS_SUCCESS) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }
    c->tree_id = rd_le32(c->rx_buf + 36);
    return 0;
}

int smb2_connect(smb2_client_t *c,
                 const char *host, uint16_t port,
                 const char *share,
                 const char *domain, const char *user, const char *password,
                 int anonymous, int read_only)
{
    copy_str(c->host, sizeof(c->host), host);
    c->port = port ? port : 445;
    copy_str(c->share, sizeof(c->share), share);
    copy_str(c->domain, sizeof(c->domain), domain ? domain : "");
    copy_str(c->user, sizeof(c->user), user ? user : "");
    copy_str(c->password, sizeof(c->password), password ? password : "");
    c->anonymous = anonymous ? 1 : 0;
    c->read_only = read_only ? 1 : 0;
    c->message_id = 0;
    c->session_id = 0;
    c->tree_id = 0;
    c->signing_active = 0;
    c->dialect = 0;
    c->last_error[0] = '\0';

    if (net_connect(c->net, c->host, c->port, 10) != 0) {
        set_error(c, 0xC00000B5U, net_last_error(c->net));
        return -1;
    }
    if (smb2_negotiate(c) != 0 || smb2_session_setup(c) != 0 || smb2_tree_connect(c) != 0) {
        net_disconnect(c->net);
        return -1;
    }
    return 0;
}

void smb2_disconnect(smb2_client_t *c)
{
    if (!c || !c->net || !net_is_connected(c->net)) return;

    if (c->tree_id != 0) {
        uint8_t body[4];
        wr_le16(body, 4U);
        wr_le16(body + 2, 0);
        (void)transact(c, SMB2_CMD_TREE_DISCONNECT, body, 4, c->signing_active, 0, NULL, NULL);
        c->tree_id = 0;
    }
    if (c->session_id != 0) {
        uint8_t body[4];
        wr_le16(body, 4U);
        wr_le16(body + 2, 0);
        (void)transact(c, SMB2_CMD_LOGOFF, body, 4, c->signing_active, 0, NULL, NULL);
        c->session_id = 0;
    }
    net_disconnect(c->net);
    c->signing_active = 0;
}

int smb2_echo(smb2_client_t *c)
{
    uint8_t body[4];
    uint32_t status = 0;
    size_t resp_len = 0;
    wr_le16(body, 4U);
    wr_le16(body + 2, 0);
    if (transact(c, SMB2_CMD_ECHO, body, 4, c->signing_active, 0, &status, &resp_len) != 0) {
        return -1;
    }
    return (status == NT_STATUS_SUCCESS) ? 0 : -1;
}

int smb2_open(smb2_client_t *c, const char *path,
              uint32_t open_flags, uint32_t disposition,
              smb2_fid_t *fid_out, smb2_stat_t *stat_out)
{
    char norm[512];
    uint8_t name_u16[1024];
    uint8_t body[56 + 1024];
    size_t name_len;
    uint32_t access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    uint32_t opts = 0;
    uint32_t status = 0;
    size_t resp_len = 0;

    normalize_path(path, norm, sizeof(norm));
    name_len = utf8_to_utf16le(norm, name_u16, sizeof(name_u16), 0);

    if (open_flags & SMB2_OPEN_READ)  access |= FILE_READ_DATA | FILE_READ_EA;
    if (open_flags & SMB2_OPEN_WRITE) access |= FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
    if (open_flags & SMB2_OPEN_DELETE_ACCESS) {
        access |= DELETE_ACCESS;
    }
    if (open_flags & SMB2_OPEN_DELETE_ON_CLOSE) {
        access |= DELETE_ACCESS;
        opts |= FILE_DELETE_ON_CLOSE;
    }
    if (open_flags & SMB2_OPEN_DIR) {
        opts |= FILE_DIRECTORY_FILE;
    } else if ((open_flags & SMB2_OPEN_FILE) ||
               disposition == SMB2_DISP_CREATE ||
               disposition == SMB2_DISP_OVERWRITE_IF) {
        opts |= FILE_NON_DIRECTORY_FILE;
    }

    memset(body, 0, 56);
    wr_le16(body + 0, 57U);          /* StructureSize */
    body[3] = 0x02U;                 /* RequestedOplockLevel: none (or 0) */
    wr_le32(body + 4, 2U);           /* ImpersonationLevel: Impersonation */
    wr_le32(body + 24, access);      /* DesiredAccess */
    wr_le32(body + 28, (open_flags & SMB2_OPEN_DIR) ? SMB2_FILE_ATTR_DIRECTORY : SMB2_FILE_ATTR_NORMAL);
    wr_le32(body + 32, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    wr_le32(body + 36, disposition);
    wr_le32(body + 40, opts);
    wr_le16(body + 44, (uint16_t)(SMB2_HDR_LEN + 56U));
    wr_le16(body + 46, (uint16_t)name_len);
    body[3] = 0; /* No oplock */

    if (name_len > 0) {
        memcpy(body + 56, name_u16, name_len);
    }

    if (transact(c, SMB2_CMD_CREATE, body, 56 + (name_len ? name_len : 2),
                 c->signing_active, 0, &status, &resp_len) != 0) {
        return -1;
    }
    if (status != NT_STATUS_SUCCESS || resp_len < SMB2_HDR_LEN + 88) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }

    const uint8_t *rb = c->rx_buf + SMB2_HDR_LEN;
    if (fid_out) {
        memcpy(fid_out->persistent, rb + 64, 8);
        memcpy(fid_out->volatile_id, rb + 72, 8);
    }
    if (stat_out) {
        memset(stat_out, 0, sizeof(*stat_out));
        const char *base = strrchr(norm, '\\');
        copy_str(stat_out->name, sizeof(stat_out->name), base ? base + 1 : norm);
        stat_out->creation_unix = smb2_filetime_to_unix(rd_le64(rb + 8));
        stat_out->last_write_unix = smb2_filetime_to_unix(rd_le64(rb + 24));
        stat_out->size = rd_le64(rb + 48);
        stat_out->attributes = rd_le32(rb + 56);
        stat_out->is_dir = (stat_out->attributes & SMB2_FILE_ATTR_DIRECTORY) ? 1 : 0;
    }
    return 0;
}

int smb2_close(smb2_client_t *c, const smb2_fid_t *fid)
{
    uint8_t body[24];
    uint32_t status = 0;
    size_t resp_len = 0;

    memset(body, 0, sizeof(body));
    wr_le16(body + 0, 24U);
    memcpy(body + 8, fid->persistent, 8);
    memcpy(body + 16, fid->volatile_id, 8);

    if (transact(c, SMB2_CMD_CLOSE, body, sizeof(body),
                 c->signing_active, 0, &status, &resp_len) != 0) {
        return -1;
    }
    return (status == NT_STATUS_SUCCESS) ? 0 : -1;
}

int smb2_flush(smb2_client_t *c, const smb2_fid_t *fid)
{
    uint8_t body[24];
    uint32_t status = 0;
    size_t resp_len = 0;

    memset(body, 0, sizeof(body));
    wr_le16(body + 0, 24U);
    memcpy(body + 8, fid->persistent, 8);
    memcpy(body + 16, fid->volatile_id, 8);

    if (transact(c, SMB2_CMD_FLUSH, body, sizeof(body),
                 c->signing_active, 0, &status, &resp_len) != 0) {
        return -1;
    }
    return (status == NT_STATUS_SUCCESS) ? 0 : -1;
}

int smb2_read(smb2_client_t *c, const smb2_fid_t *fid,
              uint64_t offset, uint8_t *buf, uint32_t len, uint32_t *bytes_read)
{
    uint32_t total = 0;
    if (bytes_read) *bytes_read = 0;

    while (total < len) {
        uint32_t chunk = len - total;
        uint8_t body[49];
        uint32_t status = 0;
        size_t resp_len = 0;

        if (chunk > c->max_read_size) chunk = c->max_read_size;
        if (chunk > 65536U) chunk = 65536U;

        memset(body, 0, sizeof(body));
        wr_le16(body + 0, 49U);
        wr_le32(body + 4, chunk);
        wr_le64(body + 8, offset + total);
        memcpy(body + 16, fid->persistent, 8);
        memcpy(body + 24, fid->volatile_id, 8);

        if (transact(c, SMB2_CMD_READ, body, sizeof(body),
                     c->signing_active, 0, &status, &resp_len) != 0) {
            return -1;
        }
        if (status == NT_STATUS_END_OF_FILE) {
            break;
        }
        if (status != NT_STATUS_SUCCESS || resp_len < SMB2_HDR_LEN + 16) {
            set_error(c, status, smb2_status_name(status));
            return -1;
        }

        const uint8_t *rb = c->rx_buf + SMB2_HDR_LEN;
        uint16_t data_off = (uint16_t)rb[2];
        uint32_t data_len = rd_le32(rb + 4);
        if (data_off + data_len > resp_len) {
            set_error(c, 0xC0000001U, "Truncated read response");
            return -1;
        }
        if (data_len == 0) break;
        if (data_len > chunk) data_len = chunk;
        memcpy(buf + total, c->rx_buf + data_off, data_len);
        total += data_len;
        if (data_len < chunk) break;
    }

    if (bytes_read) *bytes_read = total;
    return 0;
}

int smb2_write(smb2_client_t *c, const smb2_fid_t *fid,
               uint64_t offset, const uint8_t *buf, uint32_t len, uint32_t *bytes_written)
{
    uint32_t total = 0;
    if (bytes_written) *bytes_written = 0;
    if (c->read_only) {
        set_error(c, NT_STATUS_ACCESS_DENIED, "Share is mounted read-only");
        return -1;
    }

    while (total < len) {
        uint32_t chunk = len - total;
        uint8_t *body = c->tx_buf + 4 + SMB2_HDR_LEN;
        uint32_t status = 0;
        size_t resp_len = 0;

        if (chunk > c->max_write_size) chunk = c->max_write_size;
        if (chunk > SMB2_DEFAULT_CHUNK) chunk = SMB2_DEFAULT_CHUNK;

        memset(body, 0, 48);
        wr_le16(body + 0, 49U);
        wr_le16(body + 2, (uint16_t)(SMB2_HDR_LEN + 48U)); /* DataOffset */
        wr_le32(body + 4, chunk);                          /* Length */
        wr_le64(body + 8, offset + total);                 /* Offset */
        memcpy(body + 16, fid->persistent, 8);
        memcpy(body + 24, fid->volatile_id, 8);
        memcpy(body + 48, buf + total, chunk);

        /* transact() copies body into tx_pkt+SMB2_HDR_LEN; memmove-safe? use in-place header! */
        {
            size_t pkt_len = SMB2_HDR_LEN + 48U + chunk;
            uint8_t *tx_pkt = c->tx_buf + 4;
            uint8_t sig[16];
            uint8_t nb_hdr[4];
            uint32_t rx_len;

            build_header(c, tx_pkt, SMB2_CMD_WRITE, 1);
            if (c->signing_active) {
                sign_packet(c, tx_pkt, pkt_len, sig);
            }
            wr_be32(c->tx_buf, (uint32_t)pkt_len);

            if (net_send_all(c->net, c->tx_buf, 4 + pkt_len) != 0) {
                set_error(c, 0xC00000B5U, net_last_error(c->net));
                return -1;
            }
            if (net_recv_all(c->net, nb_hdr, 4) != 0) {
                set_error(c, 0xC00000B5U, net_last_error(c->net));
                return -1;
            }
            rx_len = rd_be32(nb_hdr) & 0x00FFFFFFU;
            if (rx_len < SMB2_HDR_LEN || rx_len > SMB2_MAX_PACKET_SIZE) {
                set_error(c, 0xC0000001U, "Invalid SMB2 response size");
                return -1;
            }
            if (net_recv_all(c->net, c->rx_buf, rx_len) != 0) {
                set_error(c, 0xC00000B5U, net_last_error(c->net));
                return -1;
            }
            status = rd_le32(c->rx_buf + 8);
            resp_len = rx_len;
            c->last_status = status;
        }
        if (status != NT_STATUS_SUCCESS || resp_len < SMB2_HDR_LEN + 16) {
            set_error(c, status, smb2_status_name(status));
            return -1;
        }
        uint32_t wrote = rd_le32(c->rx_buf + SMB2_HDR_LEN + 4);
        total += wrote;
        if (wrote < chunk) break;
    }

    if (bytes_written) *bytes_written = total;
    return 0;
}

int smb2_stat(smb2_client_t *c, const char *path, smb2_stat_t *st)
{
    smb2_fid_t fid;
    if (smb2_open(c, path, 0, SMB2_DISP_OPEN, &fid, st) != 0) {
        return -1;
    }
    smb2_close(c, &fid);
    return 0;
}

int smb2_query_dir(smb2_client_t *c, const char *dir_path, smb2_dir_cb cb, void *userdata)
{
    smb2_fid_t fid;
    uint8_t body[32 + 2];
    uint32_t status = 0;
    size_t resp_len = 0;
    int first = 1;

    if (smb2_open(c, dir_path, SMB2_OPEN_READ | SMB2_OPEN_DIR, SMB2_DISP_OPEN, &fid, NULL) != 0) {
        return -1;
    }

    for (;;) {
        memset(body, 0, sizeof(body));
        wr_le16(body + 0, 33U);
        body[2] = FILE_BOTH_DIR_INFO;
        body[3] = first ? 0x01U : 0x00U; /* SMB2_RESTART_SCANS on first call */
        memcpy(body + 8, fid.persistent, 8);
        memcpy(body + 16, fid.volatile_id, 8);
        wr_le16(body + 24, (uint16_t)(SMB2_HDR_LEN + 32U));
        wr_le16(body + 26, 2U);
        wr_le32(body + 28, 32768U);
        wr_le16(body + 32, (uint16_t)'*'); /* UTF-16LE "*" */
        first = 0;

        if (transact(c, SMB2_CMD_QUERY_DIRECTORY, body, sizeof(body),
                     c->signing_active, 0, &status, &resp_len) != 0) {
            smb2_close(c, &fid);
            return -1;
        }
        if (status == NT_STATUS_NO_MORE_FILES) {
            break;
        }
        if (status != NT_STATUS_SUCCESS || resp_len < SMB2_HDR_LEN + 8) {
            set_error(c, status, smb2_status_name(status));
            smb2_close(c, &fid);
            return -1;
        }

        const uint8_t *rb = c->rx_buf + SMB2_HDR_LEN;
        uint16_t out_off = rd_le16(rb + 2);
        uint32_t out_len = rd_le32(rb + 4);
        if (out_off + out_len > resp_len) {
            break;
        }

        size_t pos = out_off;
        size_t end = out_off + out_len;
        while (pos + 94 <= end) {
            const uint8_t *ent = c->rx_buf + pos;
            uint32_t next_off = rd_le32(ent + 0);
            uint32_t name_bytes = rd_le32(ent + 60);
            if (pos + 94 + name_bytes <= end) {
                smb2_stat_t st;
                memset(&st, 0, sizeof(st));
                st.creation_unix = smb2_filetime_to_unix(rd_le64(ent + 8));
                st.last_write_unix = smb2_filetime_to_unix(rd_le64(ent + 24));
                st.size = rd_le64(ent + 40);
                st.attributes = rd_le32(ent + 56);
                st.is_dir = (st.attributes & SMB2_FILE_ATTR_DIRECTORY) ? 1 : 0;
                utf16le_to_utf8(ent + 94, name_bytes, st.name, sizeof(st.name));

                if (strcmp(st.name, ".") != 0 && strcmp(st.name, "..") != 0 && st.name[0] != '\0') {
                    if (cb && cb(&st, userdata) != 0) {
                        smb2_close(c, &fid);
                        return 0;
                    }
                }
            }
            if (next_off == 0) break;
            pos += next_off;
        }
    }

    smb2_close(c, &fid);
    return 0;
}

int smb2_fs_info(smb2_client_t *c, smb2_fsinfo_t *info)
{
    smb2_fid_t fid;
    uint8_t body[40];
    uint32_t status = 0;
    size_t resp_len = 0;

    memset(info, 0, sizeof(*info));
    if (smb2_open(c, "", SMB2_OPEN_READ | SMB2_OPEN_DIR, SMB2_DISP_OPEN, &fid, NULL) != 0) {
        return -1;
    }

    memset(body, 0, sizeof(body));
    wr_le16(body + 0, 41U);
    body[2] = SMB2_O_INFO_FILESYSTEM;
    body[3] = FILE_FS_FULL_SIZE_INFO;
    wr_le32(body + 4, 32U);
    memcpy(body + 24, fid.persistent, 8);
    memcpy(body + 32, fid.volatile_id, 8);

    if (transact(c, SMB2_CMD_QUERY_INFO, body, sizeof(body),
                 c->signing_active, 0, &status, &resp_len) != 0) {
        smb2_close(c, &fid);
        return -1;
    }

    if (status != NT_STATUS_SUCCESS || resp_len < SMB2_HDR_LEN + 8 + 32) {
        smb2_close(c, &fid);
        set_error(c, status, smb2_status_name(status));
        return -1;
    }

    const uint8_t *rb = c->rx_buf + SMB2_HDR_LEN;
    uint16_t out_off = rd_le16(rb + 2);
    uint32_t out_len = rd_le32(rb + 4);
    if ((size_t)out_off + 32 > resp_len || out_len < 32) {
        smb2_close(c, &fid);
        return -1;
    }
    const uint8_t *d = c->rx_buf + out_off;
    info->total_blocks = rd_le64(d + 0);
    info->avail_blocks = rd_le64(d + 8);
    info->sectors_per_unit = rd_le32(d + 24);
    info->bytes_per_sector = rd_le32(d + 28);
    smb2_close(c, &fid);
    return 0;
}

int smb2_mkdir(smb2_client_t *c, const char *path)
{
    smb2_fid_t fid;
    if (c->read_only) {
        set_error(c, NT_STATUS_ACCESS_DENIED, "Share is mounted read-only");
        return -1;
    }
    if (smb2_open(c, path, SMB2_OPEN_READ | SMB2_OPEN_DIR, SMB2_DISP_CREATE, &fid, NULL) != 0) {
        return -1;
    }
    smb2_close(c, &fid);
    return 0;
}

int smb2_delete(smb2_client_t *c, const char *path)
{
    smb2_fid_t fid;
    uint8_t body[33];
    uint32_t status = 0;
    size_t resp_len = 0;

    if (c->read_only) {
        set_error(c, NT_STATUS_ACCESS_DENIED, "Share is mounted read-only");
        return -1;
    }
    if (smb2_open(c, path, SMB2_OPEN_DELETE_ACCESS, SMB2_DISP_OPEN, &fid, NULL) != 0) {
        return -1;
    }

    /* Send FileDispositionInformation (DeletePending = 1) - works for both files and empty dirs */
    memset(body, 0, sizeof(body));
    wr_le16(body + 0, 33U);
    body[2] = SMB2_O_INFO_FILE;
    body[3] = FILE_DISPOSITION_INFO;
    wr_le32(body + 4, 1U);
    wr_le16(body + 8, (uint16_t)(SMB2_HDR_LEN + 32U));
    memcpy(body + 16, fid.persistent, 8);
    memcpy(body + 24, fid.volatile_id, 8);
    body[32] = 1U;

    int rc = transact(c, SMB2_CMD_SET_INFO, body, sizeof(body),
                      c->signing_active, 0, &status, &resp_len);
    smb2_close(c, &fid);
    if (rc != 0 || status != NT_STATUS_SUCCESS) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }
    return 0;
}

int smb2_rename(smb2_client_t *c, const char *old_path, const char *new_path)
{
    smb2_fid_t fid;
    char norm[512];
    uint8_t name_u16[1024];
    uint8_t body[32 + 20 + 1024];
    size_t name_len, info_len;
    uint32_t status = 0;
    size_t resp_len = 0;

    if (c->read_only) {
        set_error(c, NT_STATUS_ACCESS_DENIED, "Share is mounted read-only");
        return -1;
    }
    /* IMPORTANT: request DELETE_ACCESS without FILE_DELETE_ON_CLOSE! */
    if (smb2_open(c, old_path, SMB2_OPEN_DELETE_ACCESS, SMB2_DISP_OPEN, &fid, NULL) != 0) {
        return -1;
    }

    normalize_path(new_path, norm, sizeof(norm));
    name_len = utf8_to_utf16le(norm, name_u16, sizeof(name_u16), 0);
    info_len = 20 + name_len;

    memset(body, 0, 32 + 20);
    wr_le16(body + 0, 33U);
    body[2] = SMB2_O_INFO_FILE;
    body[3] = FILE_RENAME_INFO;
    wr_le32(body + 4, (uint32_t)info_len);
    wr_le16(body + 8, (uint16_t)(SMB2_HDR_LEN + 32U));
    memcpy(body + 16, fid.persistent, 8);
    memcpy(body + 24, fid.volatile_id, 8);

    /* FILE_RENAME_INFORMATION */
    body[32] = 0U; /* ReplaceIfExists = FALSE */
    wr_le32(body + 32 + 16, (uint32_t)name_len);
    memcpy(body + 32 + 20, name_u16, name_len);

    int rc = transact(c, SMB2_CMD_SET_INFO, body, 32 + info_len,
                      c->signing_active, 0, &status, &resp_len);
    smb2_close(c, &fid);
    if (rc != 0 || status != NT_STATUS_SUCCESS) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }
    return 0;
}

int smb2_set_size(smb2_client_t *c, const smb2_fid_t *fid, uint64_t new_size)
{
    uint8_t body[40];
    uint32_t status = 0;
    size_t resp_len = 0;

    if (c->read_only) {
        set_error(c, NT_STATUS_ACCESS_DENIED, "Share is mounted read-only");
        return -1;
    }

    memset(body, 0, sizeof(body));
    wr_le16(body + 0, 33U);
    body[2] = SMB2_O_INFO_FILE;
    body[3] = FILE_END_OF_FILE_INFO;
    wr_le32(body + 4, 8U);
    wr_le16(body + 8, (uint16_t)(SMB2_HDR_LEN + 32U));
    memcpy(body + 16, fid->persistent, 8);
    memcpy(body + 24, fid->volatile_id, 8);
    wr_le64(body + 32, new_size);

    if (transact(c, SMB2_CMD_SET_INFO, body, sizeof(body),
                 c->signing_active, 0, &status, &resp_len) != 0) {
        return -1;
    }
    if (status != NT_STATUS_SUCCESS) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }
    return 0;
}

int smb2_set_basic_info(smb2_client_t *c, const char *path,
                        uint64_t last_write_unix, uint32_t attrs)
{
    smb2_fid_t fid;
    uint8_t body[32 + 40];
    uint32_t status = 0;
    size_t resp_len = 0;

    if (c->read_only) {
        set_error(c, NT_STATUS_ACCESS_DENIED, "Share is mounted read-only");
        return -1;
    }
    if (smb2_open(c, path, SMB2_OPEN_WRITE, SMB2_DISP_OPEN, &fid, NULL) != 0) {
        return -1;
    }

    memset(body, 0, sizeof(body));
    wr_le16(body + 0, 33U);
    body[2] = SMB2_O_INFO_FILE;
    body[3] = FILE_BASIC_INFO;
    wr_le32(body + 4, 40U);
    wr_le16(body + 8, (uint16_t)(SMB2_HDR_LEN + 32U));
    memcpy(body + 16, fid.persistent, 8);
    memcpy(body + 24, fid.volatile_id, 8);
    if (last_write_unix > 0) {
        uint64_t ft = smb2_unix_to_filetime(last_write_unix);
        wr_le64(body + 32 + 16, ft); /* LastWriteTime */
        wr_le64(body + 32 + 24, ft); /* ChangeTime */
    }
    wr_le32(body + 32 + 32, attrs);

    int rc = transact(c, SMB2_CMD_SET_INFO, body, sizeof(body),
                      c->signing_active, 0, &status, &resp_len);
    smb2_close(c, &fid);
    if (rc != 0 || status != NT_STATUS_SUCCESS) {
        set_error(c, status, smb2_status_name(status));
        return -1;
    }
    return 0;
}

/* Parse one NDR conformant/varying UTF-16LE string at *pos (4-byte aligned) */
static int ndr_read_ustr(const uint8_t *buf, size_t len, size_t *pos, char *out, size_t out_cap)
{
    size_t p = (*pos + 3U) & ~3U;
    if (p + 12 > len) return -1;
    uint32_t max_cnt = rd_le32(buf + p);
    uint32_t offset  = rd_le32(buf + p + 4);
    uint32_t act_cnt = rd_le32(buf + p + 8);
    p += 12;
    (void)max_cnt;
    if (offset != 0 || p + (size_t)act_cnt * 2U > len) return -1;
    utf16le_to_utf8(buf + p, (size_t)act_cnt * 2U, out, out_cap);
    p += (size_t)act_cnt * 2U;
    *pos = (p + 3U) & ~3U;
    return 0;
}

int smb2_enum_shares(smb2_client_t *c,
                     const char *host, uint16_t port,
                     const char *domain, const char *user, const char *password,
                     int anonymous,
                     smb2_share_cb cb, void *userdata)
{
    /* SRVSVC UUID: 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0 */
    static const uint8_t uuid_srvsvc[16] = {
        0xc8,0x4f,0x32,0x4b, 0x70,0x16, 0xd3,0x01,
        0x12,0x78, 0x5a,0x47,0xbf,0x6e,0xe1,0x88
    };
    /* NDR Transfer Syntax: 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.0 */
    static const uint8_t uuid_ndr32[16] = {
        0x04,0x5d,0x88,0x8a, 0xeb,0x1c, 0xc9,0x11,
        0x9f,0xe8, 0x08,0x00,0x2b,0x10,0x48,0x60
    };

    smb2_fid_t fid;
    uint8_t rpc[512];
    uint8_t *stub = NULL;
    uint8_t *frag = NULL;
    size_t stub_cap = 16384;
    size_t frag_cap = 4352;
    size_t stub_len = 0;
    uint32_t wrote = 0, got = 0;

    stub = (uint8_t *)malloc(stub_cap);
    frag = (uint8_t *)malloc(frag_cap);
    if (!stub || !frag) {
        free(stub);
        free(frag);
        set_error(c, 0xC0000001U, "Out of memory");
        return -1;
    }

    if (smb2_connect(c, host, port, "IPC$", domain, user, password, anonymous, 0) != 0) {
        free(stub);
        free(frag);
        return -1;
    }

    if (smb2_open(c, "srvsvc", SMB2_OPEN_READ | SMB2_OPEN_WRITE, SMB2_DISP_OPEN, &fid, NULL) != 0) {
        smb2_disconnect(c);
        free(stub);
        free(frag);
        return -1;
    }

    /* 1. DCE/RPC Bind PDU (72 bytes) */
    memset(rpc, 0, 72);
    rpc[0] = 5;    /* rpc_vers */
    rpc[1] = 0;    /* rpc_vers_minor */
    rpc[2] = 11;   /* PTYPE_BIND */
    rpc[3] = 0x03; /* PFC_FIRST_FRAG | PFC_LAST_FRAG */
    rpc[4] = 0x10; /* Little-endian, ASCII, IEEE float */
    wr_le16(rpc + 8, 72);   /* frag_length */
    wr_le16(rpc + 10, 0);   /* auth_length */
    wr_le32(rpc + 12, 1);   /* call_id */
    wr_le16(rpc + 16, 4280);/* max_xmit_frag */
    wr_le16(rpc + 18, 4280);/* max_recv_frag */
    rpc[24] = 1;            /* n_context_elem = 1 */
    wr_le16(rpc + 28, 0);   /* p_cont_id = 0 */
    rpc[30] = 1;            /* n_transfer_syn = 1 */
    memcpy(rpc + 32, uuid_srvsvc, 16);
    wr_le16(rpc + 48, 3);   /* srvsvc major v3 */
    wr_le16(rpc + 50, 0);   /* srvsvc minor v0 */
    memcpy(rpc + 52, uuid_ndr32, 16);
    wr_le32(rpc + 68, 2);   /* NDR v2.0 */

    if (smb2_write(c, &fid, 0, rpc, 72, &wrote) != 0 ||
        smb2_read(c, &fid, 0, rpc, sizeof(rpc), &got) != 0 ||
        got < 24 || rpc[2] != 12 /* PTYPE_BIND_ACK */) {
        set_error(c, 0xC0000001U, "SRVSVC RPC bind failed");
        smb2_close(c, &fid);
        smb2_disconnect(c);
        free(stub);
        free(frag);
        return -1;
    }

    /* 2. DCE/RPC Request PDU: NetrShareEnum (opnum 15), Level 1 */
    {
        char srv_unc[160];
        uint8_t srv_u16[320];
        size_t u16_bytes, u16_chars, p = 24;

        snprintf(srv_unc, sizeof(srv_unc), "\\\\%s", host);
        u16_bytes = utf8_to_utf16le(srv_unc, srv_u16, sizeof(srv_u16) - 2, 0);
        wr_le16(srv_u16 + u16_bytes, 0);
        u16_bytes += 2;
        u16_chars = u16_bytes / 2;

        memset(rpc, 0, sizeof(rpc));
        /* ServerUnc pointer + NDR string */
        wr_le32(rpc + p, 0x00020000U); p += 4;
        wr_le32(rpc + p, (uint32_t)u16_chars); p += 4; /* MaxCount */
        wr_le32(rpc + p, 0U); p += 4;                  /* Offset */
        wr_le32(rpc + p, (uint32_t)u16_chars); p += 4; /* ActualCount */
        memcpy(rpc + p, srv_u16, u16_bytes);
        p += u16_bytes;
        p = (p + 3U) & ~3U;

        /* InfoStruct: Level=1, Switch=1, CtrPtr=0x00020004, EntriesRead=0, BufferPtr=0 */
        wr_le32(rpc + p, 1U); p += 4;
        wr_le32(rpc + p, 1U); p += 4;
        wr_le32(rpc + p, 0x00020004U); p += 4;
        wr_le32(rpc + p, 0U); p += 4;
        wr_le32(rpc + p, 0U); p += 4;

        /* PrefMaxLen = 0xFFFFFFFF, ResumeHandle = NULL (0) */
        wr_le32(rpc + p, 0xFFFFFFFFU); p += 4;
        wr_le32(rpc + p, 0U); p += 4;

        /* Fill 24-byte RPC request header */
        rpc[0] = 5;
        rpc[1] = 0;
        rpc[2] = 0;    /* PTYPE_REQUEST */
        rpc[3] = 0x03; /* FIRST | LAST */
        rpc[4] = 0x10;
        wr_le16(rpc + 8, (uint16_t)p);
        wr_le16(rpc + 10, 0);
        wr_le32(rpc + 12, 2); /* call_id */
        wr_le32(rpc + 16, (uint32_t)(p - 24)); /* alloc_hint */
        wr_le16(rpc + 20, 0);  /* p_cont_id */
        wr_le16(rpc + 22, 15); /* opnum 15 = NetrShareEnum */

        if (smb2_write(c, &fid, 0, rpc, (uint32_t)p, &wrote) != 0) {
            smb2_close(c, &fid);
            smb2_disconnect(c);
            free(stub);
            free(frag);
            return -1;
        }
    }

    /* 3. Read DCE/RPC Response PDU (reassemble fragments if needed) */
    for (;;) {
        if (smb2_read(c, &fid, 0, frag, (uint32_t)frag_cap, &got) != 0 || got < 24) {
            set_error(c, 0xC0000001U, "SRVSVC RPC response read failed");
            smb2_close(c, &fid);
            smb2_disconnect(c);
            free(stub);
            free(frag);
            return -1;
        }
        if (frag[2] != 2 /* PTYPE_RESPONSE */) {
            set_error(c, 0xC0000001U, "SRVSVC RPC fault");
            smb2_close(c, &fid);
            smb2_disconnect(c);
            free(stub);
            free(frag);
            return -1;
        }
        uint16_t frag_len = rd_le16(frag + 8);
        if (frag_len > got) frag_len = (uint16_t)got;
        if (frag_len > 24) {
            size_t pay = (size_t)(frag_len - 24);
            if (stub_len + pay <= stub_cap) {
                memcpy(stub + stub_len, frag + 24, pay);
                stub_len += pay;
            }
        }
        if (frag[3] & 0x02U /* PFC_LAST_FRAG */) break;
    }

    free(frag);
    smb2_close(c, &fid);
    smb2_disconnect(c);

    /* 4. Parse NDR NetrShareEnum Level 1 response stub */
    if (stub_len < 24) {
        free(stub);
        set_error(c, 0xC0000001U, "Truncated SRVSVC response");
        return -1;
    }
    {
        uint32_t ctr_ptr = rd_le32(stub + 8);
        if (ctr_ptr == 0) { free(stub); return 0; }
        uint32_t count = rd_le32(stub + 12);
        uint32_t arr_ptr = rd_le32(stub + 16);
        if (count == 0 || arr_ptr == 0) { free(stub); return 0; }
        if (24 + (size_t)count * 12U > stub_len) { free(stub); return -1; }

        size_t hdr_pos = 24;
        size_t str_pos = 24 + (size_t)count * 12U;
        uint32_t i;

        if (count > 64) count = 64;
        for (i = 0; i < count; i++) {
            uint32_t name_ptr   = rd_le32(stub + hdr_pos + i * 12U + 0);
            uint32_t sh_type    = rd_le32(stub + hdr_pos + i * 12U + 4);
            uint32_t remark_ptr = rd_le32(stub + hdr_pos + i * 12U + 8);
            smb2_share_info_t info;
            memset(&info, 0, sizeof(info));
            info.type = sh_type;

            if (name_ptr != 0) {
                if (ndr_read_ustr(stub, stub_len, &str_pos, info.name, sizeof(info.name)) != 0) break;
            }
            if (remark_ptr != 0) {
                if (ndr_read_ustr(stub, stub_len, &str_pos, info.remark, sizeof(info.remark)) != 0) break;
            }
            if (cb && info.name[0] != '\0') {
                if (cb(&info, userdata) != 0) break;
            }
        }
    }
    free(stub);
    return 0;
}
