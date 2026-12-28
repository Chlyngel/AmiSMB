#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "crypto.h"
#include "ntlm.h"
#include "config.h"
#include "smb2.h"
#include "net.h"

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned int v = 0;
        sscanf(hex + i * 2, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void check_hex(const char *name, const uint8_t *got, size_t len, const char *expect_hex)
{
    uint8_t exp[64];
    assert(len <= sizeof(exp));
    hex_to_bytes(expect_hex, exp, len);
    if (memcmp(got, exp, len) != 0) {
        size_t i;
        fprintf(stderr, "FAIL %s\n  got: ", name);
        for (i = 0; i < len; i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n  exp: %s\n", expect_hex);
        exit(1);
    }
    printf("  OK %s\n", name);
}

static void test_crypto(void)
{
    uint8_t out64[64];

    printf("[Crypto tests]\n");

    /* MD4 (RFC 1320) */
    md4_hash((const uint8_t *)"", 0, out64);
    check_hex("MD4(\"\")", out64, 16, "31d6cfe0d16ae931b73c59d7e0c089c0");
    md4_hash((const uint8_t *)"abc", 3, out64);
    check_hex("MD4(\"abc\")", out64, 16, "a448017aaf21d8525fc10ae87aa6729d");

    /* MD5 (RFC 1321) */
    md5_hash((const uint8_t *)"", 0, out64);
    check_hex("MD5(\"\")", out64, 16, "d41d8cd98f00b204e9800998ecf8427e");
    md5_hash((const uint8_t *)"abc", 3, out64);
    check_hex("MD5(\"abc\")", out64, 16, "900150983cd24fb0d6963f7d28e17f72");

    /* HMAC-MD5 (RFC 2202 #2) */
    hmac_md5((const uint8_t *)"Jefe", 4,
             (const uint8_t *)"what do ya want for nothing?", 28, out64);
    check_hex("HMAC-MD5(RFC2202 #2)", out64, 16, "750c783e6ab0b503eaa86e310a5db738");

    /* SHA-256 (FIPS 180-4) */
    sha256_hash((const uint8_t *)"abc", 3, out64);
    check_hex("SHA-256(\"abc\")", out64, 32,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    /* HMAC-SHA256 (RFC 4231 #2) */
    hmac_sha256((const uint8_t *)"Jefe", 4,
                (const uint8_t *)"what do ya want for nothing?", 28, out64);
    check_hex("HMAC-SHA256(RFC4231 #2)", out64, 32,
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    /* SHA-512 (FIPS 180-4) */
    sha512_hash((const uint8_t *)"abc", 3, out64);
    check_hex("SHA-512(\"abc\")", out64, 64,
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    /* AES-128 (FIPS 197 Appendix B) */
    {
        uint8_t key[16], pt[16], ct[16];
        aes128_ctx_t ctx;
        hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
        hex_to_bytes("3243f6a8885a308d313198a2e0370734", pt, 16);
        aes128_set_key(&ctx, key);
        aes128_encrypt_block(&ctx, pt, ct);
        check_hex("AES-128(FIPS 197)", ct, 16, "3925841d02dc09fbdc118597196a0b32");
    }

    /* AES-128-CMAC (RFC 4493) */
    {
        uint8_t key[16], msg[64], mac[16];
        hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
        aes128_cmac(key, msg, 0, mac);
        check_hex("AES-CMAC(0 bytes)", mac, 16, "bb1d6929e95937287fa37d129b756746");

        hex_to_bytes("6bc1bee22e409f96e93d7e117393172a", msg, 16);
        aes128_cmac(key, msg, 16, mac);
        check_hex("AES-CMAC(16 bytes)", mac, 16, "070a16b46b4d4144f79bdd9dd04a287c");

        hex_to_bytes("6bc1bee22e409f96e93d7e117393172a"
                     "ae2d8a571e03ac9c9eb76fac45af8e51"
                     "30c81c46a35ce411", msg, 40);
        aes128_cmac(key, msg, 40, mac);
        check_hex("AES-CMAC(40 bytes)", mac, 16, "dfa66747de9ae63030ca32611497c827");
    }
}

static void test_ntlm(void)
{
    ntlm_ctx_t ctx;
    uint8_t buf[1500];
    uint8_t chal[64];
    uint8_t cchal[8] = { 1,2,3,4,5,6,7,8 };
    size_t n;

    printf("[NTLM / SPNEGO tests]\n");
    ntlm_init(&ctx, "WORKGROUP", "amiga", "secret", "A1200", 0);
    n = ntlm_build_negotiate(&ctx, buf, sizeof(buf), 1);
    assert(n > 32);
    assert(buf[0] == 0x60); /* SPNEGO APPLICATION 0 */
    printf("  OK Type 1 Negotiate (SPNEGO, %zu bytes)\n", n);

    memset(chal, 0, sizeof(chal));
    memcpy(chal, "NTLMSSP", 8);
    chal[8] = 2; /* Type 2 */
    memcpy(chal + 24, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);
    assert(ntlm_parse_challenge(&ctx, chal, sizeof(chal)) == 0);
    assert(memcmp(ctx.server_challenge, "\x11\x22\x33\x44\x55\x66\x77\x88", 8) == 0);
    printf("  OK Type 2 Challenge parse\n");

    n = ntlm_build_authenticate(&ctx, cchal, 133000000000000000ULL, buf, sizeof(buf), 1);
    assert(n > 100);
    assert(ctx.has_session_key == 1);
    printf("  OK Type 3 Authenticate (NTLMv2 + session key, %zu bytes)\n", n);
}

static void test_config(void)
{
    smb_config_t cfg, loaded;
    smb_share_cfg_t s;
    const char *path = "/tmp/test_amismb.cfg";

    printf("[Config tests]\n");
    config_init(&cfg);
    assert(strcmp(cfg.hotkey, "ctrl alt s") == 0);
    strcpy(cfg.hotkey, "lcommand lshift s");
    share_cfg_defaults(&s, 0);
    strcpy(s.device, "NAS:");
    strcpy(s.volume, "Media");
    strcpy(s.server, "10.0.0.5");
    strcpy(s.share, "AmigaFiles");
    strcpy(s.username, "alice");
    strcpy(s.password, "pw123");
    s.read_only = 1;
    s.auto_mount = 1;
    assert(config_add(&cfg, &s) == 0);
    assert(config_save(&cfg, path) == 0);

    assert(config_load(&loaded, path) == 0);
    assert(strcmp(loaded.hotkey, "lcommand lshift s") == 0);
    assert(loaded.count == 1);
    assert(strcmp(loaded.shares[0].device, "NAS") == 0);
    assert(strcmp(loaded.shares[0].volume, "Media") == 0);
    assert(strcmp(loaded.shares[0].server, "10.0.0.5") == 0);
    assert(strcmp(loaded.shares[0].share, "AmigaFiles") == 0);
    assert(strcmp(loaded.shares[0].username, "alice") == 0);
    assert(strcmp(loaded.shares[0].password, "pw123") == 0);
    assert(loaded.shares[0].read_only == 1);
    assert(loaded.shares[0].auto_mount == 1);
    assert(config_find_by_device(&loaded, "NAS:") == 0);
    assert(config_remove(&loaded, 0) == 0);
    assert(loaded.count == 0);
    remove(path);
    printf("  OK Config save/load/find/remove round-trip\n");
}

static int dir_cb(const smb2_stat_t *st, void *ud)
{
    int *count = (int *)ud;
    printf("    entry: %s (%s, %llu bytes)\n",
           st->name, st->is_dir ? "DIR" : "FILE", (unsigned long long)st->size);
    (*count)++;
    return 0;
}

static int test_live_smb(uint16_t port)
{
    net_ctx_t *net = net_open();
    smb2_client_t *c = (smb2_client_t *)calloc(1, sizeof(smb2_client_t));
    smb2_fid_t fid;
    smb2_fsinfo_t fsi;
    uint8_t buf[64];
    uint32_t got = 0, wrote = 0;
    int entries = 0;

    printf("[Live SMB 3.1.1 mock integration test on port %u]\n", (unsigned)port);
    assert(net && c);
    smb2_init(c, net);

    if (smb2_connect(c, "127.0.0.1", port, "Public", "WORKGROUP", "amiga", "secret", 0, 0) != 0) {
        fprintf(stderr, "smb2_connect failed: %s (status 0x%08x)\n",
                smb2_last_error(c), c->last_status);
        return 1;
    }
    assert(c->dialect == SMB2_DIALECT_0311);
    assert(c->signing_active == 1);
    printf("  OK Connected via %s (signing active)\n", smb2_dialect_name(c->dialect));

    assert(smb2_echo(c) == 0);
    printf("  OK ECHO\n");

    assert(smb2_fs_info(c, &fsi) == 0);
    assert(fsi.total_blocks > 0);
    printf("  OK FS_INFO (%llu/%llu blocks)\n",
           (unsigned long long)fsi.avail_blocks,
           (unsigned long long)fsi.total_blocks);

    assert(smb2_query_dir(c, "", dir_cb, &entries) == 0);
    assert(entries == 2);
    printf("  OK QUERY_DIR (%d entries)\n", entries);

    assert(smb2_open(c, "hello.txt", SMB2_OPEN_READ, SMB2_DISP_OPEN, &fid, NULL) == 0);
    assert(smb2_read(c, &fid, 0, buf, sizeof(buf) - 1, &got) == 0);
    buf[got] = '\0';
    assert(strcmp((char *)buf, "Hello from SMB 3.1.1!") == 0);
    assert(smb2_close(c, &fid) == 0);
    printf("  OK READ hello.txt -> \"%s\"\n", (char *)buf);

    assert(smb2_open(c, "out.txt", SMB2_OPEN_WRITE, SMB2_DISP_OVERWRITE_IF, &fid, NULL) == 0);
    assert(smb2_write(c, &fid, 0, (const uint8_t *)"Amiga", 5, &wrote) == 0);
    assert(wrote == 5);
    assert(smb2_close(c, &fid) == 0);
    printf("  OK WRITE out.txt (5 bytes)\n");

    assert(smb2_mkdir(c, "newdir") == 0);
    printf("  OK MKDIR newdir\n");

    assert(smb2_delete(c, "out.txt") == 0);
    printf("  OK DELETE out.txt\n");

    smb2_disconnect(c);
    free(c);
    net_close_ctx(net);
    printf("  OK Disconnect\n");
    return 0;
}

/* Mirror of handler.c AmigaDOS path_key + resolve_path to verify all Workbench/DOS edge cases */
static int pop_parent_test(char *buf)
{
    if (!buf || buf[0] == '\0') return -1;
    char *slash = strrchr(buf, '/');
    if (slash) *slash = '\0';
    else buf[0] = '\0';
    return 0;
}

static int resolve_amiga_path_test(const char *base_path, const char *rel, char *out, size_t cap)
{
    const char *p = rel ? rel : "";
    const char *colon = strchr(p, ':');
    if (colon) {
        out[0] = '\0';
        p = colon + 1;
    } else if (base_path && base_path[0] != '\0') {
        strncpy(out, base_path, cap - 1);
        out[cap - 1] = '\0';
    } else {
        out[0] = '\0';
    }
    while (*p != '\0') {
        if (*p == '/' || *p == '\\') {
            if (pop_parent_test(out) != 0) return -1;
            p++;
            continue;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') p++;
        size_t clen = (size_t)(p - start);
        if (clen > 0) {
            size_t cur = strlen(out);
            if (cur + (cur > 0 ? 1U : 0U) + clen + 1U > cap) return -1;
            if (cur > 0) out[cur++] = '/';
            memcpy(out + cur, start, clen);
            out[cur + clen] = '\0';
        }
        if (*p == '/' || *p == '\\') p++;
    }
    return 0;
}

static void test_amigados_paths(void)
{
    char out[256];
    printf("[AmigaDOS path & Workbench lock semantics tests]\n");

    assert(resolve_amiga_path_test("", "", out, sizeof(out)) == 0 && strcmp(out, "") == 0);
    assert(resolve_amiga_path_test("", "BFG9060", out, sizeof(out)) == 0 && strcmp(out, "BFG9060") == 0);
    assert(resolve_amiga_path_test("", "BFG9060/", out, sizeof(out)) == 0 && strcmp(out, "BFG9060") == 0);
    assert(resolve_amiga_path_test("BFG9060", "", out, sizeof(out)) == 0 && strcmp(out, "BFG9060") == 0);
    assert(resolve_amiga_path_test("BFG9060", "whichamiga", out, sizeof(out)) == 0 && strcmp(out, "BFG9060/whichamiga") == 0);
    assert(resolve_amiga_path_test("BFG9060", "/", out, sizeof(out)) == 0 && strcmp(out, "") == 0);
    assert(resolve_amiga_path_test("BFG9060/sub", "/", out, sizeof(out)) == 0 && strcmp(out, "BFG9060") == 0);
    assert(resolve_amiga_path_test("BFG9060", "/GFX", out, sizeof(out)) == 0 && strcmp(out, "GFX") == 0);
    assert(resolve_amiga_path_test("BFG9060", "//", out, sizeof(out)) == -1);
    assert(resolve_amiga_path_test("", "/", out, sizeof(out)) == -1);
    assert(resolve_amiga_path_test("BFG9060", ":GFX", out, sizeof(out)) == 0 && strcmp(out, "GFX") == 0);
    assert(resolve_amiga_path_test("BFG9060", "SMB0:GFX/icons", out, sizeof(out)) == 0 && strcmp(out, "GFX/icons") == 0);
    printf("  OK AmigaDOS relative, parent ('/'), and root (':') path resolution\n");
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--server") == 0) {
        return test_live_smb((uint16_t)atoi(argv[2]));
    }
    test_crypto();
    test_ntlm();
    test_config();
    test_amigados_paths();
    printf("All unit tests passed!\n");
    return 0;
}
