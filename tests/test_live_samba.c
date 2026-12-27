#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "net.h"
#include "smb2.h"

typedef struct {
    char first_disk_share[128];
    int count;
} enum_ctx_t;

static int on_share(const smb2_share_info_t *sh, void *ud)
{
    enum_ctx_t *ec = (enum_ctx_t *)ud;
    uint32_t base_type = sh->type & 0x0FFFFFFFU;
    int special = (sh->type & SMB2_SHARE_SPECIAL) ? 1 : 0;
    const char *tname = (base_type == SMB2_SHARE_DISK) ? "DISK" :
                        (base_type == SMB2_SHARE_IPC) ? "IPC" :
                        (base_type == SMB2_SHARE_PRINTQ) ? "PRINT" : "OTHER";
    printf("  [%-5s%s] %-24s %s\n",
           tname, special ? "$" : " ", sh->name, sh->remark);
    if (base_type == SMB2_SHARE_DISK && !special && ec->first_disk_share[0] == '\0') {
        strncpy(ec->first_disk_share, sh->name, sizeof(ec->first_disk_share) - 1);
    }
    ec->count++;
    return 0;
}

static int print_entry(const smb2_stat_t *st, void *ud)
{
    int *count = (int *)ud;
    if (*count < 20) {
        printf("  %-6s %12llu  %s\n",
               st->is_dir ? "<DIR>" : "FILE",
               (unsigned long long)st->size,
               st->name);
    }
    (*count)++;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <host> <user> <password> [share] [domain]\n", argv[0]);
        return 1;
    }
    const char *host = argv[1];
    const char *user = argv[2];
    const char *pass = argv[3];
    const char *share_arg = (argc > 4) ? argv[4] : NULL;
    const char *domain = (argc > 5) ? argv[5] : "";

    net_ctx_t *net = net_open();
    smb2_client_t *c = (smb2_client_t *)calloc(1, sizeof(smb2_client_t));
    if (!net || !c) return 1;

    smb2_init(c, net);

    enum_ctx_t ec;
    memset(&ec, 0, sizeof(ec));
    printf("1) Enumerating shares on \\\\%s via IPC$ SRVSVC...\n", host);
    if (smb2_enum_shares(c, host, 445, domain, user, pass, 0, on_share, &ec) != 0) {
        fprintf(stderr, "Share enumeration failed: %s (0x%08X)\n",
                smb2_last_error(c), c->last_status);
        return 1;
    }

    const char *target_share = share_arg ? share_arg : ec.first_disk_share;
    smb2_init(c, net);
    printf("\n2) Connecting RW to \\\\%s\\%s as '%s'...\n", host, target_share, user);
    if (smb2_connect(c, host, 445, target_share, domain, user, pass, 0, 0) != 0) {
        fprintf(stderr, "CONNECT FAILED: %s (NTSTATUS 0x%08X)\n",
                smb2_last_error(c), c->last_status);
        return 1;
    }
    printf("   CONNECTED via %s (signing=%d)\n", smb2_dialect_name(c->dialect), c->signing_active);

    /* Stat & Read Disk.info */
    smb2_stat_t st;
    if (smb2_stat(c, "Disk.info", &st) == 0) {
        printf("3) STAT Disk.info: size=%llu, is_dir=%d\n",
               (unsigned long long)st.size, st.is_dir);
        smb2_fid_t fid;
        uint8_t hdr[16];
        uint32_t got = 0;
        if (smb2_open(c, "Disk.info", SMB2_OPEN_READ, SMB2_DISP_OPEN, &fid, NULL) == 0) {
            if (smb2_read(c, &fid, 0, hdr, sizeof(hdr), &got) == 0 && got >= 4) {
                printf("   READ Disk.info first 4 bytes: %02X %02X %02X %02X (WB magic=E3 10)\n",
                       hdr[0], hdr[1], hdr[2], hdr[3]);
            }
            smb2_close(c, &fid);
        }
    }

    /* Subdirectory listing */
    int sub_cnt = 0;
    printf("4) Listing subdirectory 'BFG9060':\n");
    if (smb2_query_dir(c, "BFG9060", print_entry, &sub_cnt) == 0) {
        printf("   Subdir entries: %d\n", sub_cnt);
    } else {
        printf("   Subdir query failed: %s (0x%08X)\n", smb2_last_error(c), c->last_status);
    }

    /* Full RW lifecycle test in a temporary file + folder (cleaned up immediately) */
    printf("5) Testing CREATE / WRITE / READ / RENAME / DELETE on temp file...\n");
    {
        const char *f1 = "_amismb_probe_1.tmp";
        const char *f2 = "_amismb_probe_2.tmp";
        const char *payload = "AmiSMB 3.1.1 live test on Samba!";
        smb2_fid_t fid;
        uint32_t wrote = 0, got = 0;
        char rbuf[128];

        if (smb2_open(c, f1, SMB2_OPEN_READ | SMB2_OPEN_WRITE, SMB2_DISP_OVERWRITE_IF, &fid, NULL) != 0) {
            printf("   CREATE temp file failed: %s (0x%08X)\n", smb2_last_error(c), c->last_status);
        } else {
            if (smb2_write(c, &fid, 0, (const uint8_t *)payload, (uint32_t)strlen(payload), &wrote) != 0) {
                printf("   WRITE failed: %s (0x%08X)\n", smb2_last_error(c), c->last_status);
            } else {
                printf("   WRITE OK (%u bytes)\n", wrote);
            }
            smb2_close(c, &fid);

            if (smb2_open(c, f1, SMB2_OPEN_READ, SMB2_DISP_OPEN, &fid, NULL) == 0) {
                memset(rbuf, 0, sizeof(rbuf));
                if (smb2_read(c, &fid, 0, (uint8_t *)rbuf, sizeof(rbuf) - 1, &got) == 0) {
                    printf("   READ BACK OK (%u bytes): \"%s\"\n", got, rbuf);
                }
                smb2_close(c, &fid);
            }

            if (smb2_rename(c, f1, f2) == 0) {
                smb2_stat_t rst;
                printf("   RENAME %s -> %s OK\n", f1, f2);
                if (smb2_stat(c, f2, &rst) == 0 && rst.size == strlen(payload)) {
                    printf("   STAT renamed file %s OK (size=%llu)\n",
                           f2, (unsigned long long)rst.size);
                } else {
                    printf("   STAT renamed file %s FAILED!\n", f2);
                }
                if (smb2_delete(c, f2) == 0) {
                    printf("   DELETE %s OK\n", f2);
                } else {
                    printf("   DELETE %s FAILED: %s (0x%08X)\n", f2, smb2_last_error(c), c->last_status);
                }
            } else {
                printf("   RENAME FAILED: %s (0x%08X) - deleting %s\n",
                       smb2_last_error(c), c->last_status, f1);
                (void)smb2_delete(c, f1);
            }
        }
    }

    smb2_disconnect(c);
    printf("6) Disconnected cleanly.\n");
    free(c);
    net_close_ctx(net);
    return 0;
}
