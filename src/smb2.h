#ifndef AMISMB_SMB2_H
#define AMISMB_SMB2_H

#include <stdint.h>
#include <stddef.h>
#include "net.h"

/* SMB2/3 Dialects */
#define SMB2_DIALECT_0202 0x0202U
#define SMB2_DIALECT_0210 0x0210U
#define SMB2_DIALECT_0300 0x0300U
#define SMB2_DIALECT_0302 0x0302U
#define SMB2_DIALECT_0311 0x0311U

/* Common NTSTATUS codes */
#define NT_STATUS_SUCCESS                   0x00000000U
#define NT_STATUS_MORE_PROCESSING_REQUIRED  0xC0000016U
#define NT_STATUS_NO_MORE_FILES             0x80000006U
#define NT_STATUS_END_OF_FILE               0xC0000011U
#define NT_STATUS_ACCESS_DENIED             0xC0000022U
#define NT_STATUS_OBJECT_NAME_NOT_FOUND     0xC0000034U
#define NT_STATUS_OBJECT_NAME_COLLISION     0xC0000035U
#define NT_STATUS_OBJECT_PATH_NOT_FOUND     0xC000003AU
#define NT_STATUS_LOGON_FAILURE             0xC000006DU
#define NT_STATUS_BAD_NETWORK_NAME          0xC00000CCU
#define NT_STATUS_DIRECTORY_NOT_EMPTY       0xC0000101U
#define NT_STATUS_NOT_A_DIRECTORY           0xC0000103U
#define NT_STATUS_FILE_IS_A_DIRECTORY       0xC00000BAU

/* SMB2 File Attributes */
#define SMB2_FILE_ATTR_READONLY   0x00000001U
#define SMB2_FILE_ATTR_HIDDEN     0x00000002U
#define SMB2_FILE_ATTR_SYSTEM     0x00000004U
#define SMB2_FILE_ATTR_DIRECTORY  0x00000010U
#define SMB2_FILE_ATTR_ARCHIVE    0x00000020U
#define SMB2_FILE_ATTR_NORMAL     0x00000080U

/* SMB2 Create dispositions */
#define SMB2_DISP_OPEN            1U
#define SMB2_DISP_CREATE          2U
#define SMB2_DISP_OPEN_IF         3U
#define SMB2_DISP_OVERWRITE_IF    5U

/* SMB2 Create open modes for our helper API */
#define SMB2_OPEN_READ            0x01U
#define SMB2_OPEN_WRITE           0x02U
#define SMB2_OPEN_DIR             0x04U
#define SMB2_OPEN_DELETE_ON_CLOSE 0x08U
#define SMB2_OPEN_DELETE_ACCESS   0x10U
#define SMB2_OPEN_FILE            0x20U

/* Buffer capacity for a single SMB2 packet (header + payload) */
#define SMB2_MAX_PACKET_SIZE (65536U + 4096U)
#define SMB2_DEFAULT_CHUNK   32768U

typedef struct {
    uint8_t persistent[8];
    uint8_t volatile_id[8];
} smb2_fid_t;

typedef struct {
    char name[256];
    uint64_t size;
    uint64_t creation_unix;
    uint64_t last_write_unix;
    uint32_t attributes;
    int is_dir;
} smb2_stat_t;

typedef struct {
    uint64_t total_blocks;
    uint64_t avail_blocks;
    uint32_t sectors_per_unit;
    uint32_t bytes_per_sector;
} smb2_fsinfo_t;

typedef struct {
    net_ctx_t *net;
    char host[128];
    uint16_t port;
    char share[128];
    char domain[128];
    char user[128];
    char password[128];
    int anonymous;
    int read_only;

    uint16_t dialect;
    uint64_t message_id;
    uint64_t session_id;
    uint32_t tree_id;
    uint16_t security_mode;
    uint32_t max_read_size;
    uint32_t max_write_size;
    uint32_t max_transact_size;
    uint8_t client_guid[16];

    int signing_active;
    uint8_t session_key[16];
    uint8_t signing_key[16];
    uint8_t preauth_hash[64];

    uint32_t last_status;
    char last_error[160];

    uint8_t tx_buf[SMB2_MAX_PACKET_SIZE];
    uint8_t rx_buf[SMB2_MAX_PACKET_SIZE];
} smb2_client_t;

/* Callback for directory listing */
typedef int (*smb2_dir_cb)(const smb2_stat_t *entry, void *userdata);

/* Share enumeration entry (via IPC$ SRVSVC NetrShareEnum) */
#define SMB2_SHARE_DISK    0U
#define SMB2_SHARE_PRINTQ  1U
#define SMB2_SHARE_DEVICE  2U
#define SMB2_SHARE_IPC     3U
#define SMB2_SHARE_SPECIAL 0x80000000U

typedef struct {
    char name[128];
    char remark[128];
    uint32_t type;
} smb2_share_info_t;

typedef int (*smb2_share_cb)(const smb2_share_info_t *share, void *userdata);

/* Enumerate shares on a server via IPC$ DCE/RPC SRVSVC */
int smb2_enum_shares(smb2_client_t *c,
                     const char *host, uint16_t port,
                     const char *domain, const char *user, const char *password,
                     int anonymous,
                     smb2_share_cb cb, void *userdata);

/* Lifecycle */
void smb2_init(smb2_client_t *c, net_ctx_t *net);
int smb2_connect(smb2_client_t *c,
                 const char *host, uint16_t port,
                 const char *share,
                 const char *domain, const char *user, const char *password,
                 int anonymous, int read_only);
void smb2_disconnect(smb2_client_t *c);
int smb2_echo(smb2_client_t *c);

/* Human-readable dialect string, e.g. "SMB 3.1.1" */
const char *smb2_dialect_name(uint16_t dialect);
const char *smb2_status_name(uint32_t status);
const char *smb2_last_error(const smb2_client_t *c);

/* File & directory operations (paths use '/' or '\\', relative to share root) */
int smb2_open(smb2_client_t *c, const char *path,
              uint32_t open_flags, uint32_t disposition,
              smb2_fid_t *fid_out, smb2_stat_t *stat_out);
int smb2_close(smb2_client_t *c, const smb2_fid_t *fid);
int smb2_flush(smb2_client_t *c, const smb2_fid_t *fid);

int smb2_read(smb2_client_t *c, const smb2_fid_t *fid,
              uint64_t offset, uint8_t *buf, uint32_t len, uint32_t *bytes_read);
int smb2_write(smb2_client_t *c, const smb2_fid_t *fid,
               uint64_t offset, const uint8_t *buf, uint32_t len, uint32_t *bytes_written);

int smb2_stat(smb2_client_t *c, const char *path, smb2_stat_t *st);
int smb2_query_dir(smb2_client_t *c, const char *dir_path, smb2_dir_cb cb, void *userdata);
int smb2_fs_info(smb2_client_t *c, smb2_fsinfo_t *info);

int smb2_mkdir(smb2_client_t *c, const char *path);
int smb2_delete(smb2_client_t *c, const char *path);
int smb2_rename(smb2_client_t *c, const char *old_path, const char *new_path);
int smb2_set_size(smb2_client_t *c, const smb2_fid_t *fid, uint64_t new_size);
int smb2_set_basic_info(smb2_client_t *c, const char *path,
                        uint64_t last_write_unix, uint32_t attrs);

/* Time conversion helpers */
uint64_t smb2_filetime_to_unix(uint64_t ft);
uint64_t smb2_unix_to_filetime(uint64_t unix_sec);

#endif /* AMISMB_SMB2_H */
