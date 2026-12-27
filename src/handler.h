#ifndef AMISMB_HANDLER_H
#define AMISMB_HANDLER_H

#include "config.h"

#ifdef AMIGA

#include <stdint.h>

typedef struct {
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint32_t ops_count;
    int open_files;
    int active_locks;
} mount_stats_t;

typedef struct {
    int active;
    char device[32];
    char volume[32];
    char server[128];
    uint16_t port;
    char share[128];
    int read_only;
    char dialect[16];
    char status[128];
    uint64_t mounted_unix;
    struct MsgPort *handler_port;
    mount_stats_t *stats;
} mount_entry_t;

typedef struct {
    mount_entry_t entries[AMISMB_MAX_SHARES];
} mount_manager_t;

void mount_mgr_init(mount_manager_t *mgr);
int mount_mgr_find(const mount_manager_t *mgr, const char *device);
int mount_mgr_count(const mount_manager_t *mgr);
void mount_mgr_get_stats(const mount_entry_t *entry, mount_stats_t *out);

/* Synchronously spawns handler process, connects via SMB2/3, mounts DosList volume */
int mount_start(mount_manager_t *mgr, const smb_share_cfg_t *cfg,
                char *err_buf, int err_cap);

/* Sends ACTION_DIE to handler process and waits for unmount */
int mount_stop(mount_manager_t *mgr, const char *device,
               char *err_buf, int err_cap);

/* Unmounts all active shares */
void mount_stop_all(mount_manager_t *mgr);

/* Test connectivity (TCP + SMB2/3 negotiate + auth + tree connect) without mounting */
int smb_test_connection(const smb_share_cfg_t *cfg, char *msg_buf, int msg_cap);

/* Enumerate disk shares on server via IPC$ SRVSVC (returns count >= 0, or -1 on error) */
#define AMISMB_MAX_BROWSE_SHARES 32
int smb_browse_shares(const smb_share_cfg_t *cfg,
                      char names[AMISMB_MAX_BROWSE_SHARES][128],
                      char *err_buf, int err_cap);

#endif /* AMIGA */

#endif /* AMISMB_HANDLER_H */
