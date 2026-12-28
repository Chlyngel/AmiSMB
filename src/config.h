#ifndef AMISMB_CONFIG_H
#define AMISMB_CONFIG_H

#include <stdint.h>

#define AMISMB_MAX_SHARES 16
#define AMISMB_DEFAULT_HOTKEY "ctrl alt s"

typedef struct {
    char device[32];      /* e.g. "SMB0" (mounted as SMB0:) */
    char volume[32];      /* e.g. "NAS" (Workbench volume name) */
    char server[128];     /* Hostname or IPv4 address */
    uint16_t port;        /* Default 445 */
    char share[128];      /* Remote share name */
    char domain[128];     /* Optional domain / workgroup */
    char username[128];   /* Username */
    char password[128];   /* Password */
    int guest;            /* 1 = anonymous / guest login */
    int read_only;        /* 1 = mount read-only */
    int auto_mount;       /* 1 = mount automatically on startup */
} smb_share_cfg_t;

typedef struct {
    char hotkey[64];      /* Commodities hotkey to hide/show app, e.g. "ctrl alt s" */
    smb_share_cfg_t shares[AMISMB_MAX_SHARES];
    int count;
} smb_config_t;

void config_init(smb_config_t *cfg);
void share_cfg_defaults(smb_share_cfg_t *s, int index);
int config_add(smb_config_t *cfg, const smb_share_cfg_t *s);
int config_remove(smb_config_t *cfg, int index);
int config_find_by_device(const smb_config_t *cfg, const char *dev_name);

/* Load / Save INI-style config file */
int config_load(smb_config_t *cfg, const char *path);
int config_save(const smb_config_t *cfg, const char *path);

/* Default AmigaOS config path */
const char *config_default_path(void);

#endif /* AMISMB_CONFIG_H */
