#include "config.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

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

static void trim_inplace(char *s)
{
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    if (p != s) {
        memmove(s, p, strlen(p) + 1);
    }
}

static int str_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}

static void strip_colon(const char *in, char *out, size_t cap)
{
    copy_str(out, cap, in);
    size_t n = strlen(out);
    if (n > 0 && out[n - 1] == ':') out[n - 1] = '\0';
}

void config_init(smb_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    copy_str(cfg->hotkey, sizeof(cfg->hotkey), AMISMB_DEFAULT_HOTKEY);
}

void share_cfg_defaults(smb_share_cfg_t *s, int index)
{
    memset(s, 0, sizeof(*s));
    snprintf(s->device, sizeof(s->device), "SMB%d", index);
    snprintf(s->volume, sizeof(s->volume), "SMB%d", index);
    s->port = 445;
    copy_str(s->server, sizeof(s->server), "192.168.1.10");
    copy_str(s->share, sizeof(s->share), "Public");
    copy_str(s->domain, sizeof(s->domain), "WORKGROUP");
}

int config_add(smb_config_t *cfg, const smb_share_cfg_t *s)
{
    if (!cfg || !s || cfg->count >= AMISMB_MAX_SHARES) return -1;
    cfg->shares[cfg->count] = *s;
    strip_colon(cfg->shares[cfg->count].device,
                cfg->shares[cfg->count].device,
                sizeof(cfg->shares[cfg->count].device));
    strip_colon(cfg->shares[cfg->count].volume,
                cfg->shares[cfg->count].volume,
                sizeof(cfg->shares[cfg->count].volume));
    if (cfg->shares[cfg->count].port == 0) cfg->shares[cfg->count].port = 445;
    cfg->count++;
    return cfg->count - 1;
}

int config_remove(smb_config_t *cfg, int index)
{
    int i;
    if (!cfg || index < 0 || index >= cfg->count) return -1;
    for (i = index; i < cfg->count - 1; i++) {
        cfg->shares[i] = cfg->shares[i + 1];
    }
    cfg->count--;
    memset(&cfg->shares[cfg->count], 0, sizeof(smb_share_cfg_t));
    return 0;
}

int config_find_by_device(const smb_config_t *cfg, const char *dev_name)
{
    char clean[32];
    int i;
    if (!cfg || !dev_name) return -1;
    strip_colon(dev_name, clean, sizeof(clean));
    for (i = 0; i < cfg->count; i++) {
        if (str_ieq(cfg->shares[i].device, clean) ||
            str_ieq(cfg->shares[i].volume, clean)) {
            return i;
        }
    }
    return -1;
}

const char *config_default_path(void)
{
#ifdef AMIGA
    return "ENVARC:AmiSMB.cfg";
#else
    return "AmiSMB.cfg";
#endif
}

int config_load(smb_config_t *cfg, const char *path)
{
    FILE *fp;
    char line[384];
    int cur = -1;
    int in_settings = 0;

    config_init(cfg);
    if (!path) path = config_default_path();
    fp = fopen(path, "r");
    if (!fp) return -1;

    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_inplace(line);
        if (line[0] == '\0' || line[0] == '#' || line[0] == ';') continue;

        if (line[0] == '[' && line[strlen(line) - 1] == ']') {
            if (str_ieq(line, "[settings]")) {
                in_settings = 1;
                cur = -1;
                continue;
            }
            in_settings = 0;
            if (cfg->count >= AMISMB_MAX_SHARES) {
                cur = -1;
                continue;
            }
            cur = cfg->count++;
            share_cfg_defaults(&cfg->shares[cur], cur);
            cfg->shares[cur].server[0] = '\0';
            cfg->shares[cur].share[0] = '\0';
            cfg->shares[cur].domain[0] = '\0';
            continue;
        }

        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_inplace(key);
        trim_inplace(val);

        if (in_settings) {
            if (str_ieq(key, "hotkey") && val[0] != '\0') {
                copy_str(cfg->hotkey, sizeof(cfg->hotkey), val);
            }
            continue;
        }

        if (cur < 0) continue;

        smb_share_cfg_t *s = &cfg->shares[cur];
        if (str_ieq(key, "device"))          strip_colon(val, s->device, sizeof(s->device));
        else if (str_ieq(key, "volume"))     strip_colon(val, s->volume, sizeof(s->volume));
        else if (str_ieq(key, "server"))     copy_str(s->server, sizeof(s->server), val);
        else if (str_ieq(key, "port"))       { int p = atoi(val); s->port = (p > 0 && p < 65536) ? (uint16_t)p : 445; }
        else if (str_ieq(key, "share"))      copy_str(s->share, sizeof(s->share), val);
        else if (str_ieq(key, "domain"))     copy_str(s->domain, sizeof(s->domain), val);
        else if (str_ieq(key, "username"))   copy_str(s->username, sizeof(s->username), val);
        else if (str_ieq(key, "password"))   copy_str(s->password, sizeof(s->password), val);
        else if (str_ieq(key, "guest"))      s->guest = (atoi(val) != 0 || str_ieq(val, "true") || str_ieq(val, "yes"));
        else if (str_ieq(key, "read_only"))  s->read_only = (atoi(val) != 0 || str_ieq(val, "true") || str_ieq(val, "yes"));
        else if (str_ieq(key, "auto_mount")) s->auto_mount = (atoi(val) != 0 || str_ieq(val, "true") || str_ieq(val, "yes"));
    }

    fclose(fp);
    return 0;
}

int config_save(const smb_config_t *cfg, const char *path)
{
    FILE *fp;
    int i;

    if (!cfg) return -1;
    if (!path) path = config_default_path();
    fp = fopen(path, "w");
    if (!fp) return -1;

    fprintf(fp, "# AmiSMB share configuration\n\n");
    fprintf(fp, "[settings]\n");
    fprintf(fp, "hotkey=%s\n\n", cfg->hotkey[0] ? cfg->hotkey : AMISMB_DEFAULT_HOTKEY);

    for (i = 0; i < cfg->count; i++) {
        const smb_share_cfg_t *s = &cfg->shares[i];
        fprintf(fp, "[share]\n");
        fprintf(fp, "device=%s\n", s->device);
        fprintf(fp, "volume=%s\n", s->volume);
        fprintf(fp, "server=%s\n", s->server);
        fprintf(fp, "port=%u\n", (unsigned)s->port);
        fprintf(fp, "share=%s\n", s->share);
        fprintf(fp, "domain=%s\n", s->domain);
        fprintf(fp, "username=%s\n", s->username);
        fprintf(fp, "password=%s\n", s->password);
        fprintf(fp, "guest=%d\n", s->guest ? 1 : 0);
        fprintf(fp, "read_only=%d\n", s->read_only ? 1 : 0);
        fprintf(fp, "auto_mount=%d\n\n", s->auto_mount ? 1 : 0);
    }

    if (fclose(fp) != 0) return -1;
    return 0;
}
