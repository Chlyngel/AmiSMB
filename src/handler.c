#ifdef AMIGA

#include "handler.h"
#include "net.h"
#include "smb2.h"

#include <proto/exec.h>
#include <proto/dos.h>
#include <exec/types.h>
#include <exec/memory.h>
#include <exec/lists.h>
#include <exec/ports.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/dostags.h>
#include <dos/filehandler.h>

#include <string.h>
#include <stdio.h>
#include <ctype.h>

#define AMIGA_TO_UNIX_EPOCH 252460800ULL

/* Startup message passed from main process to spawned handler process */
typedef struct {
    struct Message msg;
    smb_share_cfg_t cfg;
    struct MsgPort *handler_port;
    mount_stats_t *stats;
    int ok;
    char dialect[16];
    char error[128];
} handler_startup_t;

/* Extended FileLock tracked in a doubly-linked list by each handler */
typedef struct smb_lock {
    struct FileLock fl;
    struct smb_lock *next;
    struct smb_lock *prev;
    char path[512];
    int is_dir;
    /* Cached directory entries for ExNext */
    smb2_stat_t *dir_entries;
    int dir_count;
    int dir_cap;
    int dir_idx;
} smb_lock_t;

/* Open file handle state stored in fh->fh_Arg1 */
typedef struct {
    smb2_fid_t fid;
    char path[512];
    uint64_t offset;
    uint64_t size;
    int is_read;
    int is_write;
} smb_fh_t;

/* Per-mount handler instance state */
typedef struct {
    smb_share_cfg_t cfg;
    net_ctx_t *net;
    smb2_client_t *smb;
    struct Process *proc;
    struct MsgPort *port;
    struct DosList *dev_entry;
    struct DosList *vol_entry;
    smb_lock_t *locks;
    mount_stats_t *stats;
    int open_files;
    int lock_count;
    int running;
} handler_state_t;

/* Global handoff pointer protected by Forbid/Permit during CreateNewProc startup */
static struct MsgPort *g_startup_reply_port = NULL;
static handler_startup_t *g_startup_msg = NULL;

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

static int str_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++; b++;
    }
    return *a == *b;
}

static void bstr_to_cstr(BSTR bstr, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!bstr) return;
    const unsigned char *p = (const unsigned char *)BADDR(bstr);
    size_t len = p[0];
    if (len >= cap) len = cap - 1;
    if (len > 0) memcpy(out, p + 1, len);
    out[len] = '\0';
}

static void unix_to_datestamp(uint64_t unix_sec, struct DateStamp *ds)
{
    if (unix_sec < AMIGA_TO_UNIX_EPOCH) {
        ds->ds_Days = 0;
        ds->ds_Minute = 0;
        ds->ds_Tick = 0;
        return;
    }
    uint64_t ase = unix_sec - AMIGA_TO_UNIX_EPOCH;
    ds->ds_Days = (LONG)(ase / 86400ULL);
    ase %= 86400ULL;
    ds->ds_Minute = (LONG)(ase / 60ULL);
    ds->ds_Tick = (LONG)((ase % 60ULL) * TICKS_PER_SECOND);
}

static uint64_t datestamp_to_unix(const struct DateStamp *ds)
{
    return AMIGA_TO_UNIX_EPOCH +
           (uint64_t)ds->ds_Days * 86400ULL +
           (uint64_t)ds->ds_Minute * 60ULL +
           (uint64_t)(ds->ds_Tick / TICKS_PER_SECOND);
}

/* Case-insensitive 31-bit non-zero FNV-1a key for FileLock.fl_Key and fib_DiskKey */
static LONG path_key(const char *path)
{
    uint32_t h = 2166136261U;
    const unsigned char *p = (const unsigned char *)(path ? path : "");
    if (*p == '\0') return 1L;
    while (*p) {
        unsigned char c = (unsigned char)tolower(*p++);
        if (c == '\\') c = '/';
        h ^= (uint32_t)c;
        h *= 16777619U;
    }
    LONG k = (LONG)(h & 0x7FFFFFFFU);
    return (k == 0 || k == 1) ? 2L : k;
}

/* Pop last path component in-place; returns 0 on success, -1 if already at root */
static int pop_parent_inplace(char *buf)
{
    if (!buf || buf[0] == '\0') return -1;
    char *slash = strrchr(buf, '/');
    if (slash) *slash = '\0';
    else buf[0] = '\0';
    return 0;
}

/* Combine base lock path and AmigaOS relative path using AmigaDOS '/' (parent) and ':' (root) rules.
 * Returns 0 on success, -1 if relative '/' attempts to traverse above volume root.
 */
static int resolve_path(const smb_lock_t *base, const char *rel, char *out, size_t cap)
{
    const char *p = rel ? rel : "";
    const char *colon = strchr(p, ':');

    if (!out || cap == 0) return -1;

    if (colon) {
        out[0] = '\0';
        p = colon + 1;
    } else if (base && base->path[0] != '\0') {
        copy_str(out, cap, base->path);
    } else {
        out[0] = '\0';
    }

    while (*p != '\0') {
        if (*p == '/' || *p == '\\') {
            /* In AmigaDOS, a leading '/' (or consecutive '//') steps to the parent directory */
            if (pop_parent_inplace(out) != 0) {
                return -1;
            }
            p++;
            continue;
        }

        /* Extract next path component */
        const char *start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            p++;
        }
        size_t clen = (size_t)(p - start);
        if (clen > 0) {
            size_t cur = strlen(out);
            size_t need = cur + (cur > 0 ? 1U : 0U) + clen;
            if (need + 1U > cap) return -1;
            if (cur > 0) out[cur++] = '/';
            memcpy(out + cur, start, clen);
            out[cur + clen] = '\0';
        }
        /* Consume a single component separator '/' (a second '/' in a row will pop parent on next loop) */
        if (*p == '/' || *p == '\\') {
            p++;
        }
    }
    return 0;
}

static void fill_fib(struct FileInfoBlock *fib, const smb2_stat_t *st,
                     const char *full_path, const char *vol_name, int mount_ro)
{
    memset(fib, 0, sizeof(*fib));
    const char *name = (st->name[0] != '\0') ? st->name : vol_name;
    size_t nlen = strlen(name);
    if (nlen > 107) nlen = 107;
    fib->fib_FileName[0] = (UBYTE)nlen;
    memcpy(&fib->fib_FileName[1], name, nlen);
    fib->fib_FileName[nlen + 1] = '\0';

    if (st->is_dir) {
        fib->fib_DirEntryType = ST_USERDIR;
        fib->fib_EntryType = ST_USERDIR;
        fib->fib_Size = 0;
        fib->fib_NumBlocks = 0;
    } else {
        fib->fib_DirEntryType = ST_FILE;
        fib->fib_EntryType = ST_FILE;
        fib->fib_Size = (LONG)(st->size > 0x7FFFFFFFULL ? 0x7FFFFFFFL : (LONG)st->size);
        fib->fib_NumBlocks = (LONG)((st->size + 511ULL) / 512ULL);
    }
    fib->fib_DiskKey = path_key(full_path);
    fib->fib_Protection = ((st->attributes & SMB2_FILE_ATTR_READONLY) || mount_ro) ?
                          (FIBF_WRITE | FIBF_DELETE) : 0;
    unix_to_datestamp(st->last_write_unix, &fib->fib_Date);
}

static LONG map_smb_err_to_dos(uint32_t status)
{
    switch (status) {
        case NT_STATUS_OBJECT_NAME_NOT_FOUND:
        case NT_STATUS_OBJECT_PATH_NOT_FOUND: return ERROR_OBJECT_NOT_FOUND;
        case NT_STATUS_OBJECT_NAME_COLLISION: return ERROR_OBJECT_EXISTS;
        case NT_STATUS_ACCESS_DENIED:         return ERROR_WRITE_PROTECTED;
        case NT_STATUS_DIRECTORY_NOT_EMPTY:   return ERROR_DIRECTORY_NOT_EMPTY;
        case NT_STATUS_NOT_A_DIRECTORY:       return ERROR_OBJECT_WRONG_TYPE;
        case NT_STATUS_FILE_IS_A_DIRECTORY:   return ERROR_OBJECT_WRONG_TYPE;
        default:                              return ERROR_OBJECT_NOT_FOUND;
    }
}

static void free_lock_dir_cache(smb_lock_t *lk)
{
    if (lk->dir_entries) {
        FreeVec(lk->dir_entries);
        lk->dir_entries = NULL;
    }
    lk->dir_count = 0;
    lk->dir_cap = 0;
    lk->dir_idx = 0;
}

static smb_lock_t *alloc_lock(handler_state_t *h, const char *path, int is_dir, LONG access)
{
    smb_lock_t *lk = (smb_lock_t *)AllocVec(sizeof(smb_lock_t), MEMF_PUBLIC | MEMF_CLEAR);
    if (!lk) return NULL;
    copy_str(lk->path, sizeof(lk->path), path);
    lk->is_dir = is_dir;
    lk->fl.fl_Access = (access == EXCLUSIVE_LOCK && !is_dir && !h->cfg.read_only) ?
                       EXCLUSIVE_LOCK : SHARED_LOCK;
    lk->fl.fl_Task = h->port;
    lk->fl.fl_Volume = MKBADDR(h->vol_entry);
    lk->fl.fl_Key = path_key(path);

    lk->next = h->locks;
    if (h->locks) h->locks->prev = lk;
    h->locks = lk;
    h->lock_count++;
    return lk;
}

static void free_lock(handler_state_t *h, smb_lock_t *lk)
{
    if (!lk) return;
    if (lk->prev) lk->prev->next = lk->next;
    else h->locks = lk->next;
    if (lk->next) lk->next->prev = lk->prev;
    h->lock_count--;
    free_lock_dir_cache(lk);
    FreeVec(lk);
}

static int dir_collect_cb(const smb2_stat_t *ent, void *ud)
{
    smb_lock_t *lk = (smb_lock_t *)ud;
    if (lk->dir_count >= lk->dir_cap) {
        int new_cap = lk->dir_cap ? lk->dir_cap * 2 : 32;
        smb2_stat_t *nb = (smb2_stat_t *)AllocVec((ULONG)(new_cap * (int)sizeof(smb2_stat_t)),
                                                   MEMF_PUBLIC | MEMF_CLEAR);
        if (!nb) return -1;
        if (lk->dir_entries) {
            memcpy(nb, lk->dir_entries, (size_t)lk->dir_count * sizeof(smb2_stat_t));
            FreeVec(lk->dir_entries);
        }
        lk->dir_entries = nb;
        lk->dir_cap = new_cap;
    }
    lk->dir_entries[lk->dir_count++] = *ent;
    return 0;
}

static void reply_pkt(struct DosPacket *pkt, LONG res1, LONG res2)
{
    struct MsgPort *rp = pkt->dp_Port;
    struct Message *msg = pkt->dp_Link;
    pkt->dp_Res1 = res1;
    pkt->dp_Res2 = res2;
    pkt->dp_Port = (struct MsgPort *)FindTask(NULL) ? &((struct Process *)FindTask(NULL))->pr_MsgPort : NULL;
    msg->mn_Node.ln_Name = (char *)pkt;
    PutMsg(rp, msg);
}

static void fill_info_data(handler_state_t *h, struct InfoData *id)
{
    smb2_fsinfo_t fsi;
    memset(id, 0, sizeof(*id));
    id->id_DiskState = h->cfg.read_only ? ID_WRITE_PROTECTED : ID_VALIDATED;
    id->id_DiskType = ID_DOS_DISK;
    id->id_BytesPerBlock = 512;
    id->id_VolumeNode = MKBADDR(h->vol_entry);

    if (smb2_fs_info(h->smb, &fsi) == 0 && fsi.bytes_per_sector > 0 && fsi.sectors_per_unit > 0) {
        uint64_t bsize = (uint64_t)fsi.bytes_per_sector * (uint64_t)fsi.sectors_per_unit;
        /* Scale block size up if needed to fit in signed 32-bit InfoData fields */
        uint64_t total_b = fsi.total_blocks;
        uint64_t free_b = fsi.avail_blocks;
        while (total_b > 0x3FFFFFFFULL && bsize < 0x10000000ULL) {
            total_b >>= 1;
            free_b >>= 1;
            bsize <<= 1;
        }
        id->id_BytesPerBlock = (LONG)bsize;
        id->id_NumBlocks = (LONG)(total_b ? total_b : 1);
        id->id_NumBlocksUsed = (LONG)(total_b > free_b ? (total_b - free_b) : 0);
    } else {
        id->id_NumBlocks = 1024;
        id->id_NumBlocksUsed = 0;
    }
}

static void handle_packet(handler_state_t *h, struct DosPacket *pkt)
{
    char name[512];
    char path[512];
    char path2[512];

    switch (pkt->dp_Type) {
        case ACTION_IS_FILESYSTEM:
            reply_pkt(pkt, DOSTRUE, 0);
            break;

        case ACTION_CURRENT_VOLUME:
            reply_pkt(pkt, (LONG)MKBADDR(h->vol_entry), 0);
            break;

        case ACTION_LOCATE_OBJECT: {
            smb_lock_t *base = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            bstr_to_cstr((BSTR)pkt->dp_Arg2, name, sizeof(name));
            if (resolve_path(base, name, path, sizeof(path)) != 0) {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }

            smb2_stat_t st;
            if (path[0] == '\0') {
                memset(&st, 0, sizeof(st));
                st.is_dir = 1;
            } else if (smb2_stat(h->smb, path, &st) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }

            smb_lock_t *lk = alloc_lock(h, path, st.is_dir, pkt->dp_Arg3);
            if (!lk) {
                reply_pkt(pkt, DOSFALSE, ERROR_NO_FREE_STORE);
            } else {
                reply_pkt(pkt, (LONG)MKBADDR(&lk->fl), 0);
            }
            break;
        }

        case ACTION_FREE_LOCK: {
            smb_lock_t *lk = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            if (lk) free_lock(h, lk);
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_COPY_DIR: {
            smb_lock_t *src = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            const char *src_path = src ? src->path : "";
            int src_dir = src ? src->is_dir : 1;
            smb_lock_t *lk = alloc_lock(h, src_path, src_dir, SHARED_LOCK);
            reply_pkt(pkt, lk ? (LONG)MKBADDR(&lk->fl) : 0, lk ? 0 : ERROR_NO_FREE_STORE);
            break;
        }

        case ACTION_COPY_DIR_FH: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            if (!fh) {
                reply_pkt(pkt, 0, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            smb_lock_t *lk = alloc_lock(h, fh->path, 0, SHARED_LOCK);
            reply_pkt(pkt, lk ? (LONG)MKBADDR(&lk->fl) : 0, lk ? 0 : ERROR_NO_FREE_STORE);
            break;
        }

        case ACTION_SAME_LOCK: {
            /* IMPORTANT: ACTION_SAME_LOCK returns DOSTRUE (-1) when locks refer to
             * the SAME object and DOSFALSE (0) when they differ! (dos.library SameLock()
             * translates DOSTRUE -> LOCK_SAME and DOSFALSE -> LOCK_SAME_VOLUME.)
             */
            smb_lock_t *l1 = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            smb_lock_t *l2 = (smb_lock_t *)BADDR(pkt->dp_Arg2);
            const char *p1 = l1 ? l1->path : "";
            const char *p2 = l2 ? l2->path : "";
            if (str_ieq(p1, p2)) {
                reply_pkt(pkt, DOSTRUE, 0);
            } else {
                reply_pkt(pkt, DOSFALSE, 0);
            }
            break;
        }

        case ACTION_PARENT: {
            smb_lock_t *lk = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            if (!lk || lk->path[0] == '\0') {
                reply_pkt(pkt, 0, 0);
                break;
            }
            copy_str(path, sizeof(path), lk->path);
            (void)pop_parent_inplace(path);

            smb_lock_t *parent = alloc_lock(h, path, 1, SHARED_LOCK);
            reply_pkt(pkt, parent ? (LONG)MKBADDR(&parent->fl) : 0,
                      parent ? 0 : ERROR_NO_FREE_STORE);
            break;
        }

        case ACTION_PARENT_FH: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            if (!fh) {
                reply_pkt(pkt, 0, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            copy_str(path, sizeof(path), fh->path);
            (void)pop_parent_inplace(path);
            smb_lock_t *parent = alloc_lock(h, path, 1, SHARED_LOCK);
            reply_pkt(pkt, parent ? (LONG)MKBADDR(&parent->fl) : 0,
                      parent ? 0 : ERROR_NO_FREE_STORE);
            break;
        }

        case ACTION_CHANGE_MODE: {
            LONG type = pkt->dp_Arg1;
            LONG new_mode = pkt->dp_Arg3;
            if (type == CHANGE_LOCK) {
                smb_lock_t *lk = (smb_lock_t *)BADDR(pkt->dp_Arg2);
                if (!lk) {
                    reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                    break;
                }
                lk->fl.fl_Access = (new_mode == EXCLUSIVE_LOCK && !lk->is_dir && !h->cfg.read_only) ?
                                   EXCLUSIVE_LOCK : SHARED_LOCK;
                reply_pkt(pkt, DOSTRUE, 0);
            } else if (type == CHANGE_FH) {
                reply_pkt(pkt, DOSTRUE, 0);
            } else {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_WRONG_TYPE);
            }
            break;
        }

        case ACTION_EXAMINE_OBJECT: {
            smb_lock_t *lk = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            struct FileInfoBlock *fib = (struct FileInfoBlock *)BADDR(pkt->dp_Arg2);
            smb2_stat_t st;
            if (!fib) {
                reply_pkt(pkt, DOSFALSE, ERROR_BAD_NUMBER);
                break;
            }
            if (!lk || lk->path[0] == '\0') {
                memset(&st, 0, sizeof(st));
                st.is_dir = 1;
                copy_str(st.name, sizeof(st.name), h->cfg.volume);
                fill_fib(fib, &st, "", h->cfg.volume, h->cfg.read_only);
                fib->fib_DirEntryType = ST_ROOT;
                fib->fib_EntryType = ST_ROOT;
            } else {
                if (smb2_stat(h->smb, lk->path, &st) != 0) {
                    reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                    break;
                }
                fill_fib(fib, &st, lk->path, h->cfg.volume, h->cfg.read_only);
            }
            if (lk) free_lock_dir_cache(lk);
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_EXAMINE_NEXT: {
            smb_lock_t *lk = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            struct FileInfoBlock *fib = (struct FileInfoBlock *)BADDR(pkt->dp_Arg2);
            if (!lk || !fib) {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            if (!lk->dir_entries && lk->dir_idx == 0) {
                if (smb2_query_dir(h->smb, lk->path, dir_collect_cb, lk) != 0) {
                    reply_pkt(pkt, DOSFALSE, ERROR_NO_MORE_ENTRIES);
                    break;
                }
            }
            if (lk->dir_idx >= lk->dir_count) {
                free_lock_dir_cache(lk);
                reply_pkt(pkt, DOSFALSE, ERROR_NO_MORE_ENTRIES);
                break;
            }
            const smb2_stat_t *ent = &lk->dir_entries[lk->dir_idx++];
            char ent_path[770];
            if (lk->path[0] != '\0') {
                snprintf(ent_path, sizeof(ent_path), "%s/%s", lk->path, ent->name);
            } else {
                copy_str(ent_path, sizeof(ent_path), ent->name);
            }
            fill_fib(fib, ent, ent_path, h->cfg.volume, h->cfg.read_only);
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_EXAMINE_FH: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            struct FileInfoBlock *fib = (struct FileInfoBlock *)BADDR(pkt->dp_Arg2);
            smb2_stat_t st;
            if (!fh || !fib) {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            if (smb2_stat(h->smb, fh->path, &st) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            st.size = fh->size;
            fill_fib(fib, &st, fh->path, h->cfg.volume, h->cfg.read_only);
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_FH_FROM_LOCK: {
            struct FileHandle *afh = (struct FileHandle *)BADDR(pkt->dp_Arg1);
            smb_lock_t *lk = (smb_lock_t *)BADDR(pkt->dp_Arg2);
            if (!afh || !lk) {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            if (lk->is_dir || lk->path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_WRONG_TYPE);
                break;
            }
            uint32_t open_flags = SMB2_OPEN_READ | SMB2_OPEN_FILE;
            if (lk->fl.fl_Access == EXCLUSIVE_LOCK && !h->cfg.read_only) {
                open_flags |= SMB2_OPEN_WRITE;
            }
            smb2_fid_t fid;
            smb2_stat_t st;
            if (smb2_open(h->smb, lk->path, open_flags, SMB2_DISP_OPEN, &fid, &st) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            if (st.is_dir) {
                smb2_close(h->smb, &fid);
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_WRONG_TYPE);
                break;
            }
            smb_fh_t *fh = (smb_fh_t *)AllocVec(sizeof(smb_fh_t), MEMF_PUBLIC | MEMF_CLEAR);
            if (!fh) {
                smb2_close(h->smb, &fid);
                reply_pkt(pkt, DOSFALSE, ERROR_NO_FREE_STORE);
                break;
            }
            fh->fid = fid;
            copy_str(fh->path, sizeof(fh->path), lk->path);
            fh->offset = 0;
            fh->size = st.size;
            fh->is_read = 1;
            fh->is_write = (open_flags & SMB2_OPEN_WRITE) ? 1 : 0;

            /* OpenFromLock consumes the supplied FileLock on success */
            free_lock(h, lk);

            afh->fh_Arg1 = (LONG)(uintptr_t)fh;
            afh->fh_Port = (struct MsgPort *)DOSFALSE;
            h->open_files++;
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_FINDINPUT:
        case ACTION_FINDOUTPUT:
        case ACTION_FINDUPDATE: {
            struct FileHandle *afh = (struct FileHandle *)BADDR(pkt->dp_Arg1);
            smb_lock_t *base = (smb_lock_t *)BADDR(pkt->dp_Arg2);
            bstr_to_cstr((BSTR)pkt->dp_Arg3, name, sizeof(name));
            if (resolve_path(base, name, path, sizeof(path)) != 0 || path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }

            uint32_t open_flags = SMB2_OPEN_READ | SMB2_OPEN_FILE;
            uint32_t disp = SMB2_DISP_OPEN;
            if (pkt->dp_Type == ACTION_FINDOUTPUT) {
                open_flags = SMB2_OPEN_READ | SMB2_OPEN_WRITE | SMB2_OPEN_FILE;
                disp = SMB2_DISP_OVERWRITE_IF;
            } else if (pkt->dp_Type == ACTION_FINDUPDATE) {
                open_flags = SMB2_OPEN_READ | SMB2_OPEN_WRITE | SMB2_OPEN_FILE;
                disp = SMB2_DISP_OPEN_IF;
            }

            if ((open_flags & SMB2_OPEN_WRITE) && h->cfg.read_only) {
                reply_pkt(pkt, DOSFALSE, ERROR_WRITE_PROTECTED);
                break;
            }

            smb2_fid_t fid;
            smb2_stat_t st;
            if (smb2_open(h->smb, path, open_flags, disp, &fid, &st) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            if (st.is_dir) {
                smb2_close(h->smb, &fid);
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_WRONG_TYPE);
                break;
            }

            smb_fh_t *fh = (smb_fh_t *)AllocVec(sizeof(smb_fh_t), MEMF_PUBLIC | MEMF_CLEAR);
            if (!fh) {
                smb2_close(h->smb, &fid);
                reply_pkt(pkt, DOSFALSE, ERROR_NO_FREE_STORE);
                break;
            }
            fh->fid = fid;
            copy_str(fh->path, sizeof(fh->path), path);
            fh->offset = 0;
            fh->size = st.size;
            fh->is_read = (open_flags & SMB2_OPEN_READ) ? 1 : 0;
            fh->is_write = (open_flags & SMB2_OPEN_WRITE) ? 1 : 0;

            afh->fh_Arg1 = (LONG)(uintptr_t)fh;
            afh->fh_Port = (struct MsgPort *)DOSFALSE;
            h->open_files++;
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_END: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            if (fh) {
                smb2_close(h->smb, &fh->fid);
                FreeVec(fh);
                if (h->open_files > 0) h->open_files--;
            }
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_READ: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            uint8_t *buf = (uint8_t *)pkt->dp_Arg2;
            LONG len = pkt->dp_Arg3;
            uint32_t got = 0;
            if (!fh || !buf || len < 0) {
                reply_pkt(pkt, -1, ERROR_READ_PROTECTED);
                break;
            }
            if (len == 0) {
                reply_pkt(pkt, 0, 0);
                break;
            }
            if (smb2_read(h->smb, &fh->fid, fh->offset, buf, (uint32_t)len, &got) != 0) {
                reply_pkt(pkt, -1, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            fh->offset += got;
            if (h->stats && got > 0) {
                Forbid();
                h->stats->bytes_read += got;
                Permit();
            }
            reply_pkt(pkt, (LONG)got, 0);
            break;
        }

        case ACTION_WRITE: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            const uint8_t *buf = (const uint8_t *)pkt->dp_Arg2;
            LONG len = pkt->dp_Arg3;
            uint32_t wrote = 0;
            if (!fh || !buf || len < 0) {
                reply_pkt(pkt, -1, ERROR_WRITE_PROTECTED);
                break;
            }
            if (h->cfg.read_only) {
                reply_pkt(pkt, -1, ERROR_WRITE_PROTECTED);
                break;
            }
            if (len == 0) {
                reply_pkt(pkt, 0, 0);
                break;
            }
            if (smb2_write(h->smb, &fh->fid, fh->offset, buf, (uint32_t)len, &wrote) != 0) {
                reply_pkt(pkt, -1, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            fh->offset += wrote;
            if (fh->offset > fh->size) fh->size = fh->offset;
            if (h->stats && wrote > 0) {
                Forbid();
                h->stats->bytes_written += wrote;
                Permit();
            }
            reply_pkt(pkt, (LONG)wrote, 0);
            break;
        }

        case ACTION_SEEK: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            LONG off = pkt->dp_Arg2;
            LONG mode = pkt->dp_Arg3;
            if (!fh) {
                reply_pkt(pkt, -1, ERROR_SEEK_ERROR);
                break;
            }
            int64_t old_pos = (int64_t)fh->offset;
            int64_t new_pos = old_pos;
            if (mode == OFFSET_BEGINNING) new_pos = off;
            else if (mode == OFFSET_CURRENT) new_pos = old_pos + off;
            else if (mode == OFFSET_END) new_pos = (int64_t)fh->size + off;
            if (new_pos < 0) {
                reply_pkt(pkt, -1, ERROR_SEEK_ERROR);
                break;
            }
            fh->offset = (uint64_t)new_pos;
            reply_pkt(pkt, (LONG)old_pos, 0);
            break;
        }

        case ACTION_SET_FILE_SIZE: {
            smb_fh_t *fh = (smb_fh_t *)pkt->dp_Arg1;
            LONG off = pkt->dp_Arg2;
            LONG mode = pkt->dp_Arg3;
            if (!fh || h->cfg.read_only) {
                reply_pkt(pkt, -1, ERROR_WRITE_PROTECTED);
                break;
            }
            int64_t new_size = 0;
            if (mode == OFFSET_BEGINNING) new_size = off;
            else if (mode == OFFSET_CURRENT) new_size = (int64_t)fh->offset + off;
            else if (mode == OFFSET_END) new_size = (int64_t)fh->size + off;
            if (new_size < 0 || smb2_set_size(h->smb, &fh->fid, (uint64_t)new_size) != 0) {
                reply_pkt(pkt, -1, ERROR_SEEK_ERROR);
                break;
            }
            fh->size = (uint64_t)new_size;
            reply_pkt(pkt, (LONG)new_size, 0);
            break;
        }

        case ACTION_FLUSH: {
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_CREATE_DIR: {
            smb_lock_t *base = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            bstr_to_cstr((BSTR)pkt->dp_Arg2, name, sizeof(name));
            if (resolve_path(base, name, path, sizeof(path)) != 0 || path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            if (h->cfg.read_only) {
                reply_pkt(pkt, DOSFALSE, ERROR_WRITE_PROTECTED);
                break;
            }
            if (smb2_mkdir(h->smb, path) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            smb_lock_t *lk = alloc_lock(h, path, 1, SHARED_LOCK);
            reply_pkt(pkt, lk ? (LONG)MKBADDR(&lk->fl) : DOSFALSE,
                      lk ? 0 : ERROR_NO_FREE_STORE);
            break;
        }

        case ACTION_DELETE_OBJECT: {
            smb_lock_t *base = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            bstr_to_cstr((BSTR)pkt->dp_Arg2, name, sizeof(name));
            if (resolve_path(base, name, path, sizeof(path)) != 0 || path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            if (h->cfg.read_only) {
                reply_pkt(pkt, DOSFALSE, ERROR_WRITE_PROTECTED);
                break;
            }
            if (smb2_delete(h->smb, path) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_RENAME_OBJECT: {
            smb_lock_t *base1 = (smb_lock_t *)BADDR(pkt->dp_Arg1);
            bstr_to_cstr((BSTR)pkt->dp_Arg2, name, sizeof(name));
            if (resolve_path(base1, name, path, sizeof(path)) != 0 || path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }

            smb_lock_t *base2 = (smb_lock_t *)BADDR(pkt->dp_Arg3);
            bstr_to_cstr((BSTR)pkt->dp_Arg4, name, sizeof(name));
            if (resolve_path(base2, name, path2, sizeof(path2)) != 0 || path2[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }

            if (h->cfg.read_only) {
                reply_pkt(pkt, DOSFALSE, ERROR_WRITE_PROTECTED);
                break;
            }
            if (smb2_rename(h->smb, path, path2) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_SET_COMMENT: {
            /* Remote SMB shares do not natively store Amiga filenotes; succeed silently
             * so Workbench drag-and-drop and Copy CLONE do not fail on filenotes. */
            if (h->cfg.read_only) {
                reply_pkt(pkt, DOSFALSE, ERROR_WRITE_PROTECTED);
            } else {
                reply_pkt(pkt, DOSTRUE, 0);
            }
            break;
        }

        case ACTION_SET_PROTECT: {
            smb_lock_t *base = (smb_lock_t *)BADDR(pkt->dp_Arg2);
            bstr_to_cstr((BSTR)pkt->dp_Arg3, name, sizeof(name));
            if (resolve_path(base, name, path, sizeof(path)) != 0 || path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            ULONG prot = (ULONG)pkt->dp_Arg4;
            uint32_t attrs = (prot & FIBF_WRITE) ? SMB2_FILE_ATTR_READONLY : SMB2_FILE_ATTR_NORMAL;
            if (smb2_set_basic_info(h->smb, path, 0, attrs) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_SET_DATE: {
            smb_lock_t *base = (smb_lock_t *)BADDR(pkt->dp_Arg2);
            bstr_to_cstr((BSTR)pkt->dp_Arg3, name, sizeof(name));
            if (resolve_path(base, name, path, sizeof(path)) != 0 || path[0] == '\0') {
                reply_pkt(pkt, DOSFALSE, ERROR_OBJECT_NOT_FOUND);
                break;
            }
            struct DateStamp *ds = (struct DateStamp *)pkt->dp_Arg4;
            if (!ds || smb2_set_basic_info(h->smb, path, datestamp_to_unix(ds), 0) != 0) {
                reply_pkt(pkt, DOSFALSE, map_smb_err_to_dos(h->smb->last_status));
                break;
            }
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_INFO: {
            struct InfoData *id = (struct InfoData *)BADDR(pkt->dp_Arg2);
            if (!id) { reply_pkt(pkt, DOSFALSE, ERROR_BAD_NUMBER); break; }
            fill_info_data(h, id);
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_DISK_INFO: {
            struct InfoData *id = (struct InfoData *)BADDR(pkt->dp_Arg1);
            if (!id) { reply_pkt(pkt, DOSFALSE, ERROR_BAD_NUMBER); break; }
            fill_info_data(h, id);
            reply_pkt(pkt, DOSTRUE, 0);
            break;
        }

        case ACTION_DIE:
            h->running = 0;
            reply_pkt(pkt, DOSTRUE, 0);
            break;

        default:
            reply_pkt(pkt, DOSFALSE, ERROR_ACTION_NOT_KNOWN);
            break;
    }
}

static void smb_handler_proc(void)
{
    handler_startup_t *st;
    struct MsgPort *reply;
    handler_state_t *h;

    Forbid();
    st = g_startup_msg;
    reply = g_startup_reply_port;
    g_startup_msg = NULL;
    g_startup_reply_port = NULL;
    Permit();

    if (!st || !reply) return;

    h = (handler_state_t *)AllocVec(sizeof(handler_state_t), MEMF_PUBLIC | MEMF_CLEAR);
    if (!h) {
        st->ok = 0;
        copy_str(st->error, sizeof(st->error), "Out of memory");
        PutMsg(reply, &st->msg);
        return;
    }

    h->cfg = st->cfg;
    h->stats = st->stats;
    h->proc = (struct Process *)FindTask(NULL);
    h->port = &h->proc->pr_MsgPort;
    h->running = 1;

    h->net = net_open();
    h->smb = (smb2_client_t *)AllocVec(sizeof(smb2_client_t), MEMF_PUBLIC | MEMF_CLEAR);
    if (!h->net || !h->smb) {
        st->ok = 0;
        copy_str(st->error, sizeof(st->error), "Out of memory for SMB client");
        if (h->smb) FreeVec(h->smb);
        if (h->net) net_close_ctx(h->net);
        FreeVec(h);
        PutMsg(reply, &st->msg);
        return;
    }

    smb2_init(h->smb, h->net);
    if (smb2_connect(h->smb, h->cfg.server, h->cfg.port, h->cfg.share,
                     h->cfg.domain, h->cfg.username, h->cfg.password,
                     h->cfg.guest, h->cfg.read_only) != 0) {
        st->ok = 0;
        copy_str(st->error, sizeof(st->error), smb2_last_error(h->smb));
        FreeVec(h->smb);
        net_close_ctx(h->net);
        FreeVec(h);
        PutMsg(reply, &st->msg);
        return;
    }

    /* Register DLT_DEVICE and DLT_VOLUME in AmigaDOS DosList */
    struct DosList *dl_dev = MakeDosEntry((CONST_STRPTR)h->cfg.device, DLT_DEVICE);
    struct DosList *dl_vol = MakeDosEntry((CONST_STRPTR)h->cfg.volume, DLT_VOLUME);
    if (!dl_dev || !dl_vol) {
        if (dl_dev) FreeDosEntry(dl_dev);
        if (dl_vol) FreeDosEntry(dl_vol);
        smb2_disconnect(h->smb);
        FreeVec(h->smb);
        net_close_ctx(h->net);
        FreeVec(h);
        st->ok = 0;
        copy_str(st->error, sizeof(st->error), "MakeDosEntry failed");
        PutMsg(reply, &st->msg);
        return;
    }

    dl_dev->dol_Task = h->port;
    dl_vol->dol_Task = h->port;
    dl_vol->dol_misc.dol_volume.dol_DiskType = ID_DOS_DISK;
    DateStamp(&dl_vol->dol_misc.dol_volume.dol_VolumeDate);

    LockDosList(LDF_WRITE | LDF_DEVICES | LDF_VOLUMES);
    LONG added_dev = AddDosEntry(dl_dev);
    LONG added_vol = added_dev ? AddDosEntry(dl_vol) : DOSFALSE;
    if (!added_dev || !added_vol) {
        if (added_dev) RemDosEntry(dl_dev);
        UnLockDosList(LDF_WRITE | LDF_DEVICES | LDF_VOLUMES);
        FreeDosEntry(dl_dev);
        FreeDosEntry(dl_vol);
        smb2_disconnect(h->smb);
        FreeVec(h->smb);
        net_close_ctx(h->net);
        if (h->stats) FreeVec(h->stats);
        FreeVec(h);
        st->ok = 0;
        copy_str(st->error, sizeof(st->error), "Device/Volume name conflict in DosList");
        PutMsg(reply, &st->msg);
        return;
    }
    UnLockDosList(LDF_WRITE | LDF_DEVICES | LDF_VOLUMES);

    h->dev_entry = dl_dev;
    h->vol_entry = dl_vol;

    st->ok = 1;
    st->handler_port = h->port;
    copy_str(st->dialect, sizeof(st->dialect), smb2_dialect_name(h->smb->dialect));
    st->error[0] = '\0';
    PutMsg(reply, &st->msg);

    /* Main DosPacket dispatch loop */
    while (h->running) {
        WaitPort(h->port);
        struct Message *msg;
        while ((msg = GetMsg(h->port)) != NULL) {
            struct DosPacket *pkt = (struct DosPacket *)msg->mn_Node.ln_Name;
            if (pkt) {
                handle_packet(h, pkt);
                if (h->stats) {
                    Forbid();
                    h->stats->ops_count++;
                    h->stats->open_files = h->open_files;
                    h->stats->active_locks = h->lock_count;
                    Permit();
                }
            }
        }
    }

    /* Unregister from DosList */
    LockDosList(LDF_WRITE | LDF_DEVICES | LDF_VOLUMES);
    RemDosEntry(h->dev_entry);
    RemDosEntry(h->vol_entry);
    UnLockDosList(LDF_WRITE | LDF_DEVICES | LDF_VOLUMES);
    FreeDosEntry(h->dev_entry);
    FreeDosEntry(h->vol_entry);

    while (h->locks) {
        free_lock(h, h->locks);
    }
    smb2_disconnect(h->smb);
    FreeVec(h->smb);
    net_close_ctx(h->net);
    if (h->stats) FreeVec(h->stats);
    FreeVec(h);
}

void mount_mgr_init(mount_manager_t *mgr)
{
    memset(mgr, 0, sizeof(*mgr));
}

int mount_mgr_find(const mount_manager_t *mgr, const char *device)
{
    int i;
    if (!mgr || !device) return -1;
    for (i = 0; i < AMISMB_MAX_SHARES; i++) {
        if (mgr->entries[i].active && str_ieq(mgr->entries[i].device, device)) {
            return i;
        }
    }
    return -1;
}

int mount_mgr_count(const mount_manager_t *mgr)
{
    int i, n = 0;
    if (!mgr) return 0;
    for (i = 0; i < AMISMB_MAX_SHARES; i++) {
        if (mgr->entries[i].active) n++;
    }
    return n;
}

void mount_mgr_get_stats(const mount_entry_t *entry, mount_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!entry || !entry->active || !entry->stats) return;
    Forbid();
    *out = *entry->stats;
    Permit();
}

int mount_start(mount_manager_t *mgr, const smb_share_cfg_t *cfg,
                char *err_buf, int err_cap)
{
    int slot = -1, i;
    if (mount_mgr_find(mgr, cfg->device) >= 0) {
        copy_str(err_buf, (size_t)err_cap, "Device already mounted");
        return -1;
    }
    for (i = 0; i < AMISMB_MAX_SHARES; i++) {
        if (!mgr->entries[i].active) { slot = i; break; }
    }
    if (slot < 0) {
        copy_str(err_buf, (size_t)err_cap, "Too many mounted shares");
        return -1;
    }

    struct MsgPort *reply = CreateMsgPort();
    handler_startup_t *st = (handler_startup_t *)AllocVec(sizeof(handler_startup_t),
                                                          MEMF_PUBLIC | MEMF_CLEAR);
    mount_stats_t *stats = (mount_stats_t *)AllocVec(sizeof(mount_stats_t),
                                                     MEMF_PUBLIC | MEMF_CLEAR);
    if (!reply || !st || !stats) {
        if (stats) FreeVec(stats);
        if (reply) DeleteMsgPort(reply);
        if (st) FreeVec(st);
        copy_str(err_buf, (size_t)err_cap, "Out of memory");
        return -1;
    }

    st->msg.mn_Length = sizeof(handler_startup_t);
    st->msg.mn_ReplyPort = reply;
    st->cfg = *cfg;
    st->stats = stats;

    Forbid();
    g_startup_msg = st;
    g_startup_reply_port = reply;
    struct Process *proc = CreateNewProcTags(
        NP_Entry, (ULONG)smb_handler_proc,
        NP_Name, (ULONG)cfg->device,
        NP_StackSize, 32768UL,
        NP_Priority, 5L,
        TAG_DONE);
    if (!proc) {
        g_startup_msg = NULL;
        g_startup_reply_port = NULL;
    }
    Permit();

    if (!proc) {
        FreeVec(stats);
        FreeVec(st);
        DeleteMsgPort(reply);
        copy_str(err_buf, (size_t)err_cap, "CreateNewProc failed");
        return -1;
    }

    WaitPort(reply);
    (void)GetMsg(reply);

    int ok = st->ok;
    if (ok) {
        mount_entry_t *e = &mgr->entries[slot];
        e->active = 1;
        copy_str(e->device, sizeof(e->device), cfg->device);
        copy_str(e->volume, sizeof(e->volume), cfg->volume);
        copy_str(e->server, sizeof(e->server), cfg->server);
        e->port = cfg->port ? cfg->port : 445;
        copy_str(e->share, sizeof(e->share), cfg->share);
        e->read_only = cfg->read_only ? 1 : 0;
        copy_str(e->dialect, sizeof(e->dialect), st->dialect);
        snprintf(e->status, sizeof(e->status), "Mounted (%s)", st->dialect);
        e->mounted_unix = net_unix_time();
        e->handler_port = st->handler_port;
        e->stats = stats;
    } else {
        FreeVec(stats);
        copy_str(err_buf, (size_t)err_cap, st->error);
    }

    FreeVec(st);
    DeleteMsgPort(reply);
    return ok ? 0 : -1;
}

int mount_stop(mount_manager_t *mgr, const char *device,
               char *err_buf, int err_cap)
{
    int idx = mount_mgr_find(mgr, device);
    if (idx < 0) {
        copy_str(err_buf, (size_t)err_cap, "Device not mounted");
        return -1;
    }
    mount_entry_t *e = &mgr->entries[idx];
    e->stats = NULL; /* Handler process frees stats on exit */
    LONG rc = DoPkt(e->handler_port, ACTION_DIE, 0, 0, 0, 0, 0);
    if (rc == DOSTRUE) {
        Delay(5);
        memset(e, 0, sizeof(*e));
        return 0;
    }
    copy_str(err_buf, (size_t)err_cap, "Unmount failed");
    return -1;
}

void mount_stop_all(mount_manager_t *mgr)
{
    int i;
    char err[64];
    for (i = 0; i < AMISMB_MAX_SHARES; i++) {
        if (mgr->entries[i].active) {
            (void)mount_stop(mgr, mgr->entries[i].device, err, sizeof(err));
        }
    }
}

int smb_test_connection(const smb_share_cfg_t *cfg, char *msg_buf, int msg_cap)
{
    net_ctx_t *net = net_open();
    smb2_client_t *smb = (smb2_client_t *)AllocVec(sizeof(smb2_client_t), MEMF_PUBLIC | MEMF_CLEAR);
    if (!net || !smb) {
        if (smb) FreeVec(smb);
        if (net) net_close_ctx(net);
        copy_str(msg_buf, (size_t)msg_cap, "Out of memory");
        return -1;
    }
    smb2_init(smb, net);
    if (smb2_connect(smb, cfg->server, cfg->port, cfg->share,
                     cfg->domain, cfg->username, cfg->password,
                     cfg->guest, cfg->read_only) != 0) {
        copy_str(msg_buf, (size_t)msg_cap, smb2_last_error(smb));
        FreeVec(smb);
        net_close_ctx(net);
        return -1;
    }
    snprintf(msg_buf, (size_t)msg_cap, "OK: Connected via %s to \\\\%s\\%s",
             smb2_dialect_name(smb->dialect), cfg->server, cfg->share);
    smb2_disconnect(smb);
    FreeVec(smb);
    net_close_ctx(net);
    return 0;
}

typedef struct {
    char (*names)[128];
    int count;
} browse_collect_t;

static int browse_share_cb(const smb2_share_info_t *sh, void *ud)
{
    browse_collect_t *bc = (browse_collect_t *)ud;
    uint32_t base_type = sh->type & 0x0FFFFFFFU;
    int special = (sh->type & SMB2_SHARE_SPECIAL) ? 1 : 0;
    if (base_type == SMB2_SHARE_DISK && !special && bc->count < AMISMB_MAX_BROWSE_SHARES) {
        copy_str(bc->names[bc->count], 128, sh->name);
        bc->count++;
    }
    return 0;
}

int smb_browse_shares(const smb_share_cfg_t *cfg,
                      char names[AMISMB_MAX_BROWSE_SHARES][128],
                      char *err_buf, int err_cap)
{
    net_ctx_t *net = net_open();
    smb2_client_t *smb = (smb2_client_t *)AllocVec(sizeof(smb2_client_t), MEMF_PUBLIC | MEMF_CLEAR);
    browse_collect_t bc;

    if (!net || !smb) {
        if (smb) FreeVec(smb);
        if (net) net_close_ctx(net);
        copy_str(err_buf, (size_t)err_cap, "Out of memory");
        return -1;
    }

    bc.names = names;
    bc.count = 0;
    smb2_init(smb, net);
    if (smb2_enum_shares(smb, cfg->server, cfg->port,
                         cfg->domain, cfg->username, cfg->password,
                         cfg->guest, browse_share_cb, &bc) != 0) {
        copy_str(err_buf, (size_t)err_cap, smb2_last_error(smb));
        FreeVec(smb);
        net_close_ctx(net);
        return -1;
    }
    FreeVec(smb);
    net_close_ctx(net);
    return bc.count;
}

#endif /* AMIGA */
