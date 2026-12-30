#ifdef AMIGA

#include "gui.h"
#include "config.h"
#include "handler.h"
#include "net.h"

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/intuition.h>
#include <proto/gadtools.h>
#include <proto/graphics.h>
#include <proto/commodities.h>
#include <exec/lists.h>
#include <exec/nodes.h>
#include <exec/memory.h>
#include <intuition/intuition.h>
#include <intuition/gadgetclass.h>
#include <libraries/gadtools.h>
#include <libraries/commodities.h>

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Gadget IDs */
enum {
    GID_LIST = 1,
    GID_BTN_NEW,
    GID_BTN_DEL,
    GID_BTN_SAVE,
    GID_STR_DEV,
    GID_STR_VOL,
    GID_STR_SERVER,
    GID_INT_PORT,
    GID_STR_SHARE,
    GID_BTN_BROWSE,
    GID_STR_DOMAIN,
    GID_STR_USER,
    GID_STR_PASS,
    GID_CHK_GUEST,
    GID_CHK_RO,
    GID_CHK_AUTO,
    GID_STR_HOTKEY,
    GID_BTN_HIDE,
    GID_BTN_TEST,
    GID_BTN_MOUNT,
    GID_BTN_UNMOUNT,
    GID_STATUS,
    GID_BTN_MINIMIZE,
    /* Minimized stats mode gadgets */
    GID_MIN_SUMMARY,
    GID_MIN_HIDE,
    GID_MIN_EXPAND,
    GID_MIN_LIST,
    GID_MIN_DETAIL
};

#define EVT_HOTKEY 1L
#define AMISMB_VERSION_STR "1.3"
#define AMISMB_CTRL_PORT_NAME "AmiSMB.ctrl"

typedef struct {
    struct Message msg;
    LONG cmd;
} amismb_ipc_msg_t;

enum {
    MID_ABOUT = 1,
    MID_HIDE,
    MID_QUIT
};

static struct NewMenu g_newmenu[] = {
    { NM_TITLE, (STRPTR)"Project",  NULL,        0, 0, NULL },
    { NM_ITEM,  (STRPTR)"About...", (STRPTR)"?", 0, 0, (APTR)MID_ABOUT },
    { NM_ITEM,  NM_BARLABEL,        NULL,        0, 0, NULL },
    { NM_ITEM,  (STRPTR)"Hide",     (STRPTR)"H", 0, 0, (APTR)MID_HIDE },
    { NM_ITEM,  (STRPTR)"Quit",     (STRPTR)"Q", 0, 0, (APTR)MID_QUIT },
    { NM_END,   NULL,               NULL,        0, 0, NULL }
};

extern struct Library *CxBase;
static struct MsgPort *g_cx_port = NULL;
static struct MsgPort *g_ctrl_port = NULL;
static CxObj *g_cx_broker = NULL;
static CxObj *g_cx_filter = NULL;

typedef struct {
    struct Node node;
    char label[80];
} share_node_t;

typedef struct {
    smb_config_t *cfg;
    mount_manager_t *mgr;
    const char *cfg_path;

    struct Screen *scr;
    APTR vi;
    struct Window *win;
    struct Menu *menu;
    struct Gadget *glist;
    WORD win_left;
    WORD win_top;
    int minimized;

    /* Full mode gadgets */
    struct Gadget *g_list;
    struct Gadget *g_dev;
    struct Gadget *g_vol;
    struct Gadget *g_server;
    struct Gadget *g_port;
    struct Gadget *g_share;
    struct Gadget *g_browse;
    struct Gadget *g_domain;
    struct Gadget *g_user;
    struct Gadget *g_pass;
    struct Gadget *g_guest;
    struct Gadget *g_ro;
    struct Gadget *g_auto;
    struct Gadget *g_hotkey;
    struct Gadget *g_hide;
    struct Gadget *g_mount;
    struct Gadget *g_unmount;
    struct Gadget *g_status;

    /* Minimized stats mode gadgets & state */
    struct Gadget *g_min_summary;
    struct Gadget *g_min_list;
    struct Gadget *g_min_detail;
    struct List min_lv_list;
    share_node_t min_lv_nodes[AMISMB_MAX_SHARES];
    int min_slot_map[AMISMB_MAX_SHARES];
    int min_count;
    int min_selected;
    int tick_counter;
    char min_summary_text[96];
    char min_detail_text[128];
    char prev_summary_text[96];
    char prev_detail_text[128];
    char prev_row_labels[AMISMB_MAX_SHARES][80];
    int prev_min_count;

    struct List lv_list;
    share_node_t lv_nodes[AMISMB_MAX_SHARES];
    int selected;
    char status_text[160];
} gui_ctx_t;

static struct TextAttr g_topaz8 = { (STRPTR)"topaz.font", 8, FS_NORMAL, FPF_ROMFONT };

static int cx_set_hotkey_filter(const char *hk)
{
    const char *key = (hk && hk[0]) ? hk : AMISMB_DEFAULT_HOTKEY;
    if (!CxBase || !g_cx_broker || !g_cx_port) return -1;

    if (!g_cx_filter) {
        CxObj *flt = CxFilter((STRPTR)key);
        if (!flt) return -1;
        CxObj *snd = CxSender(g_cx_port, EVT_HOTKEY);
        CxObj *trn = CxTranslate(NULL);
        if (!snd || !trn) {
            DeleteCxObjAll(flt);
            if (snd) DeleteCxObjAll(snd);
            if (trn) DeleteCxObjAll(trn);
            return -1;
        }
        AttachCxObj(flt, snd);
        AttachCxObj(flt, trn);
        if (CxObjError(flt) != 0) {
            DeleteCxObjAll(flt);
            return -1;
        }
        AttachCxObj(g_cx_broker, flt);
        g_cx_filter = flt;
        return 0;
    }

    ClearCxObjError(g_cx_filter);
    SetFilter(g_cx_filter, (CONST_STRPTR)key);
    return (CxObjError(g_cx_filter) == 0) ? 0 : -1;
}

int gui_send_ipc(int cmd)
{
    struct MsgPort *reply = CreateMsgPort();
    struct MsgPort *target;
    amismb_ipc_msg_t m;

    if (!reply) return -1;
    memset(&m, 0, sizeof(m));
    m.msg.mn_Length = sizeof(m);
    m.msg.mn_ReplyPort = reply;
    m.cmd = (LONG)cmd;

    Forbid();
    target = FindPort((CONST_STRPTR)AMISMB_CTRL_PORT_NAME);
    if (target) {
        PutMsg(target, &m.msg);
    }
    Permit();

    if (!target) {
        DeleteMsgPort(reply);
        return -1;
    }

    WaitPort(reply);
    (void)GetMsg(reply);
    DeleteMsgPort(reply);
    return 0;
}

int gui_cx_init(const char *hotkey, int *is_duplicate)
{
    struct NewBroker nb;
    LONG err = 0;

    if (is_duplicate) *is_duplicate = 0;

    /* Check our named IPC port first to avoid duplicate instances even if CxBase is absent */
    Forbid();
    if (FindPort((CONST_STRPTR)AMISMB_CTRL_PORT_NAME) != NULL) {
        Permit();
        (void)gui_send_ipc(AMISMB_IPC_SHOW);
        if (is_duplicate) *is_duplicate = 1;
        return -1;
    }
    Permit();

    g_ctrl_port = CreateMsgPort();
    if (g_ctrl_port) {
        g_ctrl_port->mp_Node.ln_Name = (char *)AMISMB_CTRL_PORT_NAME;
        g_ctrl_port->mp_Node.ln_Pri = 0;
        AddPort(g_ctrl_port);
    }

    if (!CxBase) return -1;

    g_cx_port = CreateMsgPort();
    if (!g_cx_port) return -1;

    memset(&nb, 0, sizeof(nb));
    nb.nb_Version = NB_VERSION;
    nb.nb_Name = (STRPTR)"AmiSMB";
    nb.nb_Title = (STRPTR)"AmiSMB " AMISMB_VERSION_STR;
    nb.nb_Descr = (STRPTR)"SMB 2/3 Share Mounter";
    nb.nb_Unique = NBU_UNIQUE | NBU_NOTIFY;
    nb.nb_Flags = COF_SHOW_HIDE;
    nb.nb_Pri = 0;
    nb.nb_Port = g_cx_port;

    g_cx_broker = CxBroker(&nb, &err);
    if (!g_cx_broker) {
        DeleteMsgPort(g_cx_port);
        g_cx_port = NULL;
        if (g_ctrl_port) {
            RemPort(g_ctrl_port);
            DeleteMsgPort(g_ctrl_port);
            g_ctrl_port = NULL;
        }
        if (err == CBERR_DUP && is_duplicate) {
            *is_duplicate = 1;
        }
        return -1;
    }

    if (cx_set_hotkey_filter(hotkey) != 0) {
        /* Fallback to default hotkey if user config had invalid syntax */
        (void)cx_set_hotkey_filter(AMISMB_DEFAULT_HOTKEY);
    }
    ActivateCxObj(g_cx_broker, 1L);
    return 0;
}

void gui_cx_cleanup(void)
{
    if (g_ctrl_port) {
        RemPort(g_ctrl_port);
        struct Message *cm;
        while ((cm = GetMsg(g_ctrl_port)) != NULL) {
            ReplyMsg(cm);
        }
        DeleteMsgPort(g_ctrl_port);
        g_ctrl_port = NULL;
    }
    if (CxBase && g_cx_broker) {
        DeleteCxObjAll(g_cx_broker);
        g_cx_broker = NULL;
        g_cx_filter = NULL;
    }
    if (g_cx_port) {
        struct Message *m;
        while ((m = GetMsg(g_cx_port)) != NULL) {
            ReplyMsg(m);
        }
        DeleteMsgPort(g_cx_port);
        g_cx_port = NULL;
    }
}

static void set_status(gui_ctx_t *g, const char *msg)
{
    size_t n = strlen(msg);
    if (n >= sizeof(g->status_text)) n = sizeof(g->status_text) - 1;
    memcpy(g->status_text, msg, n);
    g->status_text[n] = '\0';
    if (g->win && g->g_status) {
        GT_SetGadgetAttrs(g->g_status, g->win, NULL,
                          GTTX_Text, (ULONG)g->status_text,
                          TAG_DONE);
    }
}

static void amiga_new_list(struct List *l)
{
    l->lh_Head = (struct Node *)&l->lh_Tail;
    l->lh_Tail = NULL;
    l->lh_TailPred = (struct Node *)&l->lh_Head;
}

static void rebuild_list_labels(gui_ctx_t *g)
{
    int i;
    if (g->win && g->g_list) {
        GT_SetGadgetAttrs(g->g_list, g->win, NULL,
                          GTLV_Labels, (ULONG)~0,
                          TAG_DONE);
    }

    amiga_new_list(&g->lv_list);
    for (i = 0; i < g->cfg->count; i++) {
        const smb_share_cfg_t *s = &g->cfg->shares[i];
        int mounted = (mount_mgr_find(g->mgr, s->device) >= 0);
        snprintf(g->lv_nodes[i].label, sizeof(g->lv_nodes[i].label),
                 "%c %s: \\\\%s\\%s",
                 mounted ? '*' : ' ',
                 s->device, s->server, s->share);
        g->lv_nodes[i].node.ln_Name = g->lv_nodes[i].label;
        AddTail(&g->lv_list, &g->lv_nodes[i].node);
    }

    if (g->selected >= g->cfg->count) g->selected = g->cfg->count - 1;
    if (g->selected < 0 && g->cfg->count > 0) g->selected = 0;

    if (g->win && g->g_list) {
        GT_SetGadgetAttrs(g->g_list, g->win, NULL,
                          GTLV_Labels, (ULONG)&g->lv_list,
                          GTLV_Selected, (ULONG)(g->selected >= 0 ? g->selected : ~0),
                          TAG_DONE);
    }
}

static void load_fields_from_selected(gui_ctx_t *g)
{
    if (!g->win) return;
    int has = (g->selected >= 0 && g->selected < g->cfg->count);
    const smb_share_cfg_t *s = has ? &g->cfg->shares[g->selected] : NULL;
    int mounted = (has && mount_mgr_find(g->mgr, s->device) >= 0);

    GT_SetGadgetAttrs(g->g_dev, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->device : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_vol, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->volume : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_server, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->server : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_port, g->win, NULL,
                      GTIN_Number, (ULONG)(s ? s->port : 445),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_share, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->share : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_browse, g->win, NULL,
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_domain, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->domain : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_user, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->username : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_pass, g->win, NULL,
                      GTST_String, (ULONG)(s ? s->password : ""),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_guest, g->win, NULL,
                      GTCB_Checked, (ULONG)(s ? s->guest : 0),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_ro, g->win, NULL,
                      GTCB_Checked, (ULONG)(s ? s->read_only : 0),
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_auto, g->win, NULL,
                      GTCB_Checked, (ULONG)(s ? s->auto_mount : 0),
                      GA_Disabled, (ULONG)(!has), TAG_DONE);
    GT_SetGadgetAttrs(g->g_hotkey, g->win, NULL,
                      GTST_String, (ULONG)g->cfg->hotkey,
                      GA_Disabled, (ULONG)(g_cx_broker == NULL), TAG_DONE);
    GT_SetGadgetAttrs(g->g_hide, g->win, NULL,
                      GA_Disabled, (ULONG)(g_cx_broker == NULL), TAG_DONE);
    GT_SetGadgetAttrs(g->g_mount, g->win, NULL,
                      GA_Disabled, (ULONG)(!has || mounted), TAG_DONE);
    GT_SetGadgetAttrs(g->g_unmount, g->win, NULL,
                      GA_Disabled, (ULONG)(!has || !mounted), TAG_DONE);
}

static void save_global_fields(gui_ctx_t *g)
{
    if (!g->win) return;
    if (g->g_hotkey) {
        struct StringInfo *si = (struct StringInfo *)g->g_hotkey->SpecialInfo;
        const char *buf = (const char *)si->Buffer;
        if (buf && buf[0] != '\0') {
            strncpy(g->cfg->hotkey, buf, sizeof(g->cfg->hotkey) - 1);
            g->cfg->hotkey[sizeof(g->cfg->hotkey) - 1] = '\0';
        }
    }
}

static void save_fields_to_selected(gui_ctx_t *g)
{
    save_global_fields(g);
    if (g->selected < 0 || g->selected >= g->cfg->count) return;
    smb_share_cfg_t *s = &g->cfg->shares[g->selected];
    if (mount_mgr_find(g->mgr, s->device) >= 0) return;

    struct StringInfo *si;
    si = (struct StringInfo *)g->g_dev->SpecialInfo;
    strncpy(s->device, (const char *)si->Buffer, sizeof(s->device) - 1);
    s->device[sizeof(s->device) - 1] = '\0';

    si = (struct StringInfo *)g->g_vol->SpecialInfo;
    strncpy(s->volume, (const char *)si->Buffer, sizeof(s->volume) - 1);
    s->volume[sizeof(s->volume) - 1] = '\0';

    si = (struct StringInfo *)g->g_server->SpecialInfo;
    strncpy(s->server, (const char *)si->Buffer, sizeof(s->server) - 1);
    s->server[sizeof(s->server) - 1] = '\0';

    si = (struct StringInfo *)g->g_port->SpecialInfo;
    int p = (int)si->LongInt;
    s->port = (p > 0 && p < 65536) ? (uint16_t)p : 445;

    si = (struct StringInfo *)g->g_share->SpecialInfo;
    strncpy(s->share, (const char *)si->Buffer, sizeof(s->share) - 1);
    s->share[sizeof(s->share) - 1] = '\0';

    si = (struct StringInfo *)g->g_domain->SpecialInfo;
    strncpy(s->domain, (const char *)si->Buffer, sizeof(s->domain) - 1);
    s->domain[sizeof(s->domain) - 1] = '\0';

    si = (struct StringInfo *)g->g_user->SpecialInfo;
    strncpy(s->username, (const char *)si->Buffer, sizeof(s->username) - 1);
    s->username[sizeof(s->username) - 1] = '\0';

    si = (struct StringInfo *)g->g_pass->SpecialInfo;
    strncpy(s->password, (const char *)si->Buffer, sizeof(s->password) - 1);
    s->password[sizeof(s->password) - 1] = '\0';

    s->guest = (g->g_guest->Flags & GFLG_SELECTED) ? 1 : 0;
    s->read_only = (g->g_ro->Flags & GFLG_SELECTED) ? 1 : 0;
    s->auto_mount = (g->g_auto->Flags & GFLG_SELECTED) ? 1 : 0;
}

static struct Gadget *create_gadgets(gui_ctx_t *g)
{
    struct Gadget *gad = CreateContext(&g->glist);
    struct NewGadget ng;
    WORD top = (WORD)(g->scr->WBorTop + g->scr->Font->ta_YSize + 1 + 8);
    WORD left = (WORD)(g->scr->WBorLeft + 10);
    WORD lx = left;
    WORD lw = 212;
    WORD rx = (WORD)(lx + lw + 18 + 64);
    WORD rw = 248;

    if (!gad) return NULL;

    /* Left: Share list */
    memset(&ng, 0, sizeof(ng));
    ng.ng_TextAttr = &g_topaz8;
    ng.ng_VisualInfo = g->vi;
    ng.ng_LeftEdge = lx;
    ng.ng_TopEdge = (WORD)(top + 12);
    ng.ng_Width = lw;
    ng.ng_Height = 156;
    ng.ng_GadgetText = (STRPTR)"SMB 2/3 Shares (* = mounted)";
    ng.ng_Flags = PLACETEXT_ABOVE;
    ng.ng_GadgetID = GID_LIST;
    g->g_list = gad = CreateGadget(LISTVIEW_KIND, gad, &ng,
                                   GTLV_Labels, (ULONG)&g->lv_list,
                                   GTLV_ShowSelected, 0,
                                   TAG_DONE);

    /* Left buttons: New / Delete / Save */
    ng.ng_TopEdge = (WORD)(top + 174);
    ng.ng_Height = 16;
    ng.ng_Width = 68;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_LeftEdge = lx;
    ng.ng_GadgetText = (STRPTR)"New";
    ng.ng_GadgetID = GID_BTN_NEW;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(lx + 72);
    ng.ng_GadgetText = (STRPTR)"Delete";
    ng.ng_GadgetID = GID_BTN_DEL;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(lx + 144);
    ng.ng_GadgetText = (STRPTR)"Save";
    ng.ng_GadgetID = GID_BTN_SAVE;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    /* Right column: Share fields */
    WORD y = (WORD)(top + 12);
    WORD row_h = 18;

    ng.ng_Flags = PLACETEXT_LEFT;
    ng.ng_TopEdge = y;
    ng.ng_LeftEdge = rx;
    ng.ng_Width = 82;
    ng.ng_Height = 14;
    ng.ng_GadgetText = (STRPTR)"Device";
    ng.ng_GadgetID = GID_STR_DEV;
    g->g_dev = gad = CreateGadget(STRING_KIND, gad, &ng,
                                  GTST_MaxChars, 31, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 142);
    ng.ng_Width = 106;
    ng.ng_GadgetText = (STRPTR)"Volume";
    ng.ng_GadgetID = GID_STR_VOL;
    g->g_vol = gad = CreateGadget(STRING_KIND, gad, &ng,
                                  GTST_MaxChars, 31, TAG_DONE);

    y += row_h;
    ng.ng_TopEdge = y;
    ng.ng_LeftEdge = rx;
    ng.ng_Width = 160;
    ng.ng_GadgetText = (STRPTR)"Server";
    ng.ng_GadgetID = GID_STR_SERVER;
    g->g_server = gad = CreateGadget(STRING_KIND, gad, &ng,
                                     GTST_MaxChars, 127, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 202);
    ng.ng_Width = 46;
    ng.ng_GadgetText = (STRPTR)"Port";
    ng.ng_GadgetID = GID_INT_PORT;
    g->g_port = gad = CreateGadget(INTEGER_KIND, gad, &ng,
                                   GTIN_Number, 445,
                                   GTIN_MaxChars, 5, TAG_DONE);

    y += row_h;
    ng.ng_TopEdge = y;
    ng.ng_LeftEdge = rx;
    ng.ng_Width = 184;
    ng.ng_GadgetText = (STRPTR)"Share";
    ng.ng_GadgetID = GID_STR_SHARE;
    g->g_share = gad = CreateGadget(STRING_KIND, gad, &ng,
                                    GTST_MaxChars, 127, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 188);
    ng.ng_Width = 60;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_GadgetText = (STRPTR)"Browse";
    ng.ng_GadgetID = GID_BTN_BROWSE;
    g->g_browse = gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    y += row_h;
    ng.ng_Flags = PLACETEXT_LEFT;
    ng.ng_LeftEdge = rx;
    ng.ng_Width = rw;
    ng.ng_TopEdge = y;
    ng.ng_GadgetText = (STRPTR)"Domain";
    ng.ng_GadgetID = GID_STR_DOMAIN;
    g->g_domain = gad = CreateGadget(STRING_KIND, gad, &ng,
                                     GTST_MaxChars, 127, TAG_DONE);

    y += row_h;
    ng.ng_TopEdge = y;
    ng.ng_GadgetText = (STRPTR)"User";
    ng.ng_GadgetID = GID_STR_USER;
    g->g_user = gad = CreateGadget(STRING_KIND, gad, &ng,
                                   GTST_MaxChars, 127, TAG_DONE);

    y += row_h;
    ng.ng_TopEdge = y;
    ng.ng_GadgetText = (STRPTR)"Pass";
    ng.ng_GadgetID = GID_STR_PASS;
    g->g_pass = gad = CreateGadget(STRING_KIND, gad, &ng,
                                   GTST_MaxChars, 127, TAG_DONE);

    y += row_h;
    ng.ng_TopEdge = y;
    ng.ng_LeftEdge = rx;
    ng.ng_Width = 26;
    ng.ng_Height = 11;
    ng.ng_Flags = PLACETEXT_RIGHT;
    ng.ng_GadgetText = (STRPTR)"Guest";
    ng.ng_GadgetID = GID_CHK_GUEST;
    g->g_guest = gad = CreateGadget(CHECKBOX_KIND, gad, &ng, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 120);
    ng.ng_GadgetText = (STRPTR)"Read-only";
    ng.ng_GadgetID = GID_CHK_RO;
    g->g_ro = gad = CreateGadget(CHECKBOX_KIND, gad, &ng, TAG_DONE);

    y += 14;
    ng.ng_TopEdge = y;
    ng.ng_LeftEdge = rx;
    ng.ng_GadgetText = (STRPTR)"Auto-mount on start";
    ng.ng_GadgetID = GID_CHK_AUTO;
    g->g_auto = gad = CreateGadget(CHECKBOX_KIND, gad, &ng, TAG_DONE);

    /* Hotkey string + Hide button */
    y += 15;
    ng.ng_TopEdge = y;
    ng.ng_LeftEdge = rx;
    ng.ng_Width = 184;
    ng.ng_Height = 14;
    ng.ng_Flags = PLACETEXT_LEFT;
    ng.ng_GadgetText = (STRPTR)"Hotkey";
    ng.ng_GadgetID = GID_STR_HOTKEY;
    g->g_hotkey = gad = CreateGadget(STRING_KIND, gad, &ng,
                                     GTST_String, (ULONG)g->cfg->hotkey,
                                     GTST_MaxChars, 63, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 188);
    ng.ng_Width = 60;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_GadgetText = (STRPTR)"Hide";
    ng.ng_GadgetID = GID_BTN_HIDE;
    g->g_hide = gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    /* Action buttons: Test / Mount / Unmount */
    ng.ng_TopEdge = (WORD)(top + 174);
    ng.ng_Height = 16;
    ng.ng_Width = 80;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_LeftEdge = rx;
    ng.ng_GadgetText = (STRPTR)"Test";
    ng.ng_GadgetID = GID_BTN_TEST;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 84);
    ng.ng_GadgetText = (STRPTR)"Mount";
    ng.ng_GadgetID = GID_BTN_MOUNT;
    g->g_mount = gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + 168);
    ng.ng_GadgetText = (STRPTR)"Unmount";
    ng.ng_GadgetID = GID_BTN_UNMOUNT;
    g->g_unmount = gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    /* Bottom status bar + Minimize button */
    ng.ng_LeftEdge = lx;
    ng.ng_TopEdge = (WORD)(top + 196);
    ng.ng_Width = (WORD)(rx + rw - lx - 78);
    ng.ng_Height = 14;
    ng.ng_GadgetText = NULL;
    ng.ng_GadgetID = GID_STATUS;
    g->g_status = gad = CreateGadget(TEXT_KIND, gad, &ng,
                                     GTTX_Text, (ULONG)g->status_text,
                                     GTTX_Border, TRUE,
                                     TAG_DONE);

    ng.ng_LeftEdge = (WORD)(rx + rw - 74);
    ng.ng_Width = 74;
    ng.ng_Height = 14;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_GadgetText = (STRPTR)"Minimize";
    ng.ng_GadgetID = GID_BTN_MINIMIZE;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    return gad;
}

static void fmt_bytes(uint64_t b, char *out, size_t cap)
{
    if (b < 1024ULL) {
        snprintf(out, cap, "%luB", (unsigned long)b);
    } else if (b < 1024ULL * 1024ULL) {
        unsigned long kb10 = (unsigned long)((b * 10ULL) / 1024ULL);
        snprintf(out, cap, "%lu.%luK", kb10 / 10UL, kb10 % 10UL);
    } else if (b < 1024ULL * 1024ULL * 1024ULL) {
        unsigned long mb10 = (unsigned long)((b * 10ULL) / (1024ULL * 1024ULL));
        snprintf(out, cap, "%lu.%luM", mb10 / 10UL, mb10 % 10UL);
    } else {
        unsigned long gb10 = (unsigned long)((b * 10ULL) / (1024ULL * 1024ULL * 1024ULL));
        snprintf(out, cap, "%lu.%luG", gb10 / 10UL, gb10 % 10UL);
    }
}

static void fmt_uptime(uint64_t mounted_unix, uint64_t now_unix, char *out, size_t cap)
{
    uint64_t secs = (now_unix >= mounted_unix && mounted_unix > 0) ? (now_unix - mounted_unix) : 0;
    unsigned long h = (unsigned long)(secs / 3600ULL);
    unsigned long m = (unsigned long)((secs % 3600ULL) / 60ULL);
    unsigned long s = (unsigned long)(secs % 60ULL);
    if (h > 0) {
        snprintf(out, cap, "%02lu:%02lu:%02lu", h, m, s);
    } else {
        snprintf(out, cap, "%02lu:%02lu", m, s);
    }
}

static void refresh_min_stats(gui_ctx_t *g, int force)
{
    uint64_t tot_rx = 0, tot_tx = 0;
    uint32_t tot_ops = 0;
    uint64_t now = net_unix_time();
    int i, n = 0;
    int list_changed = force;
    mount_stats_t sel_st;
    const mount_entry_t *sel_entry = NULL;

    memset(&sel_st, 0, sizeof(sel_st));

    for (i = 0; i < AMISMB_MAX_SHARES; i++) {
        const mount_entry_t *e = &g->mgr->entries[i];
        if (!e->active) continue;

        mount_stats_t st;
        char rxs[16], txs[16], row[80];
        mount_mgr_get_stats(e, &st);
        tot_rx += st.bytes_read;
        tot_tx += st.bytes_written;
        tot_ops += st.ops_count;

        fmt_bytes(st.bytes_read, rxs, sizeof(rxs));
        fmt_bytes(st.bytes_written, txs, sizeof(txs));
        snprintf(row, sizeof(row), "%-5s %-9s %s RX:%-6s TX:%-6s F:%d",
                 e->device, e->dialect, e->read_only ? "RO" : "RW",
                 rxs, txs, st.open_files);

        if (strcmp(g->prev_row_labels[n], row) != 0) {
            list_changed = 1;
            strcpy(g->prev_row_labels[n], row);
        }
        g->min_slot_map[n] = i;
        if (n == g->min_selected) {
            sel_entry = e;
            sel_st = st;
        }
        n++;
    }

    if (n == 0) {
        const char *empty_row = "(No active SMB connections)";
        if (g->prev_min_count != 0 || strcmp(g->prev_row_labels[0], empty_row) != 0) {
            list_changed = 1;
            strcpy(g->prev_row_labels[0], empty_row);
        }
        g->min_selected = -1;
        snprintf(g->min_summary_text, sizeof(g->min_summary_text),
                 "Active: 0 | Idle");
        snprintf(g->min_detail_text, sizeof(g->min_detail_text),
                 "Click Expand to configure and mount SMB 2/3 shares");
    } else {
        char trxs[16], ttxs[16], ups[24];
        if (g->min_selected < 0 || g->min_selected >= n) {
            g->min_selected = 0;
            sel_entry = &g->mgr->entries[g->min_slot_map[0]];
            mount_mgr_get_stats(sel_entry, &sel_st);
        }
        if (n != g->prev_min_count) list_changed = 1;

        fmt_bytes(tot_rx, trxs, sizeof(trxs));
        fmt_bytes(tot_tx, ttxs, sizeof(ttxs));
        snprintf(g->min_summary_text, sizeof(g->min_summary_text),
                 "Active: %d | RX: %s | TX: %s | Ops: %lu",
                 n, trxs, ttxs, (unsigned long)tot_ops);

        if (sel_entry) {
            fmt_uptime(sel_entry->mounted_unix, now, ups, sizeof(ups));
            snprintf(g->min_detail_text, sizeof(g->min_detail_text),
                     "\\\\%.24s\\%.24s (%.16s) L:%d Ops:%lu Up:%s",
                     sel_entry->server, sel_entry->share, sel_entry->volume,
                     sel_st.active_locks, (unsigned long)sel_st.ops_count, ups);
        }
    }

    g->min_count = n;
    g->prev_min_count = n;

    if (list_changed) {
        int rows = (n > 0) ? n : 1;
        if (g->win && g->g_min_list) {
            GT_SetGadgetAttrs(g->g_min_list, g->win, NULL,
                              GTLV_Labels, (ULONG)~0, TAG_DONE);
        }
        amiga_new_list(&g->min_lv_list);
        for (i = 0; i < rows; i++) {
            strcpy(g->min_lv_nodes[i].label, g->prev_row_labels[i]);
            g->min_lv_nodes[i].node.ln_Name = g->min_lv_nodes[i].label;
            AddTail(&g->min_lv_list, &g->min_lv_nodes[i].node);
        }
        if (g->win && g->g_min_list) {
            GT_SetGadgetAttrs(g->g_min_list, g->win, NULL,
                              GTLV_Labels, (ULONG)&g->min_lv_list,
                              GTLV_Selected, (ULONG)(g->min_selected >= 0 ? g->min_selected : ~0),
                              TAG_DONE);
        }
    }

    if (g->win && g->g_min_summary &&
        (force || strcmp(g->prev_summary_text, g->min_summary_text) != 0)) {
        strcpy(g->prev_summary_text, g->min_summary_text);
        GT_SetGadgetAttrs(g->g_min_summary, g->win, NULL,
                          GTTX_Text, (ULONG)g->min_summary_text, TAG_DONE);
    }

    if (g->win && g->g_min_detail &&
        (force || strcmp(g->prev_detail_text, g->min_detail_text) != 0)) {
        strcpy(g->prev_detail_text, g->min_detail_text);
        GT_SetGadgetAttrs(g->g_min_detail, g->win, NULL,
                          GTTX_Text, (ULONG)g->min_detail_text, TAG_DONE);
    }
}

static struct Gadget *create_min_gadgets(gui_ctx_t *g)
{
    struct Gadget *gad = CreateContext(&g->glist);
    struct NewGadget ng;
    WORD top = (WORD)(g->scr->WBorTop + g->scr->Font->ta_YSize + 1 + 6);
    WORD left = (WORD)(g->scr->WBorLeft + 8);
    WORD w = 384;

    if (!gad) return NULL;

    /* Top summary text + Hide + Expand buttons */
    memset(&ng, 0, sizeof(ng));
    ng.ng_TextAttr = &g_topaz8;
    ng.ng_VisualInfo = g->vi;
    ng.ng_LeftEdge = left;
    ng.ng_TopEdge = top;
    ng.ng_Width = (WORD)(w - 124);
    ng.ng_Height = 14;
    ng.ng_GadgetID = GID_MIN_SUMMARY;
    g->g_min_summary = gad = CreateGadget(TEXT_KIND, gad, &ng,
                                          GTTX_Text, (ULONG)g->min_summary_text,
                                          GTTX_Border, TRUE,
                                          TAG_DONE);

    ng.ng_LeftEdge = (WORD)(left + w - 120);
    ng.ng_Width = 52;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_GadgetText = (STRPTR)"Hide";
    ng.ng_GadgetID = GID_MIN_HIDE;
    gad = CreateGadget(BUTTON_KIND, gad, &ng,
                       GA_Disabled, (ULONG)(g_cx_broker == NULL), TAG_DONE);

    ng.ng_LeftEdge = (WORD)(left + w - 64);
    ng.ng_Width = 64;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_GadgetText = (STRPTR)"Expand";
    ng.ng_GadgetID = GID_MIN_EXPAND;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    /* Active connections list */
    ng.ng_LeftEdge = left;
    ng.ng_TopEdge = (WORD)(top + 18);
    ng.ng_Width = w;
    ng.ng_Height = 56;
    ng.ng_GadgetText = NULL;
    ng.ng_GadgetID = GID_MIN_LIST;
    g->g_min_list = gad = CreateGadget(LISTVIEW_KIND, gad, &ng,
                                       GTLV_Labels, (ULONG)&g->min_lv_list,
                                       GTLV_ShowSelected, 0,
                                       TAG_DONE);

    /* Selected connection detail line */
    ng.ng_TopEdge = (WORD)(top + 78);
    ng.ng_Height = 14;
    ng.ng_GadgetText = NULL;
    ng.ng_GadgetID = GID_MIN_DETAIL;
    g->g_min_detail = gad = CreateGadget(TEXT_KIND, gad, &ng,
                                         GTTX_Text, (ULONG)g->min_detail_text,
                                         GTTX_Border, TRUE,
                                         TAG_DONE);
    return gad;
}

static void close_and_unlock_window(gui_ctx_t *g)
{
    if (g->win) {
        if (g->menu) {
            ClearMenuStrip(g->win);
        }
        struct IntuiMessage *rem;
        while ((rem = GT_GetIMsg(g->win->UserPort)) != NULL) {
            GT_ReplyIMsg(rem);
        }
        g->win_left = g->win->LeftEdge;
        g->win_top = g->win->TopEdge;
        CloseWindow(g->win);
        g->win = NULL;
    }
    if (g->glist) {
        FreeGadgets(g->glist);
        g->glist = NULL;
    }
    if (g->menu) {
        FreeMenus(g->menu);
        g->menu = NULL;
    }
    if (g->vi) {
        FreeVisualInfo(g->vi);
        g->vi = NULL;
    }
    if (g->scr) {
        UnlockPubScreen(NULL, g->scr);
        g->scr = NULL;
    }
    g->g_list = g->g_dev = g->g_vol = g->g_server = g->g_port = NULL;
    g->g_share = g->g_browse = g->g_domain = g->g_user = g->g_pass = NULL;
    g->g_guest = g->g_ro = g->g_auto = g->g_hotkey = g->g_hide = NULL;
    g->g_mount = g->g_unmount = g->g_status = NULL;
    g->g_min_summary = g->g_min_list = g->g_min_detail = NULL;
}

static int open_mode_window(gui_ctx_t *g, int minimized)
{
    if (g->win) {
        if (g->menu) {
            ClearMenuStrip(g->win);
        }
        struct IntuiMessage *rem;
        while ((rem = GT_GetIMsg(g->win->UserPort)) != NULL) {
            GT_ReplyIMsg(rem);
        }
        g->win_left = g->win->LeftEdge;
        g->win_top = g->win->TopEdge;
        CloseWindow(g->win);
        g->win = NULL;
    }
    if (g->glist) {
        FreeGadgets(g->glist);
        g->glist = NULL;
    }

    if (!g->scr) {
        g->scr = LockPubScreen(NULL);
        if (!g->scr) return -1;
    }
    if (!g->vi) {
        g->vi = GetVisualInfo(g->scr, TAG_DONE);
        if (!g->vi) {
            UnlockPubScreen(NULL, g->scr);
            g->scr = NULL;
            return -1;
        }
    }
    if (!g->menu) {
        g->menu = CreateMenus(g_newmenu, TAG_DONE);
        if (g->menu && !LayoutMenus(g->menu, g->vi, GTMN_NewLookMenus, TRUE, TAG_DONE)) {
            FreeMenus(g->menu);
            g->menu = NULL;
        }
    }

    /* Clear mode-specific gadget pointers */
    g->g_list = g->g_dev = g->g_vol = g->g_server = g->g_port = NULL;
    g->g_share = g->g_browse = g->g_domain = g->g_user = g->g_pass = NULL;
    g->g_guest = g->g_ro = g->g_auto = g->g_hotkey = g->g_hide = NULL;
    g->g_mount = g->g_unmount = g->g_status = NULL;
    g->g_min_summary = g->g_min_list = g->g_min_detail = NULL;
    g->minimized = minimized;

    if (minimized) {
        g->prev_min_count = -1;
        g->prev_summary_text[0] = '\0';
        g->prev_detail_text[0] = '\0';
        g->tick_counter = 0;
        refresh_min_stats(g, 1);

        if (!create_min_gadgets(g)) {
            close_and_unlock_window(g);
            return -1;
        }

        WORD win_w = (WORD)(g->scr->WBorLeft + 8 + 384 + 8 + g->scr->WBorRight);
        WORD win_h = (WORD)(g->scr->WBorTop + g->scr->Font->ta_YSize + 1 + 6 + 96 + 4 + g->scr->WBorBottom);
        WORD top_pos = g->win_top;
        if (top_pos + win_h > g->scr->Height) top_pos = 0;

        g->win = OpenWindowTags(NULL,
            WA_Title, (ULONG)"AmiSMB - Active Connections",
            WA_Width, (ULONG)win_w,
            WA_Height, (ULONG)win_h,
            WA_Left, (ULONG)g->win_left,
            WA_Top, (ULONG)top_pos,
            WA_Gadgets, (ULONG)g->glist,
            WA_DragBar, TRUE,
            WA_DepthGadget, TRUE,
            WA_CloseGadget, TRUE,
            WA_Activate, TRUE,
            WA_NewLookMenus, TRUE,
            WA_IDCMP, IDCMP_CLOSEWINDOW | IDCMP_REFRESHWINDOW | IDCMP_MENUPICK |
                      IDCMP_INTUITICKS | LISTVIEWIDCMP | BUTTONIDCMP,
            WA_PubScreen, (ULONG)g->scr,
            TAG_DONE);
        if (!g->win) {
            close_and_unlock_window(g);
            return -1;
        }
        if (g->menu) SetMenuStrip(g->win, g->menu);
        GT_RefreshWindow(g->win, NULL);
        refresh_min_stats(g, 1);
    } else {
        rebuild_list_labels(g);
        if (!create_gadgets(g)) {
            close_and_unlock_window(g);
            return -1;
        }

        WORD win_w = (WORD)(g->scr->WBorLeft + 10 + 212 + 18 + 64 + 248 + 10 + g->scr->WBorRight);
        WORD win_h = (WORD)(g->scr->WBorTop + g->scr->Font->ta_YSize + 1 + 8 + 216 + 8 + g->scr->WBorBottom);
        WORD top_pos = g->win_top;
        if (top_pos + win_h > g->scr->Height) top_pos = 0;

        g->win = OpenWindowTags(NULL,
            WA_Title, (ULONG)"AmiSMB - SMB 2/3 Share Mounter",
            WA_Width, (ULONG)win_w,
            WA_Height, (ULONG)win_h,
            WA_Left, (ULONG)g->win_left,
            WA_Top, (ULONG)top_pos,
            WA_Gadgets, (ULONG)g->glist,
            WA_DragBar, TRUE,
            WA_DepthGadget, TRUE,
            WA_CloseGadget, TRUE,
            WA_Activate, TRUE,
            WA_NewLookMenus, TRUE,
            WA_IDCMP, IDCMP_CLOSEWINDOW | IDCMP_REFRESHWINDOW | IDCMP_MENUPICK |
                      LISTVIEWIDCMP | BUTTONIDCMP | STRINGIDCMP |
                      INTEGERIDCMP | CHECKBOXIDCMP,
            WA_PubScreen, (ULONG)g->scr,
            TAG_DONE);
        if (!g->win) {
            close_and_unlock_window(g);
            return -1;
        }
        if (g->menu) SetMenuStrip(g->win, g->menu);
        GT_RefreshWindow(g->win, NULL);
        load_fields_from_selected(g);
    }
    ScreenToFront(g->scr);
    WindowToFront(g->win);
    ActivateWindow(g->win);
    return 0;
}

static int pick_share_modal(gui_ctx_t *g, char names[AMISMB_MAX_BROWSE_SHARES][128], int count)
{
    enum { PGID_LIST = 100, PGID_OK, PGID_CANCEL };
    struct List plist;
    struct Node nodes[AMISMB_MAX_BROWSE_SHARES];
    struct Gadget *pglist = NULL;
    struct Gadget *gad = CreateContext(&pglist);
    struct NewGadget ng;
    struct Window *pwin;
    int sel = 0, accepted = 0, pdone = 0, i;

    if (!gad) return -1;
    amiga_new_list(&plist);
    for (i = 0; i < count; i++) {
        nodes[i].ln_Name = names[i];
        AddTail(&plist, &nodes[i]);
    }

    WORD top = (WORD)(g->scr->WBorTop + g->scr->Font->ta_YSize + 1 + 8);
    WORD left = (WORD)(g->scr->WBorLeft + 8);

    memset(&ng, 0, sizeof(ng));
    ng.ng_TextAttr = &g_topaz8;
    ng.ng_VisualInfo = g->vi;
    ng.ng_LeftEdge = left;
    ng.ng_TopEdge = (WORD)(top + 12);
    ng.ng_Width = 220;
    ng.ng_Height = 110;
    ng.ng_GadgetText = (STRPTR)"Available Disk Shares";
    ng.ng_Flags = PLACETEXT_ABOVE;
    ng.ng_GadgetID = PGID_LIST;
    gad = CreateGadget(LISTVIEW_KIND, gad, &ng,
                       GTLV_Labels, (ULONG)&plist,
                       GTLV_ShowSelected, 0,
                       GTLV_Selected, 0,
                       TAG_DONE);

    ng.ng_TopEdge = (WORD)(top + 128);
    ng.ng_Width = 104;
    ng.ng_Height = 16;
    ng.ng_Flags = PLACETEXT_IN;
    ng.ng_GadgetText = (STRPTR)"Select";
    ng.ng_GadgetID = PGID_OK;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    ng.ng_LeftEdge = (WORD)(left + 116);
    ng.ng_GadgetText = (STRPTR)"Cancel";
    ng.ng_GadgetID = PGID_CANCEL;
    gad = CreateGadget(BUTTON_KIND, gad, &ng, TAG_DONE);

    if (!gad) {
        FreeGadgets(pglist);
        return -1;
    }

    pwin = OpenWindowTags(NULL,
        WA_Title, (ULONG)"Select SMB Share",
        WA_Left, (ULONG)(g->win->LeftEdge + 80),
        WA_Top, (ULONG)(g->win->TopEdge + 24),
        WA_Width, (ULONG)(left + 220 + 8 + g->scr->WBorRight),
        WA_Height, (ULONG)(top + 152 + g->scr->WBorBottom),
        WA_Gadgets, (ULONG)pglist,
        WA_DragBar, TRUE,
        WA_DepthGadget, TRUE,
        WA_CloseGadget, TRUE,
        WA_Activate, TRUE,
        WA_IDCMP, IDCMP_CLOSEWINDOW | IDCMP_REFRESHWINDOW | LISTVIEWIDCMP | BUTTONIDCMP,
        WA_PubScreen, (ULONG)g->scr,
        TAG_DONE);

    if (!pwin) {
        FreeGadgets(pglist);
        return -1;
    }
    GT_RefreshWindow(pwin, NULL);

    while (!pdone) {
        WaitPort(pwin->UserPort);
        struct IntuiMessage *im;
        while ((im = GT_GetIMsg(pwin->UserPort)) != NULL) {
            ULONG cls = im->Class;
            UWORD code = im->Code;
            struct Gadget *ig = (struct Gadget *)im->IAddress;
            GT_ReplyIMsg(im);
            if (cls == IDCMP_REFRESHWINDOW) {
                GT_BeginRefresh(pwin);
                GT_EndRefresh(pwin, TRUE);
            } else if (cls == IDCMP_CLOSEWINDOW) {
                pdone = 1;
            } else if (cls == IDCMP_GADGETUP && ig) {
                if (ig->GadgetID == PGID_LIST) sel = (int)code;
                else if (ig->GadgetID == PGID_OK) { accepted = 1; pdone = 1; }
                else if (ig->GadgetID == PGID_CANCEL) { pdone = 1; }
            }
        }
    }

    CloseWindow(pwin);
    FreeGadgets(pglist);
    return accepted ? sel : -1;
}

static void show_about_requester(struct Window *win)
{
    struct EasyStruct es = {
        sizeof(struct EasyStruct),
        0,
        (STRPTR)"About AmiSMB",
        (STRPTR)"AmiSMB " AMISMB_VERSION_STR "\n"
                "Standalone SMB 2/3 Share Mounter\n\n"
                "Author: Christian Lyng\n"
                "https://github.com/Chlyngel/AmiSMB",
        (STRPTR)"OK"
    };
    (void)EasyRequestArgs(win, &es, NULL, NULL);
}

static int confirm_quit_with_mounts(struct Window *win, int count, const char *hotkey)
{
    char body[192];
    if (g_cx_broker != NULL) {
        snprintf(body, sizeof(body),
                 "%d SMB share(s) are currently mounted.\n"
                 "Hide to hotkey (%s), or unmount all & quit?",
                 count, (hotkey && hotkey[0]) ? hotkey : AMISMB_DEFAULT_HOTKEY);
    } else {
        snprintf(body, sizeof(body),
                 "%d SMB share(s) are currently mounted.\nUnmount all and quit?",
                 count);
    }
    struct EasyStruct es = {
        sizeof(struct EasyStruct),
        0,
        (STRPTR)"AmiSMB",
        (STRPTR)body,
        (STRPTR)(g_cx_broker ? "Hide (Hotkey)|Unmount & Quit|Cancel" : "Unmount & Quit|Cancel")
    };
    return EasyRequestArgs(win, &es, NULL, NULL);
}

int run_gui(smb_config_t *cfg, mount_manager_t *mgr, const char *cfg_path, int start_hidden)
{
    static gui_ctx_t g;
    int done = 0;

    memset(&g, 0, sizeof(g));
    g.cfg = cfg;
    g.mgr = mgr;
    g.cfg_path = cfg_path;
    g.win_left = 40;
    g.win_top = 30;
    g.selected = (cfg->count > 0) ? 0 : -1;
    snprintf(g.status_text, sizeof(g.status_text),
             "Ready - Hide/Show Hotkey: %s",
             cfg->hotkey[0] ? cfg->hotkey : AMISMB_DEFAULT_HOTKEY);

    /* Start unhidden by default; only start hidden if CLI HIDE was passed */
    if (!(start_hidden && (g_cx_broker != NULL || g_ctrl_port != NULL))) {
        if (open_mode_window(&g, 0) != 0) {
            return 20;
        }
    }

    while (!done) {
        int switch_to_mode = -1; /* -1 = none, 0 = full, 1 = min, 2 = hide */
        ULONG cx_sig = g_cx_port ? (1UL << g_cx_port->mp_SigBit) : 0UL;
        ULONG ctrl_sig = g_ctrl_port ? (1UL << g_ctrl_port->mp_SigBit) : 0UL;
        ULONG win_sig = g.win ? (1UL << g.win->UserPort->mp_SigBit) : 0UL;
        ULONG sigs = Wait(cx_sig | ctrl_sig | win_sig | SIGBREAKF_CTRL_C);

        if (sigs & SIGBREAKF_CTRL_C) {
            done = 1;
            break;
        }

        if ((sigs & ctrl_sig) && g_ctrl_port) {
            amismb_ipc_msg_t *imsg;
            while ((imsg = (amismb_ipc_msg_t *)GetMsg(g_ctrl_port)) != NULL) {
                LONG icmd = imsg->cmd;
                ReplyMsg(&imsg->msg);
                if (icmd == AMISMB_IPC_HIDE) {
                    if (g.win) {
                        if (!g.minimized) save_fields_to_selected(&g);
                        switch_to_mode = 2;
                    }
                } else if (icmd == AMISMB_IPC_SHOW) {
                    if (g.win) {
                        ScreenToFront(g.scr);
                        WindowToFront(g.win);
                        ActivateWindow(g.win);
                    } else {
                        switch_to_mode = g.minimized ? 1 : 0;
                    }
                } else if (icmd == AMISMB_IPC_QUIT) {
                    done = 1;
                }
            }
        }

        if ((sigs & cx_sig) && g_cx_port && CxBase) {
            CxMsg *cmsg;
            while ((cmsg = (CxMsg *)GetMsg(g_cx_port)) != NULL) {
                LONG msgid = CxMsgID(cmsg);
                ULONG msgtype = CxMsgType(cmsg);
                ReplyMsg((struct Message *)cmsg);

                if (msgtype == CXM_IEVENT && msgid == EVT_HOTKEY) {
                    if (g.win) {
                        if (!g.minimized) save_fields_to_selected(&g);
                        switch_to_mode = 2; /* Hide */
                    } else {
                        switch_to_mode = g.minimized ? 1 : 0;
                    }
                } else if (msgtype == CXM_COMMAND) {
                    switch (msgid) {
                        case CXCMD_APPEAR:
                        case CXCMD_UNIQUE:
                            if (g.win) {
                                ScreenToFront(g.scr);
                                WindowToFront(g.win);
                                ActivateWindow(g.win);
                            } else {
                                switch_to_mode = g.minimized ? 1 : 0;
                            }
                            break;
                        case CXCMD_DISAPPEAR:
                            if (g.win) {
                                if (!g.minimized) save_fields_to_selected(&g);
                                switch_to_mode = 2;
                            }
                            break;
                        case CXCMD_DISABLE:
                            if (g_cx_broker) ActivateCxObj(g_cx_broker, 0L);
                            break;
                        case CXCMD_ENABLE:
                            if (g_cx_broker) ActivateCxObj(g_cx_broker, 1L);
                            break;
                        case CXCMD_KILL:
                            done = 1;
                            break;
                        default:
                            break;
                    }
                }
            }
        }

        if ((sigs & win_sig) && g.win && switch_to_mode < 0 && !done) {
            struct IntuiMessage *im;
            while ((im = GT_GetIMsg(g.win->UserPort)) != NULL) {
                ULONG cls = im->Class;
                UWORD code = im->Code;
                struct Gadget *gad = (struct Gadget *)im->IAddress;
                GT_ReplyIMsg(im);

                if (cls == IDCMP_REFRESHWINDOW) {
                    GT_BeginRefresh(g.win);
                    GT_EndRefresh(g.win, TRUE);
                } else if (cls == IDCMP_INTUITICKS) {
                    if (g.minimized) {
                        g.tick_counter++;
                        if (g.tick_counter >= 10) {
                            g.tick_counter = 0;
                            refresh_min_stats(&g, 0);
                        }
                    }
                } else if (cls == IDCMP_MENUPICK && g.menu) {
                    UWORD mnum = code;
                    while (mnum != MENUNULL && !done && switch_to_mode < 0) {
                        struct MenuItem *mi = ItemAddress(g.menu, mnum);
                        if (!mi) break;
                        ULONG mid = (ULONG)GTMENUITEM_USERDATA(mi);
                        mnum = mi->NextSelect;

                        if (mid == MID_ABOUT) {
                            show_about_requester(g.win);
                        } else if (mid == MID_HIDE) {
                            if (!g.minimized) save_fields_to_selected(&g);
                            if (g_cx_broker && cx_set_hotkey_filter(g.cfg->hotkey) == 0) {
                                switch_to_mode = 2;
                            } else if (!g.minimized) {
                                set_status(&g, "Invalid hotkey (example: ctrl alt s)");
                            }
                        } else if (mid == MID_QUIT) {
                            if (!g.minimized) save_fields_to_selected(&g);
                            int mc = mount_mgr_count(g.mgr);
                            if (mc == 0) {
                                done = 1;
                            } else {
                                int ans = confirm_quit_with_mounts(g.win, mc, g.cfg->hotkey);
                                if (g_cx_broker) {
                                    if (ans == 1) switch_to_mode = 2;
                                    else if (ans == 2) done = 1;
                                } else if (ans == 1) {
                                    done = 1;
                                }
                            }
                        }
                    }
                    if (switch_to_mode >= 0) break;
                } else if (cls == IDCMP_CLOSEWINDOW) {
                    if (!g.minimized) save_fields_to_selected(&g);
                    int mc = mount_mgr_count(g.mgr);
                    if (mc == 0) {
                        done = 1;
                    } else {
                        int ans = confirm_quit_with_mounts(g.win, mc, g.cfg->hotkey);
                        if (g_cx_broker) {
                            if (ans == 1) {
                                switch_to_mode = 2; /* Hide */
                                break;
                            } else if (ans == 2) {
                                done = 1;
                            }
                        } else if (ans == 1) {
                            done = 1;
                        }
                    }
                } else if (cls == IDCMP_GADGETUP && gad) {
                    switch (gad->GadgetID) {
                        case GID_BTN_HIDE:
                            save_fields_to_selected(&g);
                            if (cx_set_hotkey_filter(g.cfg->hotkey) != 0) {
                                set_status(&g, "Invalid hotkey (example: ctrl alt s)");
                            } else if (g_cx_broker) {
                                switch_to_mode = 2;
                            }
                            break;

                        case GID_MIN_HIDE:
                            if (g_cx_broker) switch_to_mode = 2;
                            break;

                        case GID_STR_HOTKEY:
                            save_fields_to_selected(&g);
                            if (cx_set_hotkey_filter(g.cfg->hotkey) == 0) {
                                char msg[128];
                                snprintf(msg, sizeof(msg), "Active hotkey: %s (click Save to persist)",
                                         g.cfg->hotkey);
                                set_status(&g, msg);
                            } else {
                                set_status(&g, "Invalid hotkey syntax (example: ctrl alt s)");
                            }
                            break;

                        case GID_BTN_MINIMIZE:
                            save_fields_to_selected(&g);
                            switch_to_mode = 1;
                            break;

                        case GID_MIN_EXPAND:
                            switch_to_mode = 0;
                            break;

                        case GID_MIN_LIST:
                            if ((int)code < g.min_count) {
                                g.min_selected = (int)code;
                                refresh_min_stats(&g, 0);
                            }
                            break;

                        case GID_LIST:
                            save_fields_to_selected(&g);
                            g.selected = (int)code;
                            load_fields_from_selected(&g);
                            break;

                        case GID_BTN_NEW: {
                            save_fields_to_selected(&g);
                            if (g.cfg->count >= AMISMB_MAX_SHARES) {
                                set_status(&g, "Maximum of 16 shares reached");
                                break;
                            }
                            smb_share_cfg_t ns;
                            share_cfg_defaults(&ns, g.cfg->count);
                            g.selected = config_add(g.cfg, &ns);
                            rebuild_list_labels(&g);
                            load_fields_from_selected(&g);
                            set_status(&g, "Added new share - edit fields and Save or Mount");
                            break;
                        }

                        case GID_BTN_DEL:
                            if (g.selected >= 0 && g.selected < g.cfg->count) {
                                const char *dev = g.cfg->shares[g.selected].device;
                                if (mount_mgr_find(g.mgr, dev) >= 0) {
                                    set_status(&g, "Unmount the share before deleting it");
                                    break;
                                }
                                config_remove(g.cfg, g.selected);
                                rebuild_list_labels(&g);
                                load_fields_from_selected(&g);
                                set_status(&g, "Share removed");
                            }
                            break;

                        case GID_BTN_SAVE:
                            save_fields_to_selected(&g);
                            rebuild_list_labels(&g);
                            if (g_cx_broker && cx_set_hotkey_filter(g.cfg->hotkey) != 0) {
                                set_status(&g, "Invalid hotkey syntax (example: ctrl alt s)");
                                break;
                            }
                            if (config_save(g.cfg, g.cfg_path) == 0) {
                                char msg[160];
                                snprintf(msg, sizeof(msg), "Saved config & hotkey (%s) to %s",
                                         g.cfg->hotkey, g.cfg_path);
                                set_status(&g, msg);
                            } else {
                                set_status(&g, "Failed to save config file");
                            }
                            break;

                    case GID_BTN_BROWSE:
                        if (g.selected >= 0 && g.selected < g.cfg->count) {
                            static char sh_names[AMISMB_MAX_BROWSE_SHARES][128];
                            char err[128], msg[160];
                            save_fields_to_selected(&g);
                            set_status(&g, "Querying shares via IPC$ SRVSVC...");
                            int nsh = smb_browse_shares(&g.cfg->shares[g.selected],
                                                        sh_names, err, sizeof(err));
                            if (nsh < 0) {
                                snprintf(msg, sizeof(msg), "Browse failed: %s", err);
                                set_status(&g, msg);
                            } else if (nsh == 0) {
                                set_status(&g, "No disk shares found on server");
                            } else {
                                int pick = (nsh == 1) ? 0 : pick_share_modal(&g, sh_names, nsh);
                                if (pick >= 0 && pick < nsh) {
                                    smb_share_cfg_t *s = &g.cfg->shares[g.selected];
                                    memcpy(s->share, sh_names[pick], sizeof(s->share));
                                    s->share[sizeof(s->share) - 1] = '\0';
                                    rebuild_list_labels(&g);
                                    load_fields_from_selected(&g);
                                    snprintf(msg, sizeof(msg), "Selected share: %s", s->share);
                                    set_status(&g, msg);
                                } else {
                                    set_status(&g, "Browse cancelled");
                                }
                            }
                        }
                        break;

                    case GID_BTN_TEST:
                        if (g.selected >= 0 && g.selected < g.cfg->count) {
                            char msg[160];
                            save_fields_to_selected(&g);
                            set_status(&g, "Testing SMB 2/3 connection...");
                            (void)smb_test_connection(&g.cfg->shares[g.selected], msg, sizeof(msg));
                            set_status(&g, msg);
                        }
                        break;

                    case GID_BTN_MOUNT:
                        if (g.selected >= 0 && g.selected < g.cfg->count) {
                            char err[128];
                            char msg[160];
                            save_fields_to_selected(&g);
                            set_status(&g, "Connecting and mounting...");
                            if (mount_start(g.mgr, &g.cfg->shares[g.selected], err, sizeof(err)) == 0) {
                                int mi = mount_mgr_find(g.mgr, g.cfg->shares[g.selected].device);
                                snprintf(msg, sizeof(msg), "Mounted %s: (%s)",
                                         g.cfg->shares[g.selected].device,
                                         mi >= 0 ? g.mgr->entries[mi].dialect : "SMB");
                                rebuild_list_labels(&g);
                                load_fields_from_selected(&g);
                                set_status(&g, msg);
                            } else {
                                snprintf(msg, sizeof(msg), "Mount failed: %s", err);
                                set_status(&g, msg);
                            }
                        }
                        break;

                    case GID_BTN_UNMOUNT:
                        if (g.selected >= 0 && g.selected < g.cfg->count) {
                            char err[128];
                            char msg[160];
                            if (mount_stop(g.mgr, g.cfg->shares[g.selected].device, err, sizeof(err)) == 0) {
                                snprintf(msg, sizeof(msg), "Unmounted %s:",
                                         g.cfg->shares[g.selected].device);
                                rebuild_list_labels(&g);
                                load_fields_from_selected(&g);
                                set_status(&g, msg);
                            } else {
                                snprintf(msg, sizeof(msg), "Unmount failed: %s", err);
                                set_status(&g, msg);
                            }
                        }
                        break;

                    case GID_STR_DEV:
                    case GID_STR_SERVER:
                    case GID_STR_SHARE:
                        save_fields_to_selected(&g);
                        rebuild_list_labels(&g);
                        break;

                    default:
                        if (!g.minimized) save_fields_to_selected(&g);
                        break;
                }
                if (switch_to_mode >= 0) break;
            }
            }
        }
        if (switch_to_mode == 2) {
            close_and_unlock_window(&g);
        } else if (switch_to_mode == 0 || switch_to_mode == 1) {
            if (open_mode_window(&g, switch_to_mode) != 0 && !g_cx_broker) {
                done = 1;
            }
        }
    }

    mount_stop_all(g.mgr);
    close_and_unlock_window(&g);
    return 0;
}

#endif /* AMIGA */
