#ifdef AMIGA

#include "config.h"
#include "handler.h"
#include "gui.h"

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/intuition.h>
#include <proto/gadtools.h>
#include <proto/graphics.h>
#include <proto/commodities.h>
#include <dos/rdargs.h>

#include <stdio.h>
#include <string.h>

static const char *VERSTRING = "$VER: AmiSMB 1.3 (30.12.2026) SMB 2/3 Share Mounter";

/* Reserve a generous stack for SMB2/3 crypto and NTLMv2 auth */
long __stack = 32768;

struct IntuitionBase *IntuitionBase = NULL;
struct Library *GadToolsBase = NULL;
struct GfxBase *GfxBase = NULL;
struct Library *CxBase = NULL;

int main(int argc, char **argv)
{
    static smb_config_t cfg;
    static mount_manager_t mgr;
    static char cfg_path_buf[256];
    const char *cfg_path = config_default_path();
    int cli_hide = 0;
    int cli_show = 0;
    int cli_quit = 0;
    int is_duplicate = 0;
    int rc = 0;

    (void)VERSTRING;
    config_init(&cfg);
    mount_mgr_init(&mgr);

    /* CLI argument parsing via ReadArgs when launched from Shell */
    if (argc > 1) {
        struct RDArgs *rda;
        /* Indices: 0=LIST, 1=CONFIG, 2=TEST, 3=HOTKEY, 4=HIDE, 5=SHOW, 6=QUIT */
        LONG args[7] = { 0, 0, 0, 0, 0, 0, 0 };
        rda = ReadArgs((CONST_STRPTR)"LIST/S,CONFIG/K,TEST/K,HOTKEY/K,HIDE/S,SHOW/S,QUIT/S",
                       args, NULL);
        if (rda) {
            if (args[1]) {
                strncpy(cfg_path_buf, (const char *)args[1], sizeof(cfg_path_buf) - 1);
                cfg_path_buf[sizeof(cfg_path_buf) - 1] = '\0';
                cfg_path = cfg_path_buf;
            }
            (void)config_load(&cfg, cfg_path);
            if (args[3] && ((const char *)args[3])[0] != '\0') {
                strncpy(cfg.hotkey, (const char *)args[3], sizeof(cfg.hotkey) - 1);
                cfg.hotkey[sizeof(cfg.hotkey) - 1] = '\0';
            }
            cli_hide = args[4] ? 1 : 0;
            cli_show = args[5] ? 1 : 0;
            cli_quit = args[6] ? 1 : 0;

            if (args[0]) {
                int i;
                Printf((CONST_STRPTR)"AmiSMB shares (%s, hotkey '%s'): %ld\n",
                       (ULONG)cfg_path, (ULONG)cfg.hotkey, (LONG)cfg.count);
                for (i = 0; i < cfg.count; i++) {
                    const smb_share_cfg_t *s = &cfg.shares[i];
                    Printf((CONST_STRPTR)"  %s: (vol %s) \\\\%s:%lu\\%s%s%s\n",
                           (ULONG)s->device, (ULONG)s->volume,
                           (ULONG)s->server, (ULONG)s->port, (ULONG)s->share,
                           (ULONG)(s->guest ? " [guest]" : ""),
                           (ULONG)(s->read_only ? " [ro]" : ""));
                }
                FreeArgs(rda);
                return 0;
            }

            if (args[2]) {
                const char *dev = (const char *)args[2];
                int idx = config_find_by_device(&cfg, dev);
                if (idx < 0) {
                    Printf((CONST_STRPTR)"Share not found: %s\n", (ULONG)dev);
                    FreeArgs(rda);
                    return 10;
                }
                char msg[160];
                int trc = smb_test_connection(&cfg.shares[idx], msg, sizeof(msg));
                Printf((CONST_STRPTR)"%s\n", (ULONG)msg);
                FreeArgs(rda);
                return (trc == 0) ? 0 : 10;
            }

            FreeArgs(rda);
        } else {
            Printf((CONST_STRPTR)"Usage: AmiSMB [LIST] [CONFIG=file] [TEST=device] [HOTKEY=key] [HIDE] [SHOW] [QUIT]\n");
            return 10;
        }
    } else {
        (void)config_load(&cfg, cfg_path);
    }

    (void)argv;

    /* Handle CLI control of an already-running AmiSMB instance */
    if (cli_quit) {
        if (gui_send_ipc(AMISMB_IPC_QUIT) == 0) {
            Printf((CONST_STRPTR)"AmiSMB: unmounting shares and quitting.\n");
        } else {
            Printf((CONST_STRPTR)"AmiSMB is not currently running.\n");
        }
        return 0;
    }
    if (cli_hide && gui_send_ipc(AMISMB_IPC_HIDE) == 0) {
        Printf((CONST_STRPTR)"AmiSMB window hidden (press '%s' or run 'AmiSMB SHOW' to show).\n",
               (ULONG)cfg.hotkey);
        return 0;
    }
    if (cli_show && gui_send_ipc(AMISMB_IPC_SHOW) == 0) {
        return 0;
    }

    IntuitionBase = (struct IntuitionBase *)OpenLibrary((CONST_STRPTR)"intuition.library", 37);
    GadToolsBase = OpenLibrary((CONST_STRPTR)"gadtools.library", 37);
    GfxBase = (struct GfxBase *)OpenLibrary((CONST_STRPTR)"graphics.library", 37);
    CxBase = OpenLibrary((CONST_STRPTR)"commodities.library", 37);

    if (!IntuitionBase || !GadToolsBase || !GfxBase) {
        if (CxBase) CloseLibrary(CxBase);
        if (GfxBase) CloseLibrary((struct Library *)GfxBase);
        if (GadToolsBase) CloseLibrary(GadToolsBase);
        if (IntuitionBase) CloseLibrary((struct Library *)IntuitionBase);
        return 20;
    }

    /* Register Commodities broker, IPC port & global hotkey.
     * If AmiSMB is already running, wakes the existing window and exits.
     */
    (void)gui_cx_init(cfg.hotkey, &is_duplicate);
    if (is_duplicate) {
        gui_cx_cleanup();
        if (CxBase) CloseLibrary(CxBase);
        CloseLibrary((struct Library *)GfxBase);
        CloseLibrary(GadToolsBase);
        CloseLibrary((struct Library *)IntuitionBase);
        return 0;
    }

    /* Auto-mount shares marked auto_mount=1 */
    {
        int i;
        char err[128];
        for (i = 0; i < cfg.count; i++) {
            if (cfg.shares[i].auto_mount) {
                (void)mount_start(&mgr, &cfg.shares[i], err, sizeof(err));
            }
        }
    }

    rc = run_gui(&cfg, &mgr, cfg_path, cli_hide);

    gui_cx_cleanup();
    if (CxBase) CloseLibrary(CxBase);
    CloseLibrary((struct Library *)GfxBase);
    CloseLibrary(GadToolsBase);
    CloseLibrary((struct Library *)IntuitionBase);
    return rc;
}

#endif /* AMIGA */
