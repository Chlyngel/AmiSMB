#ifdef AMIGA

#include "config.h"
#include "handler.h"
#include "gui.h"

#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/intuition.h>
#include <proto/gadtools.h>
#include <proto/graphics.h>
#include <dos/rdargs.h>

#include <stdio.h>
#include <string.h>

static const char *VERSTRING = "$VER: AmiSMB 1.0 (27.12.2026) SMB 2/3 Share Mounter";

/* Reserve a generous stack for SMB2/3 crypto and NTLMv2 auth */
long __stack = 32768;

struct IntuitionBase *IntuitionBase = NULL;
struct Library *GadToolsBase = NULL;
struct GfxBase *GfxBase = NULL;

int main(int argc, char **argv)
{
    static smb_config_t cfg;
    static mount_manager_t mgr;
    const char *cfg_path = config_default_path();
    int rc = 0;

    (void)VERSTRING;
    config_init(&cfg);
    mount_mgr_init(&mgr);

    /* CLI argument parsing via ReadArgs when launched from Shell */
    if (argc > 1) {
        struct RDArgs *rda;
        LONG args[3] = { 0, 0, 0 };
        rda = ReadArgs((CONST_STRPTR)"LIST/S,CONFIG/K,TEST/K", args, NULL);
        if (rda) {
            if (args[1]) cfg_path = (const char *)args[1];
            (void)config_load(&cfg, cfg_path);

            if (args[0]) {
                int i;
                Printf((CONST_STRPTR)"AmiSMB shares (%s): %ld\n",
                       (ULONG)cfg_path, (LONG)cfg.count);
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
            Printf((CONST_STRPTR)"Usage: AmiSMB [LIST] [CONFIG=file] [TEST=device]\n");
            return 10;
        }
    } else {
        (void)config_load(&cfg, cfg_path);
    }

    (void)argv;

    IntuitionBase = (struct IntuitionBase *)OpenLibrary((CONST_STRPTR)"intuition.library", 37);
    GadToolsBase = OpenLibrary((CONST_STRPTR)"gadtools.library", 37);
    GfxBase = (struct GfxBase *)OpenLibrary((CONST_STRPTR)"graphics.library", 37);
    if (!IntuitionBase || !GadToolsBase || !GfxBase) {
        if (GfxBase) CloseLibrary((struct Library *)GfxBase);
        if (GadToolsBase) CloseLibrary(GadToolsBase);
        if (IntuitionBase) CloseLibrary((struct Library *)IntuitionBase);
        return 20;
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

    rc = run_gui(&cfg, &mgr, cfg_path);

    CloseLibrary((struct Library *)GfxBase);
    CloseLibrary(GadToolsBase);
    CloseLibrary((struct Library *)IntuitionBase);
    return rc;
}

#endif /* AMIGA */
