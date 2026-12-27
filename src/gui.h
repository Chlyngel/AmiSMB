#ifndef AMISMB_GUI_H
#define AMISMB_GUI_H

#include "config.h"

#ifdef AMIGA
#include "handler.h"

int run_gui(smb_config_t *cfg, mount_manager_t *mgr, const char *cfg_path);

#endif /* AMIGA */

#endif /* AMISMB_GUI_H */
