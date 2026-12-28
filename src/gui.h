#ifndef AMISMB_GUI_H
#define AMISMB_GUI_H

#include "config.h"

#ifdef AMIGA
#include "handler.h"

/* Initialize AmigaOS Commodities broker & global hotkey before auto-mounting.
 * Sets *is_duplicate = 1 if another AmiSMB instance is already running (and notifies it to pop up).
 */
int gui_cx_init(const char *hotkey, int *is_duplicate);
void gui_cx_cleanup(void);

int run_gui(smb_config_t *cfg, mount_manager_t *mgr, const char *cfg_path);

#endif /* AMIGA */

#endif /* AMISMB_GUI_H */
