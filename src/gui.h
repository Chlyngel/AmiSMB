#ifndef AMISMB_GUI_H
#define AMISMB_GUI_H

#include "config.h"

#ifdef AMIGA
#include "handler.h"

#define AMISMB_IPC_HIDE 1
#define AMISMB_IPC_SHOW 2
#define AMISMB_IPC_QUIT 3

/* Send an IPC command to an already-running AmiSMB instance ("AmiSMB.ctrl").
 * Returns 0 if a running instance received and acknowledged the command, -1 if none running.
 */
int gui_send_ipc(int cmd);

/* Initialize AmigaOS Commodities broker, IPC control port & global hotkey before auto-mounting.
 * Sets *is_duplicate = 1 if another AmiSMB instance is already running (and notifies it to pop up).
 */
int gui_cx_init(const char *hotkey, int *is_duplicate);
void gui_cx_cleanup(void);

int run_gui(smb_config_t *cfg, mount_manager_t *mgr, const char *cfg_path, int start_hidden);

#endif /* AMIGA */

#endif /* AMISMB_GUI_H */
