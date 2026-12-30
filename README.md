# AmiSMB 1.3

A standalone **Motorola 68000 AmigaOS 2.04+ SMB 2/3 Share Mounter** (`-noixemul`) with a native **Workbench GadTools GUI**, **live minimized connection telemetry**, **AmigaShell CLI**, and an **embedded AmigaDOS filesystem handler** — no separate `L:` handler file or external crypto library required.

**Hardware Verified:** Tested and verified on real Amiga hardware (**Amiga 4000 + MNT ZZ9000**) and **Synology NAS**.

## Highlights

- **Modern SMB 2/3 Protocol Support (Zero SMB1 Required)**:
  - Negotiates **SMB 2.0.2**, **SMB 2.1**, **SMB 3.0**, **SMB 3.0.2**, and **SMB 3.1.1** over Direct TCP (port `445`) via `bsdsocket.library` v4+ (Roadshow, AmiTCP, MiamiDX, WinUAE/Amiberry).
  - **SPNEGO + NTLMSSP (NTLMv2)** authentication plus **Guest / Anonymous** login.
  - **Full Packet Signing**: HMAC-SHA256 for SMB 2.x and **AES-128-CMAC** (with NIST SP800-108 CTR-mode KDF and SHA-512 Preauth Integrity Hashing) for SMB 3.x — connects directly to Samba, Windows 10/11, macOS, and Synology/QNAP NAS servers.
  - **Self-Contained Pure-C Crypto**: Built-in MD4, MD5, HMAC-MD5, SHA-256, HMAC-SHA256, SHA-512, AES-128, and AES-128-CMAC.
- **Standalone Embedded AmigaDOS Filesystem Handler**:
  - Each mounted share spawns its own lightweight AmigaDOS `Process` with a dedicated `bsdsocket.library` base and registers both a DOS Device (e.g. `SMB0:`) and a Workbench Volume (e.g. `Amiga_share`).
  - Supports directory browsing (`Dir`, `List`, Workbench drawers), reading, writing, seeking, truncating, creating directories, deleting, renaming, protection/date updates, and live free/total disk space (`Info`).
- **Native GadTools GUI + Server Share Browser**:
  - Add, edit, save, test, mount, and unmount up to 16 SMB 2/3 shares (`ENVARC:AmiSMB.cfg`), with **Guest**, **Read-only**, and **Auto-mount on start** options.
  - Click **Browse** next to the `Share` field to query available disk shares directly from the server over `IPC$` DCE/RPC `SRVSVC` (`NetrShareEnum`).
- **Compact Minimize / Live Stats Monitor & Global Hide Hotkey**:
  - Click **Minimize** to collapse the window into a compact `"AmiSMB - Active Connections"` monitor displaying active mounts, negotiated SMB dialect, `RW`/`RO` mode, live RX/TX byte counters, open files, active locks, DOS packet count, and connection uptime (with **Expand** to return to the full UI).
  - **Hide to Hotkey (`commodities.library`)**: Starts unhidden showing the configurable **Hotkey** (default `ctrl alt s`, saved in `ENVARC:AmiSMB.cfg`) and a **Hide** button. Clicking **Hide** (or pressing the hotkey) closes the window completely so the app is not shown on screen at all until you press the hotkey again (or click *Show Interface* in AmigaOS `Exchange`).

## Requirements

- **AmigaOS 2.04+** (Kickstart 37+)
- **Motorola 68000** or higher CPU
- TCP/IP stack providing **`bsdsocket.library` v4+** (Roadshow, AmiTCP, MiamiDX, UAE/Amiberry)

## Usage

### Workbench / GUI Mode

Double-click **`AmiSMB`** on Workbench (or run `AmiSMB` from Shell):
1. Click **New** to create a share entry.
2. Set **Device** (e.g. `SMB0`), **Volume** (e.g. `NAS`), **Server** (IP or hostname), **Port** (`445`), **User**, and **Pass** (or check **Guest**).
3. Type the **Share** name or click **Browse** to pick from the server's available disk shares.
4. Click **Test** to verify connectivity, **Mount** to mount the drive on Workbench, **Save** to store configuration to `ENVARC:AmiSMB.cfg`, and **Minimize** to switch to the compact live connection monitor.

> **Security Note:** Because AmigaOS has no system keychain, passwords saved to `ENVARC:AmiSMB.cfg` are stored in plain text. Leave the password empty or use Guest mode if you prefer not to store credentials on disk.

### AmigaShell / CLI Mode

```text
AmiSMB                              Open GadTools GUI (and auto-mount shares)
AmiSMB HIDE                         Start hidden (or hide an already-running AmiSMB window)
Run >NIL: AmiSMB HIDE               Background startup in S:User-Startup (summon with hotkey)
AmiSMB SHOW                         Pop up an already-running hidden AmiSMB window
AmiSMB QUIT                         Cleanly unmount all shares and exit running AmiSMB
AmiSMB HOTKEY="ctrl alt s"          Override the global hide/show hotkey
AmiSMB LIST                         List configured shares from ENVARC:AmiSMB.cfg
AmiSMB CONFIG=S:AmiSMB.cfg LIST     Use a custom configuration file path
AmiSMB TEST=SMB0                    Test SMB 2/3 connection for a configured share
```

## Building & Testing

Cross-compiled with `m68k-amigaos-gcc` (`-m68000 -O2 -noixemul`):

```sh
make clean && make && make test
```
