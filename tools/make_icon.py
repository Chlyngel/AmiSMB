#!/usr/bin/env python3
"""Generate a clean classic 4-color AmigaOS Workbench .info icon for AmiSMB."""
import struct
import sys

def build_planar_icon(width, height, is_drawer=False):
    # 2 bitplanes (4 colors: 0=grey bg, 1=black, 2=white, 3=blue)
    words_per_row = (width + 15) // 16
    row_bytes = words_per_row * 2
    plane0 = bytearray(row_bytes * height)
    plane1 = bytearray(row_bytes * height)

    def px(x, y, c):
        if 0 <= x < width and 0 <= y < height:
            bi = y * row_bytes + (x // 8)
            bit = 7 - (x % 8)
            if c & 1:
                plane0[bi] |= (1 << bit)
            if c & 2:
                plane1[bi] |= (1 << bit)

    def rect(x0, y0, x1, y1, c):
        for y in range(y0, y1 + 1):
            for x in range(x0, x1 + 1):
                px(x, y, c)

    def box(x0, y0, x1, y1, c):
        for x in range(x0, x1 + 1):
            px(x, y0, c)
            px(x, y1, c)
        for y in range(y0, y1 + 1):
            px(x0, y, c)
            px(x1, y, c)

    if is_drawer:
        # Classic Workbench drawer icon
        rect(4, 6, 18, 9, 2)
        box(4, 6, 18, 9, 1)
        rect(3, 9, width - 4, height - 4, 3)
        box(3, 9, width - 4, height - 4, 1)
        rect(5, 11, width - 6, 14, 2)
        rect(16, 18, width - 17, 20, 1)
    else:
        # Networked drive icon: server box + blue drive + network link line
        rect(4, 4, 43, 25, 2)
        box(4, 4, 43, 25, 1)
        rect(7, 7, 40, 13, 3)
        box(7, 7, 40, 13, 1)
        # LED lights
        rect(10, 9, 12, 11, 2)
        rect(15, 9, 17, 11, 2)
        # Drive slot
        rect(10, 17, 37, 21, 1)
        rect(12, 18, 35, 19, 0)
        # Network cable down to bottom bar
        rect(23, 26, 24, 31, 1)
        rect(6, 30, 41, 31, 3)
        rect(18, 29, 29, 32, 1)
        rect(20, 30, 27, 31, 2)

    img_data = bytes(plane0) + bytes(plane1)
    return img_data, width, height, 2

def write_info(path, is_drawer=False):
    w, h = 48, 36
    img_data, iw, ih, depth = build_planar_icon(w, h, is_drawer=is_drawer)

    # DiskObject header (78 bytes)
    # do_Magic = 0xE310, do_Version = 1
    do_type = 2 if is_drawer else 3  # WBDRAWER=2, WBTOOL=3
    hdr = bytearray(78)
    struct.pack_into(">HH", hdr, 0, 0xE310, 1)       # Magic, Version
    # Gadget struct (44 bytes at offset 4)
    struct.pack_into(">HHHH", hdr, 4 + 4, 0, 0, w, h)  # Left, Top, Width, Height
    struct.pack_into(">H", hdr, 4 + 12, 0x0005)        # GFLG_GADGIMAGE | GFLG_GADGHCOMP
    struct.pack_into(">I", hdr, 4 + 18, 1)             # GadgetRender non-null marker
    struct.pack_into(">B", hdr, 48, do_type)           # do_Type
    struct.pack_into(">I", hdr, 50, 0)                 # do_DefaultTool (NULL)
    struct.pack_into(">I", hdr, 54, 0)                 # do_ToolTypes (NULL)
    struct.pack_into(">ii", hdr, 58, -1, -1)           # CurrentX, CurrentY (NO_ICON_POSITION)
    struct.pack_into(">I", hdr, 66, 1 if is_drawer else 0)  # do_DrawerData marker
    struct.pack_into(">I", hdr, 74, 16384)             # do_StackSize

    drawer_data = b""
    if is_drawer:
        # NewWindow (48 bytes) + CurrentX/Y + Flags/ViewModes (8 bytes) = 56 bytes
        dd = bytearray(56)
        struct.pack_into(">HHHH", dd, 0, 40, 40, 420, 200)
        drawer_data = bytes(dd)

    # Image struct (20 bytes) + planar data
    img_hdr = struct.pack(">hhhhhIIhh", 0, 0, iw, ih, depth, 1, 0, 3, 0)

    with open(path, "wb") as f:
        f.write(bytes(hdr))
        f.write(drawer_data)
        f.write(img_hdr)
        f.write(img_data)

def main():
    args = sys.argv[1:]
    is_drawer = False
    if args and args[0] == "--drawer":
        is_drawer = True
        args = args[1:]
    out = args[0] if args else "AmiSMB.info"
    write_info(out, is_drawer=is_drawer)

if __name__ == "__main__":
    main()
