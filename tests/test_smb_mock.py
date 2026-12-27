#!/usr/bin/env python3
"""Minimal local mock SMB 3.1.1 server to test AmiSMB's C SMB2/3 client end-to-end."""
import socket
import struct
import subprocess
import sys
import threading

SMB2_HDR = 64
STATUS_SUCCESS = 0x00000000
STATUS_MORE_PROCESSING_REQUIRED = 0xC0000016
STATUS_NO_MORE_FILES = 0x80000006

def recv_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data

def make_hdr(cmd, msg_id, status=0, session_id=1, tree_id=1):
    hdr = bytearray(SMB2_HDR)
    hdr[0:4] = b"\xfeSMB"
    struct.pack_into("<H", hdr, 4, SMB2_HDR)
    struct.pack_into("<I", hdr, 8, status)
    struct.pack_into("<H", hdr, 12, cmd)
    struct.pack_into("<H", hdr, 14, 1)
    struct.pack_into("<I", hdr, 16, 1)  # server-to-client flag
    struct.pack_into("<Q", hdr, 24, msg_id)
    struct.pack_into("<I", hdr, 36, tree_id)
    struct.pack_into("<Q", hdr, 40, session_id)
    return bytes(hdr)

def send_pkt(conn, pkt):
    conn.sendall(struct.pack(">I", len(pkt)) + pkt)

def build_dir_entry(name, is_dir, size, next_off=0):
    u16 = name.encode("utf-16le")
    ent = bytearray(94 + len(u16))
    struct.pack_into("<I", ent, 0, next_off)
    struct.pack_into("<Q", ent, 40, size)
    struct.pack_into("<I", ent, 56, 0x10 if is_dir else 0x80)
    struct.pack_into("<I", ent, 60, len(u16))
    ent[94:94 + len(u16)] = u16
    return bytes(ent)

def handle_client(conn):
    dir_sent = False
    while True:
        nb = recv_exact(conn, 4)
        if not nb:
            break
        plen = struct.unpack(">I", nb)[0] & 0x00FFFFFF
        pkt = recv_exact(conn, plen)
        if not pkt or pkt[0:4] != b"\xfeSMB":
            break
        cmd = struct.unpack_from("<H", pkt, 12)[0]
        msg_id = struct.unpack_from("<Q", pkt, 24)[0]

        if cmd == 0x0000:  # NEGOTIATE
            body = bytearray(65)
            struct.pack_into("<H", body, 0, 65)
            struct.pack_into("<H", body, 2, 1)       # signing enabled
            struct.pack_into("<H", body, 4, 0x0311)  # SMB 3.1.1
            struct.pack_into("<I", body, 28, 65536)
            struct.pack_into("<I", body, 32, 65536)
            struct.pack_into("<I", body, 36, 65536)
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 0, 0) + bytes(body))
        elif cmd == 0x0001:  # SESSION_SETUP
            if b"NTLMSSP\x00\x01\x00\x00\x00" in pkt:
                chal = bytearray(48)
                chal[0:8] = b"NTLMSSP\x00"
                struct.pack_into("<I", chal, 8, 2)
                chal[24:32] = b"\x01\x02\x03\x04\x05\x06\x07\x08"
                body = bytearray(8 + len(chal))
                struct.pack_into("<H", body, 0, 9)
                struct.pack_into("<H", body, 4, SMB2_HDR + 8)
                struct.pack_into("<H", body, 6, len(chal))
                body[8:] = chal
                send_pkt(conn, make_hdr(cmd, msg_id, STATUS_MORE_PROCESSING_REQUIRED, 42, 0) + bytes(body))
            else:
                body = bytearray(8)
                struct.pack_into("<H", body, 0, 9)
                send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 0) + bytes(body))
        elif cmd == 0x0003:  # TREE_CONNECT
            body = bytearray(16)
            struct.pack_into("<H", body, 0, 16)
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
        elif cmd == 0x000D:  # ECHO
            body = struct.pack("<HH", 4, 0)
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + body)
        elif cmd == 0x0005:  # CREATE
            body = bytearray(89)
            struct.pack_into("<H", body, 0, 89)
            struct.pack_into("<Q", body, 48, 21)
            struct.pack_into("<I", body, 56, 0x80)
            body[64:72] = b"\x01" * 8
            body[72:80] = b"\x02" * 8
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
            dir_sent = False
        elif cmd == 0x000E:  # QUERY_DIRECTORY
            if dir_sent:
                send_pkt(conn, make_hdr(cmd, msg_id, STATUS_NO_MORE_FILES, 42, 7) + struct.pack("<HH", 9, 0))
            else:
                e1 = build_dir_entry("hello.txt", False, 21)
                e1 = struct.pack("<I", len(e1)) + e1[4:]
                e2 = build_dir_entry("Docs", True, 0, 0)
                data = e1 + e2
                body = bytearray(8 + len(data))
                struct.pack_into("<H", body, 0, 9)
                struct.pack_into("<H", body, 2, SMB2_HDR + 8)
                struct.pack_into("<I", body, 4, len(data))
                body[8:] = data
                send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
                dir_sent = True
        elif cmd == 0x0010:  # QUERY_INFO (FS_FULL_SIZE_INFO)
            info = struct.pack("<QQQII", 100000, 75000, 75000, 8, 512)
            body = bytearray(8 + len(info))
            struct.pack_into("<H", body, 0, 9)
            struct.pack_into("<H", body, 2, SMB2_HDR + 8)
            struct.pack_into("<I", body, 4, len(info))
            body[8:] = info
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
        elif cmd == 0x0008:  # READ
            payload = b"Hello from SMB 3.1.1!"
            body = bytearray(16 + len(payload))
            struct.pack_into("<H", body, 0, 17)
            body[2] = SMB2_HDR + 16
            struct.pack_into("<I", body, 4, len(payload))
            body[16:] = payload
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
        elif cmd == 0x0009:  # WRITE
            wlen = struct.unpack_from("<I", pkt, SMB2_HDR + 4)[0]
            body = bytearray(16)
            struct.pack_into("<H", body, 0, 17)
            struct.pack_into("<I", body, 4, wlen)
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
        elif cmd in (0x0006, 0x0011, 0x0004, 0x0002):  # CLOSE, SET_INFO, TREE_DISC, LOGOFF
            body = bytearray(60 if cmd == 0x0006 else 4)
            struct.pack_into("<H", body, 0, 60 if cmd == 0x0006 else 4)
            send_pkt(conn, make_hdr(cmd, msg_id, STATUS_SUCCESS, 42, 7) + bytes(body))
            if cmd == 0x0002:
                break
        else:
            send_pkt(conn, make_hdr(cmd, msg_id, 0xC0000002, 42, 7) + struct.pack("<HH", 9, 0))
    conn.close()

def main():
    bin_path = sys.argv[1]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    t = threading.Thread(target=lambda: handle_client(srv.accept()[0]), daemon=True)
    t.start()

    res = subprocess.run([bin_path, "--server", str(port)])
    t.join(timeout=2)
    srv.close()
    sys.exit(res.returncode)

if __name__ == "__main__":
    main()
