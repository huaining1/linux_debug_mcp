"""内置临时 TFTP 服务端真实 UDP Socket 测试（覆盖 RRQ/WRQ、OACK、边界块大小与非法访问拦截）。"""

from __future__ import annotations

import socket
import struct
from pathlib import Path

from soc_tools.core.tftp_server import (
    OP_ACK,
    OP_DATA,
    OP_ERROR,
    OP_OACK,
    OP_RRQ,
    OP_WRQ,
    EphemeralTftpServer,
)


def _udp_tftp_get(
    server_ip: str,
    server_port: int,
    filename: str,
    *,
    blksize: int | None = None,
    tsize: bool = False,
) -> bytes:
    """模拟 BusyBox `tftp -g` 客户端执行真实 UDP 下载。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    try:
        pkt = struct.pack("!H", OP_RRQ) + filename.encode() + b"\x00octet\x00"
        if blksize is not None:
            pkt += b"blksize\x00" + str(blksize).encode() + b"\x00"
        if tsize:
            pkt += b"tsize\x000\x00"
        sock.sendto(pkt, (server_ip, server_port))

        eff_blksize = 512
        out = bytearray()
        expected_blk = 1
        peer = None

        while True:
            resp, rpeer = sock.recvfrom(65536)
            peer = rpeer
            op = struct.unpack("!H", resp[:2])[0]
            if op == OP_ERROR:
                code = struct.unpack("!H", resp[2:4])[0]
                msg = resp[4:].split(b"\x00", 1)[0].decode()
                raise RuntimeError(f"TFTP ERROR {code}: {msg}")
            if op == OP_OACK:
                fields = resp[2:].split(b"\x00")
                opts = {fields[i].decode(): fields[i + 1].decode() for i in range(0, len(fields) - 1, 2) if fields[i]}
                if "blksize" in opts:
                    eff_blksize = int(opts["blksize"])
                sock.sendto(struct.pack("!HH", OP_ACK, 0), peer)
                continue
            assert op == OP_DATA
            blk = struct.unpack("!H", resp[2:4])[0]
            assert blk == expected_blk
            data = resp[4:]
            out.extend(data)
            sock.sendto(struct.pack("!HH", OP_ACK, blk), peer)
            if len(data) < eff_blksize:
                break
            expected_blk = (expected_blk + 1) & 0xFFFF
        return bytes(out)
    finally:
        sock.close()


def _udp_tftp_put(
    server_ip: str,
    server_port: int,
    filename: str,
    payload: bytes,
    *,
    blksize: int | None = None,
    duplicate_block_1: bool = False,
) -> None:
    """模拟 BusyBox `tftp -p` 客户端执行真实 UDP 上传（可选注入重复块测试重传去重）。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)
    try:
        pkt = struct.pack("!H", OP_WRQ) + filename.encode() + b"\x00octet\x00"
        if blksize is not None:
            pkt += b"blksize\x00" + str(blksize).encode() + b"\x00"
        sock.sendto(pkt, (server_ip, server_port))

        resp, peer = sock.recvfrom(4096)
        op = struct.unpack("!H", resp[:2])[0]
        eff_blksize = 512
        if op == OP_OACK:
            fields = resp[2:].split(b"\x00")
            opts = {fields[i].decode(): fields[i + 1].decode() for i in range(0, len(fields) - 1, 2) if fields[i]}
            if "blksize" in opts:
                eff_blksize = int(opts["blksize"])
        else:
            assert op == OP_ACK
            assert struct.unpack("!H", resp[2:4])[0] == 0

        offset = 0
        blk = 1
        sent_dup = False
        while True:
            chunk = payload[offset : offset + eff_blksize]
            data_pkt = struct.pack("!HH", OP_DATA, blk) + chunk
            sock.sendto(data_pkt, peer)
            ack, _ = sock.recvfrom(1024)
            assert struct.unpack("!HH", ack[:4]) == (OP_ACK, blk)

            # 模拟 ACK 丢包导致客户端重发第 1 块数据，验证服务端不重复写盘
            if duplicate_block_1 and blk == 1 and not sent_dup:
                sent_dup = True
                sock.sendto(data_pkt, peer)
                ack2, _ = sock.recvfrom(1024)
                assert struct.unpack("!HH", ack2[:4]) == (OP_ACK, blk)

            offset += len(chunk)
            if len(chunk) < eff_blksize:
                break
            blk = (blk + 1) & 0xFFFF
    finally:
        sock.close()


def test_tftp_rrq_standard_and_oack(tmp_path: Path) -> None:
    """测试 RRQ 下载及 blksize=4096 + tsize 协商。"""
    src = tmp_path / "app.bin"
    payload = bytes(range(256)) * 50  # 12800 字节
    src.write_bytes(payload)

    with EphemeralTftpServer("127.0.0.1", 0, mode="serve", remote_name="app.bin", local_path=src) as srv:
        got = _udp_tftp_get("127.0.0.1", srv.port, "app.bin", blksize=4096, tsize=True)
        assert got == payload
        assert srv.stats.wait(2.0)
        assert srv.stats.completed
        assert srv.stats.block_size == 4096
        assert srv.stats.bytes_transferred == len(payload)


def test_tftp_rrq_exact_multiple_of_blksize_and_empty_file(tmp_path: Path) -> None:
    """测试文件长度恰好为 blksize 整数倍（需追加 0 字节尾包）以及 0 字节空文件边界场景。"""
    exact = tmp_path / "exact.bin"
    exact_data = b"A" * 1024
    exact.write_bytes(exact_data)
    with EphemeralTftpServer("127.0.0.1", 0, mode="serve", remote_name="exact.bin", local_path=exact) as srv:
        got = _udp_tftp_get("127.0.0.1", srv.port, "exact.bin")
        assert got == exact_data

    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with EphemeralTftpServer("127.0.0.1", 0, mode="serve", remote_name="empty.bin", local_path=empty) as srv:
        got = _udp_tftp_get("127.0.0.1", srv.port, "empty.bin")
        assert got == b""


def test_tftp_wrq_with_oack_and_duplicate_block(tmp_path: Path) -> None:
    """测试 WRQ 上传、blksize 协商及重复数据包容错去重。"""
    dst = tmp_path / "uploaded.log"
    payload = b"hello-soc-log\n" * 400
    with EphemeralTftpServer("127.0.0.1", 0, mode="receive", remote_name="uploaded.log", local_path=dst) as srv:
        _udp_tftp_put("127.0.0.1", srv.port, "uploaded.log", payload, blksize=1468, duplicate_block_1=True)
        assert srv.stats.wait(2.0)
        assert srv.stats.completed
    assert dst.read_bytes() == payload


def test_tftp_rejects_unauthorized_filename(tmp_path: Path) -> None:
    """验证单文件临时服务端拒绝访问非授权文件名。"""
    src = tmp_path / "allowed.bin"
    src.write_bytes(b"secret")
    with EphemeralTftpServer("127.0.0.1", 0, mode="serve", remote_name="allowed.bin", local_path=src) as srv:
        try:
            _udp_tftp_get("127.0.0.1", srv.port, "other.bin")
            assert False, "Expected TFTP ERROR for unauthorized filename"
        except RuntimeError as exc:
            assert "TFTP ERROR 1" in str(exc)
