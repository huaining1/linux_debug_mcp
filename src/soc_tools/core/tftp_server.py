"""纯 Python 临时 TFTP 服务端（完整实现 RFC 1350 及 RFC 2347/2348/2349 扩展协商）。

专为嵌入式 BusyBox `tftp` 客户端优化：
- 支持 RRQ（电脑 -> 板子）与 WRQ（板子 -> 电脑）双向传输；
- 支持 OACK 选项协商（`blksize` 大块提速、`tsize`、`timeout`）；
- 支持 16 位块号回绕（65535 -> 0），突破标准 32MB 文件大小限制；
- 自动探测连通目标设备的本机网卡 IP，无需手工在多网卡中切换；
- 每次传输仅暴露指定的单个文件名，传完立即关闭 UDP 端口，零常驻安全隐患。
"""

from __future__ import annotations

import logging
import os
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

logger = logging.getLogger(__name__)

# TFTP 操作码定义（RFC 1350 + RFC 2347）
OP_RRQ = 1    # 读请求（客户端从服务端下载）
OP_WRQ = 2    # 写请求（客户端向服务端上传）
OP_DATA = 3   # 数据块
OP_ACK = 4    # 确认包
OP_ERROR = 5  # 错误包
OP_OACK = 6   # 选项协商确认包

# TFTP 标准错误码
ERR_UNDEFINED = 0
ERR_FILE_NOT_FOUND = 1
ERR_ACCESS_VIOLATION = 2
ERR_DISK_FULL = 3
ERR_ILLEGAL_OP = 4
ERR_UNKNOWN_TID = 5
ERR_FILE_EXISTS = 6
ERR_NO_SUCH_USER = 7
ERR_BAD_OPTION = 8

DEFAULT_BLKSIZE = 512
MIN_BLKSIZE = 8
MAX_BLKSIZE = 65464


class TftpServerError(RuntimeError):
    """临时 TFTP 服务端启动或传输过程中发生错误时抛出。"""


def detect_local_ip_for_target(target_ip: str) -> str:
    """利用 UDP 路由探测，自动识别本机用于访问目标设备 IP 的出口网卡地址。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target_ip, 23))
        local_ip = sock.getsockname()[0]
        if local_ip and local_ip != "0.0.0.0":
            return local_ip
    except OSError as exc:
        raise TftpServerError(
            f"Cannot determine local network interface IP to reach {target_ip}: {exc}"
        ) from exc
    finally:
        sock.close()
    raise TftpServerError(f"Could not detect a valid local IP to reach {target_ip}")


def _build_error_packet(code: int, message: str) -> bytes:
    """构造 TFTP ERROR 报文。"""
    return struct.pack("!HH", OP_ERROR, code) + message.encode("ascii", errors="replace") + b"\x00"


def _build_oack_packet(options: dict[str, str]) -> bytes:
    """构造 TFTP OACK 选项协商响应报文。"""
    parts = [struct.pack("!H", OP_OACK)]
    for k, v in options.items():
        parts.append(k.encode("ascii") + b"\x00" + v.encode("ascii") + b"\x00")
    return b"".join(parts)


def _parse_request_packet(payload: bytes) -> tuple[str, str, dict[str, str]]:
    """解析 RRQ/WRQ 报文体（不含前 2 字节操作码），返回 `(文件名, 传输模式, 协商选项字典)`。"""
    fields = payload.split(b"\x00")
    if fields and fields[-1] == b"":
        fields = fields[:-1]
    if len(fields) < 2:
        raise ValueError("Malformed TFTP RRQ/WRQ packet: missing filename or mode")
    filename = fields[0].decode("utf-8", errors="replace")
    mode = fields[1].decode("ascii", errors="replace").lower()
    options: dict[str, str] = {}
    opt_fields = fields[2:]
    for i in range(0, len(opt_fields) - 1, 2):
        key = opt_fields[i].decode("ascii", errors="replace").lower()
        val = opt_fields[i + 1].decode("ascii", errors="replace")
        if key:
            options[key] = val
    return filename, mode, options


@dataclass
class TransferStats:
    """单次 TFTP 文件传输的统计信息与完成同步事件。"""

    direction: Literal["rrq", "wrq"]
    filename: str
    peer_ip: str = ""
    bytes_transferred: int = 0
    block_size: int = DEFAULT_BLKSIZE
    retransmits: int = 0
    duration_sec: float = 0.0
    completed: bool = False
    error: str | None = None
    _done_event: threading.Event = field(default_factory=threading.Event, repr=False)

    def wait(self, timeout: float) -> bool:
        """阻塞等待后台传输线程结束。"""
        return self._done_event.wait(timeout=timeout)


class EphemeralTftpServer:
    """单次传输专用的临时 TFTP 服务端上下文管理器。

    用法示例：
        with EphemeralTftpServer(bind_ip, port, mode="serve", remote_name="app", local_path=path) as srv:
            # 通过 Telnet 在板子上执行 tftp -g -r app -l /tmp/app <srv.bind_ip> <srv.port>
            ...
    """

    def __init__(
        self,
        bind_ip: str,
        port: int,
        *,
        mode: Literal["serve", "receive"],
        remote_name: str,
        local_path: Path,
        retransmit_timeout: float = 2.0,
        max_retries: int = 6,
    ) -> None:
        self.bind_ip = bind_ip
        self.requested_port = port
        self.port: int = port
        self.mode = mode
        # 仅保留纯文件名，杜绝目录穿越
        self.remote_name = os.path.basename(remote_name.strip("/\\"))
        self.local_path = Path(local_path)
        self.retransmit_timeout = retransmit_timeout
        self.max_retries = max_retries

        self._listen_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._worker_threads: list[threading.Thread] = []
        self.stats = TransferStats(
            direction="rrq" if mode == "serve" else "wrq",
            filename=self.remote_name,
        )

        if self.mode == "serve" and not self.local_path.is_file():
            raise TftpServerError(f"Local file to serve does not exist: {self.local_path}")

    def __enter__(self) -> EphemeralTftpServer:
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def start(self) -> None:
        """绑定 UDP 监听端口并启动后台请求分发线程。"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((self.bind_ip, self.requested_port))
        except OSError as exc:
            sock.close()
            hint = ""
            if self.requested_port == 69:
                hint = (
                    " (Port 69 may already be in use by TFTPSvr.exe/tftpd64.exe or require privileges. "
                    "Set tftp.port: 0 in devices.yaml to use an automatic free high port.)"
                )
            raise TftpServerError(
                f"Failed to bind TFTP UDP socket on {self.bind_ip}:{self.requested_port}: {exc}{hint}"
            ) from exc

        sock.settimeout(0.25)
        self._listen_sock = sock
        # 当 requested_port=0 时获取操作系统实际分配的空闲高端口号
        self.port = sock.getsockname()[1]
        self._stop_event.clear()

        self._thread = threading.Thread(
            target=self._serve_loop,
            name=f"tftp-listen-{self.port}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        """停止监听并等待工作线程回收。"""
        self._stop_event.set()
        if self._listen_sock is not None:
            try:
                self._listen_sock.close()
            except OSError:
                pass
            self._listen_sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        for t in self._worker_threads:
            if t.is_alive():
                t.join(timeout=2.0)

    def _serve_loop(self) -> None:
        """主监听循环：接收初始 RRQ/WRQ 报文并校验文件名权限，派生独立传输线程。"""
        assert self._listen_sock is not None
        while not self._stop_event.is_set():
            try:
                packet, peer = self._listen_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(packet) < 4:
                continue
            opcode = struct.unpack("!H", packet[:2])[0]
            try:
                req_file, req_mode, options = _parse_request_packet(packet[2:])
            except ValueError as exc:
                self._send_quick_error(peer, ERR_ILLEGAL_OP, str(exc))
                continue

            req_base = os.path.basename(req_file.replace("\\", "/").lstrip("/"))

            if req_mode not in ("octet", "netascii"):
                self._send_quick_error(peer, ERR_ILLEGAL_OP, f"Unsupported mode: {req_mode}")
                continue

            if opcode == OP_RRQ:
                if self.mode != "serve":
                    self._send_quick_error(peer, ERR_ACCESS_VIOLATION, "Server is in receive-only mode")
                    continue
                if req_base != self.remote_name:
                    self._send_quick_error(peer, ERR_FILE_NOT_FOUND, f"File not found: {req_base}")
                    continue
                t = threading.Thread(
                    target=self._handle_rrq,
                    args=(peer, options),
                    name=f"tftp-rrq-{peer[0]}",
                    daemon=True,
                )
                self._worker_threads.append(t)
                t.start()
            elif opcode == OP_WRQ:
                if self.mode != "receive":
                    self._send_quick_error(peer, ERR_ACCESS_VIOLATION, "Server is in serve-only mode")
                    continue
                if req_base != self.remote_name:
                    self._send_quick_error(peer, ERR_ACCESS_VIOLATION, f"Unexpected upload filename: {req_base}")
                    continue
                t = threading.Thread(
                    target=self._handle_wrq,
                    args=(peer, options),
                    name=f"tftp-wrq-{peer[0]}",
                    daemon=True,
                )
                self._worker_threads.append(t)
                t.start()
            else:
                self._send_quick_error(peer, ERR_ILLEGAL_OP, f"Unexpected opcode {opcode}")

    def _send_quick_error(self, peer: tuple[str, int], code: int, msg: str) -> None:
        if self._listen_sock is not None:
            try:
                self._listen_sock.sendto(_build_error_packet(code, msg), peer)
            except OSError:
                pass

    def _negotiate_options(
        self, client_opts: dict[str, str], *, file_size: int | None
    ) -> tuple[dict[str, str], int, float]:
        """根据客户端携带的扩展参数协商 blksize、timeout 与 tsize。"""
        oack: dict[str, str] = {}
        blksize = DEFAULT_BLKSIZE
        timeout = self.retransmit_timeout

        if "blksize" in client_opts:
            try:
                req_bs = int(client_opts["blksize"])
                blksize = max(MIN_BLKSIZE, min(MAX_BLKSIZE, req_bs))
                oack["blksize"] = str(blksize)
            except ValueError:
                pass

        if "timeout" in client_opts:
            try:
                req_to = int(client_opts["timeout"])
                if 1 <= req_to <= 255:
                    timeout = float(req_to)
                    oack["timeout"] = str(req_to)
            except ValueError:
                pass

        if "tsize" in client_opts:
            if file_size is not None:
                oack["tsize"] = str(file_size)
            else:
                oack["tsize"] = client_opts["tsize"]

        return oack, blksize, timeout

    def _handle_rrq(self, peer: tuple[str, int], client_opts: dict[str, str]) -> None:
        """处理 RRQ 下载请求：将本地文件按块发送给目标板。"""
        t0 = time.monotonic()
        self.stats.peer_ip = peer[0]
        # 按 RFC 1350 规定使用独立临时端口（TID）进行本次数据交互
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((self.bind_ip, 0))
            file_data = self.local_path.read_bytes()
            oack, blksize, timeout = self._negotiate_options(client_opts, file_size=len(file_data))
            self.stats.block_size = blksize
            sock.settimeout(timeout)

            # RFC 2347：若存在协商选项，先发 OACK 并等待客户端回复 ACK(0)
            if oack:
                oack_pkt = _build_oack_packet(oack)
                if not self._send_and_wait_ack(sock, peer, oack_pkt, expected_block=0):
                    raise TftpServerError("Timed out waiting for ACK(0) after OACK")

            offset = 0
            block_num = 1
            sent_bytes = 0

            while True:
                chunk = file_data[offset : offset + blksize]
                data_pkt = struct.pack("!HH", OP_DATA, block_num) + chunk
                if not self._send_and_wait_ack(sock, peer, data_pkt, expected_block=block_num):
                    raise TftpServerError(f"Timed out waiting for ACK({block_num}) from {peer[0]}")

                sent_bytes += len(chunk)
                offset += len(chunk)
                self.stats.bytes_transferred = sent_bytes

                # RFC 1350：当发送数据长度小于 blksize（含正好整除时的 0 字节尾包）时传输结束
                if len(chunk) < blksize:
                    break
                # 16 位无符号块号回绕，兼容 >32MB 大文件
                block_num = (block_num + 1) & 0xFFFF

            self.stats.completed = True
            self.stats.duration_sec = round(time.monotonic() - t0, 3)
        except Exception as exc:
            self.stats.error = str(exc)
            logger.warning("TFTP RRQ error (%s): %s", peer, exc)
        finally:
            sock.close()
            self.stats._done_event.set()

    def _send_and_wait_ack(
        self,
        sock: socket.socket,
        peer: tuple[str, int],
        packet: bytes,
        *,
        expected_block: int,
    ) -> bool:
        """发送数据包并等待目标块号 ACK；忽略重复旧 ACK（防止 RFC 1123 巫师学徒效应）。"""
        for attempt in range(self.max_retries + 1):
            if self._stop_event.is_set():
                return False
            sock.sendto(packet, peer)
            if attempt > 0:
                self.stats.retransmits += 1

            attempt_deadline = time.monotonic() + (sock.gettimeout() or self.retransmit_timeout)
            while True:
                rem = attempt_deadline - time.monotonic()
                if rem <= 0:
                    break
                sock.settimeout(rem)
                try:
                    resp, rpeer = sock.recvfrom(1024)
                except socket.timeout:
                    break

                if rpeer != peer:
                    sock.sendto(_build_error_packet(ERR_UNKNOWN_TID, "Unknown TID"), rpeer)
                    continue

                if len(resp) < 4:
                    continue
                op, blk = struct.unpack("!HH", resp[:4])
                if op == OP_ACK and blk == expected_block:
                    return True
                if op == OP_ERROR:
                    err_msg = resp[4:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    raise TftpServerError(f"Client reported TFTP error {blk}: {err_msg}")
                # 收到旧块号的重复 ACK 时直接忽略，等待真正匹配的 ACK 或超时重传
        return False

    def _handle_wrq(self, peer: tuple[str, int], client_opts: dict[str, str]) -> None:
        """处理 WRQ 上传请求：接收板子上传的文件并原子写入本地目标路径。"""
        t0 = time.monotonic()
        self.stats.peer_ip = peer[0]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 先写入临时分片文件，全部接收完成后再原子替换，防止半截文件污染目标
        tmp_path = self.local_path.with_suffix(self.local_path.suffix + ".tftp_part")
        try:
            sock.bind((self.bind_ip, 0))
            self.local_path.parent.mkdir(parents=True, exist_ok=True)
            oack, blksize, timeout = self._negotiate_options(client_opts, file_size=None)
            self.stats.block_size = blksize
            sock.settimeout(timeout)

            # 有选项协商时回复 OACK（等同 ACK(0)），否则直接回复 ACK(0)
            initial_ack = _build_oack_packet(oack) if oack else struct.pack("!HH", OP_ACK, 0)
            last_ack_pkt = initial_ack
            expected_block = 1
            received_bytes = 0

            with tmp_path.open("wb") as fh:
                sock.sendto(last_ack_pkt, peer)
                retries = 0

                while True:
                    if self._stop_event.is_set():
                        raise TftpServerError("TFTP server stopped before upload completed")
                    try:
                        pkt, rpeer = sock.recvfrom(blksize + 64)
                    except socket.timeout:
                        retries += 1
                        if retries > self.max_retries:
                            raise TftpServerError(
                                f"Timed out waiting for DATA({expected_block}) from {peer[0]}"
                            )
                        self.stats.retransmits += 1
                        sock.sendto(last_ack_pkt, peer)
                        continue

                    if rpeer != peer:
                        sock.sendto(_build_error_packet(ERR_UNKNOWN_TID, "Unknown TID"), rpeer)
                        continue

                    if len(pkt) < 4:
                        continue
                    op, blk = struct.unpack("!HH", pkt[:4])
                    if op == OP_ERROR:
                        err_msg = pkt[4:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                        raise TftpServerError(f"Client reported TFTP error {blk}: {err_msg}")
                    if op != OP_DATA:
                        continue

                    prev_block = (expected_block - 1) & 0xFFFF
                    if blk == prev_block:
                        # 上一个 ACK 丢失导致客户端重发上一块数据：仅重发 ACK，不重复写入
                        self.stats.retransmits += 1
                        sock.sendto(last_ack_pkt, peer)
                        continue
                    if blk != expected_block:
                        continue

                    retries = 0
                    data = pkt[4:]
                    fh.write(data)
                    received_bytes += len(data)
                    self.stats.bytes_transferred = received_bytes

                    last_ack_pkt = struct.pack("!HH", OP_ACK, blk)
                    sock.sendto(last_ack_pkt, peer)

                    if len(data) < blksize:
                        # 收到末块后短暂驻留，防末包 ACK 丢包导致板端报错
                        self._linger_final_ack(sock, peer, blk, last_ack_pkt)
                        break

                    expected_block = (expected_block + 1) & 0xFFFF

            os.replace(tmp_path, self.local_path)
            self.stats.completed = True
            self.stats.duration_sec = round(time.monotonic() - t0, 3)
        except Exception as exc:
            self.stats.error = str(exc)
            logger.warning("TFTP WRQ error (%s): %s", peer, exc)
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
        finally:
            sock.close()
            self.stats._done_event.set()

    def _linger_final_ack(
        self, sock: socket.socket, peer: tuple[str, int], final_block: int, ack_pkt: bytes
    ) -> None:
        """接收末块后短时等待，若客户端未收到最后一个 ACK 而重传则补发。"""
        sock.settimeout(0.2)
        end = time.monotonic() + 0.4
        while time.monotonic() < end:
            try:
                pkt, rpeer = sock.recvfrom(65536)
            except socket.timeout:
                break
            except OSError:
                break
            if rpeer == peer and len(pkt) >= 4:
                op, blk = struct.unpack("!HH", pkt[:4])
                if op == OP_DATA and blk == final_block:
                    sock.sendto(ack_pkt, peer)
