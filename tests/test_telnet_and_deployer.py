"""TelnetClient、SocDeployer（push/pull/update/rollback）与 soc-tftp CLI 端到端集成测试。"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shlex
import socket
import threading
from pathlib import Path

import pytest

from soc_tools.cli.main import main as cli_main
from soc_tools.core.config import DeployConfig, ResolvedDevice, TelnetConfig, TftpConfig
from soc_tools.core.deployer import DeployError, SocDeployer
from soc_tools.core.telnet_client import (
    DO,
    IAC,
    OPT_ECHO,
    OPT_SGA,
    WILL,
    DangerousCommandError,
    TelnetAuthError,
    TelnetClient,
)
from tests.test_tftp_server import _udp_tftp_get, _udp_tftp_put


class MockBusyBoxTelnetServer:
    """基于本地 TCP Socket 的 BusyBox telnetd 仿真器（支持 IAC 协商、登录、内存文件系统与真实 UDP TFTP）。"""

    def __init__(self, username: str = "root", password: str = "t113pass") -> None:
        self.username = username
        self.password = password
        self.files: dict[str, bytes] = {}
        self.modes: dict[str, str] = {}
        self.commands_seen: list[str] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def __enter__(self) -> MockBusyBoxTelnetServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    @staticmethod
    def _strip_iac(raw: bytes) -> bytes:
        out = bytearray()
        i = 0
        while i < len(raw):
            if raw[i] == IAC and i + 2 < len(raw):
                i += 3
            else:
                out.append(raw[i])
                i += 1
        return bytes(out)

    def _read_line(self, conn: socket.socket) -> str | None:
        buf = bytearray()
        while not self._stop.is_set():
            try:
                chunk = conn.recv(1024)
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            clean = self._strip_iac(chunk)
            buf.extend(clean)
            if b"\n" in buf:
                line = buf.split(b"\n", 1)[0].rstrip(b"\r")
                return line.decode("utf-8", errors="replace")
        return None

    def _handle_conn(self, conn: socket.socket) -> None:
        conn.settimeout(0.5)
        try:
            # 模拟发送 Telnet IAC 选项协商及带 '#' 字符的欢迎横幅（测试不会误判为 Shell 提示符）
            conn.sendall(bytes([IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA, IAC, DO, 24]))
            conn.sendall(b"\r\n### Welcome to Buildroot ###\r\n")
            conn.sendall(b"buildroot login: ")
            user = self._read_line(conn)
            if user is None:
                return
            conn.sendall(b"Password: ")
            pwd = self._read_line(conn)
            if pwd is None:
                return
            if user != self.username or pwd != self.password:
                conn.sendall(b"\r\nLogin incorrect\r\nbuildroot login: ")
                return

            # 模拟 ANSI 彩色 Buildroot Shell 提示符
            prompt = b"\x1b[32mroot@buildroot\x1b[0m:/# "
            conn.sendall(b"\r\n" + prompt)

            while not self._stop.is_set():
                line = self._read_line(conn)
                if line is None:
                    break
                # 像真实 telnetd 一样回显输入命令行
                conn.sendall((line + "\r\n").encode("utf-8"))
                out = self._eval_wrapped_shell(line)
                if out:
                    conn.sendall(out.replace("\n", "\r\n").encode("utf-8"))
                conn.sendall(prompt)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _eval_wrapped_shell(self, line: str) -> str:
        """解包 TelnetClient 发送的带唯一前后分割标记的复合命令。"""
        m = re.match(
            r'^echo "__SOC_S_""([^"]+)__";\s*(.*);\s*_soc_rc=\$\?; echo \'\'; echo "__SOC_E_""\1__:\$_soc_rc"$',
            line,
        )
        if not m:
            return ""
        tok, inner_cmd = m.group(1), m.group(2)
        self.commands_seen.append(inner_cmd)
        stdout, rc = self._run_busybox_cmd(inner_cmd)
        return f"__SOC_S_{tok}__\n{stdout}\n__SOC_E_{tok}__:{rc}\n"

    def _run_busybox_cmd(self, cmd: str) -> tuple[str, int]:
        c = cmd.strip()
        if c == "uname -a":
            return "Linux buildroot 5.4.61 #1 SMP armv7l GNU/Linux\n", 0
        if c == "sync" or c.startswith("mkdir -p ") or c.startswith("sleep "):
            return "", 0
        if c == "echo hello":
            return "hello\n", 0
        if c == "false":
            return "", 1
        if c.startswith("test -f "):
            path = shlex.split(c)[2]
            return ("", 0) if path in self.files else ("", 1)
        if c.startswith("tftp "):
            return self._exec_tftp(shlex.split(c))
        if "md5sum " in c and "echo MD5:" in c:
            m = re.search(r"\$\(md5sum\s+('[^']+'|\S+)", c)
            assert m is not None
            path = shlex.split(m.group(1))[0]
            if path not in self.files:
                return f"md5sum: {path}: No such file\n", 1
            digest = hashlib.md5(self.files[path]).hexdigest()
            return f"MD5:{digest}\n", 0
        if c.startswith("if [ -e ") and "BACKED_UP" in c:
            m = re.search(r"cp -f\s+('[^']+'|\S+)\s+('[^']+'|\S+)", c)
            assert m is not None
            src = shlex.split(m.group(1))[0]
            dst = shlex.split(m.group(2))[0]
            if src in self.files:
                self.files[dst] = self.files[src]
                return "BACKED_UP\n", 0
            return "", 0
        if " && " in c and "mv -f " in c:
            for part in [p.strip() for p in c.split("&&")]:
                tokens = shlex.split(part)
                if tokens[0] == "cp":
                    src, dst = tokens[-2], tokens[-1]
                    if src not in self.files:
                        return f"cp: {src}: No such file\n", 1
                    self.files[dst] = self.files[src]
                elif tokens[0] == "chmod":
                    self.modes[tokens[2]] = tokens[1]
                elif tokens[0] == "mv":
                    src, dst = tokens[-2], tokens[-1]
                    if src not in self.files:
                        return f"mv: {src}: No such file\n", 1
                    self.files[dst] = self.files.pop(src)
                    if src in self.modes:
                        self.modes[dst] = self.modes.pop(src)
                elif tokens[0] == "rm":
                    for p in tokens[2:]:
                        self.files.pop(p, None)
            return "", 0
        if c.startswith("killall "):
            return "stopped\n", 0
        if c.startswith("nohup "):
            return "started\n", 0
        if c.startswith("rm -f "):
            for p in shlex.split(c)[2:]:
                self.files.pop(p, None)
            return "", 0
        return "", 0

    def _exec_tftp(self, argv: list[str]) -> tuple[str, int]:
        direction = "get" if "-g" in argv else "put"
        blksize = int(argv[argv.index("-b") + 1]) if "-b" in argv else None
        remote_name = argv[argv.index("-r") + 1]
        local_path = argv[argv.index("-l") + 1]
        pos_start = max(argv.index("-r") + 2, argv.index("-l") + 2)
        host = argv[pos_start]
        port = int(argv[pos_start + 1]) if len(argv) > pos_start + 1 else 69

        try:
            if direction == "get":
                data = _udp_tftp_get(host, port, remote_name, blksize=blksize)
                self.files[posixpath.normpath(local_path)] = data
            else:
                norm = posixpath.normpath(local_path)
                if norm not in self.files:
                    return f"tftp: can't open '{local_path}'\n", 1
                _udp_tftp_put(host, port, remote_name, self.files[norm], blksize=blksize)
            return "", 0
        except Exception as exc:
            return f"tftp error: {exc}\n", 1


def _make_device(port: int, password: str = "t113pass") -> ResolvedDevice:
    return ResolvedDevice(
        name="t113-mock",
        ip="127.0.0.1",
        arch="armv7-a",
        telnet=TelnetConfig(port=port, username="root", password=password),
        tftp=TftpConfig(mode="ephemeral", host_ip="127.0.0.1", port=0, block_size=1468),
        deploy=DeployConfig(),
    )


def test_telnet_login_exec_and_safety() -> None:
    """验证错误密码快速失败、正常登录、精确退出码抓取及高危命令拦截。"""
    with MockBusyBoxTelnetServer() as srv:
        bad_dev = _make_device(srv.port, password="wrong")
        with pytest.raises(TelnetAuthError):
            with TelnetClient(bad_dev.ip, bad_dev.telnet):
                pass

        dev = _make_device(srv.port)
        with TelnetClient(dev.ip, dev.telnet) as client:
            r1 = client.exec_command("echo hello")
            assert r1.exit_code == 0
            assert r1.stdout.strip() == "hello"

            r2 = client.exec_command("false")
            assert r2.exit_code == 1

            with pytest.raises(DangerousCommandError):
                client.exec_command("rm -rf /")
            with pytest.raises(DangerousCommandError):
                client.exec_command("dd if=/tmp/fw.bin of=/dev/mtd0")
            with pytest.raises(DangerousCommandError):
                client.exec_command("reboot")


def test_deployer_push_pull_update_and_rollback(tmp_path: Path) -> None:
    """验证 push、pull、原子 update（含 ELF 权限/备份/CRLF 转换）、rollback 与系统路径防护。"""
    with MockBusyBoxTelnetServer() as srv:
        dev = _make_device(srv.port)
        deployer = SocDeployer(dev)

        # 1. 推送 ELF 二进制（同时测试目标目录末尾带 '/' 的自动补全）
        elf_v1 = tmp_path / "demo_app"
        elf_v1.write_bytes(b"\x7fELF" + b"\x01\x02\x03\x04" * 500)
        res_push = deployer.push(str(elf_v1), "/usr/bin/")
        assert res_push.remote_path == "/usr/bin/demo_app"
        assert res_push.verified
        assert srv.files["/usr/bin/demo_app"] == elf_v1.read_bytes()

        # 2. 拉回校验内容完全一致
        pulled = tmp_path / "pulled_app"
        res_pull = deployer.pull("/usr/bin/demo_app", str(pulled))
        assert res_pull.verified
        assert pulled.read_bytes() == elf_v1.read_bytes()

        # 3. 原子更新到 v2：验证 .bak 备份生成与 0755 执行权限
        elf_v2 = tmp_path / "demo_app_v2"
        elf_v2.write_bytes(b"\x7fELF" + b"\xaa\xbb\xcc\xdd" * 600)
        res_upd = deployer.update(
            str(elf_v2),
            "/usr/bin/demo_app",
            stop_cmd="killall demo_app",
            start_cmd="nohup /usr/bin/demo_app &",
            startup_wait_sec=0,
        )
        assert res_upd.artifact_type == "bin"
        assert res_upd.verified
        assert res_upd.backup_path == "/usr/bin/demo_app.bak"
        assert srv.files["/usr/bin/demo_app"] == elf_v2.read_bytes()
        assert srv.files["/usr/bin/demo_app.bak"] == elf_v1.read_bytes()
        assert srv.modes["/usr/bin/demo_app"] == "0755"

        # 4. 一键回滚恢复 v1
        rb = deployer.rollback("/usr/bin/demo_app")
        assert rb["ok"]
        assert srv.files["/usr/bin/demo_app"] == elf_v1.read_bytes()

        # 5. 文本配置文件更新自动将 Windows CRLF 转为 LF
        cfg_file = tmp_path / "app.conf"
        cfg_file.write_bytes(b"key=1\r\nmode=fast\r\n")
        res_cfg = deployer.update(str(cfg_file), "/etc/app.conf")
        assert res_cfg.artifact_type == "conf"
        assert res_cfg.crlf_converted
        assert srv.files["/etc/app.conf"] == b"key=1\nmode=fast\n"

        # 6. 拦截受保护系统路径覆写
        with pytest.raises(DeployError, match="protected system path"):
            deployer.push(str(elf_v1), "/bin")


def test_cli_json_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """验证 soc-tftp CLI JSON 输出及 pull 省略本地目标路径时默认保存到当前目录。"""
    with MockBusyBoxTelnetServer() as srv:
        cfg_yaml = tmp_path / "devices.yaml"
        cfg_yaml.write_text(
            f"""
default_device: t113-mock
devices:
  t113-mock:
    ip: 127.0.0.1
    arch: armv7-a
    telnet:
      port: {srv.port}
      username: root
      password: t113pass
    tftp:
      mode: ephemeral
      host_ip: 127.0.0.1
      port: 0
      block_size: 1468
""",
            encoding="utf-8",
        )

        rc = cli_main(["-c", str(cfg_yaml), "--json", "devices"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["devices"][0]["name"] == "t113-mock"

        rc = cli_main(["-c", str(cfg_yaml), "--json", "exec", "t113-mock", "echo hello"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["stdout"].strip() == "hello"
        assert out["exit_code"] == 0

        # 验证省略 local_dest 时自动拉取到当前工作目录
        srv.files["/tmp/sample.txt"] = b"pull-default-cwd"
        old_cwd = Path.cwd()
        os.chdir(tmp_path)
        try:
            rc = cli_main(["-c", str(cfg_yaml), "--json", "pull", "t113-mock", "/tmp/sample.txt"])
            assert rc == 0
            out = json.loads(capsys.readouterr().out)
            assert out["verified"] is True
            assert (tmp_path / "sample.txt").read_bytes() == b"pull-default-cwd"
        finally:
            os.chdir(old_cwd)
