"""局域网 Telnet 扫描器测试：网段安全限制、本地仿真 Telnet 发现、Banner 抓取及 --probe 登录探测。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from soc_tools.cli.main import main as cli_main
from soc_tools.core.config import load_config
from soc_tools.core.scanner import ScanError, detect_local_subnets, parse_and_validate_subnet, scan_telnet_devices
from tests.test_telnet_and_deployer import MockBusyBoxTelnetServer


def test_subnet_safety_validation() -> None:
    """验证拒绝扫描公网 IP 及超过 /22 的超大网段，同时支持单 IP 自动按 /24 展开。"""
    net = parse_and_validate_subnet("192.168.1.111")
    assert str(net) == "192.168.1.0/24"

    with pytest.raises(ScanError, match="non-private/public"):
        parse_and_validate_subnet("8.8.8.0/24")

    with pytest.raises(ScanError, match="exceeds safety limit"):
        parse_and_validate_subnet("192.168.0.0/16")


def test_detect_local_subnets_returns_private_ifaces() -> None:
    """验证本机网卡子网探测正常运行且仅返回私有局域网段。"""
    ifaces = detect_local_subnets()
    assert isinstance(ifaces, list)
    for item in ifaces:
        assert not item.local_ip.startswith("127.")
        assert "/" in item.subnet


def test_scan_discovers_mock_telnet_and_probes_uname(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """用本地仿真 BusyBox Telnetd 验证扫描发现、Banner 抓取、配置匹配及 --probe 登录识别架构。"""
    with MockBusyBoxTelnetServer(username="root", password="t113pass") as srv:
        cfg_file = tmp_path / "devices.yaml"
        cfg_file.write_text(
            f"""
profiles:
  allwinner-t113:
    arch: armv7-a
devices:
  t113-local:
    profile: allwinner-t113
    ip: 127.0.0.1
    telnet:
      port: {srv.port}
      username: root
      password: t113pass
""",
            encoding="utf-8",
        )
        cfg = load_config(cfg_file)

        # 1. 仅端口 + Banner 扫描（127.0.0.1/32）
        res = scan_telnet_devices(
            config=cfg,
            subnet="127.0.0.1/32",
            port=srv.port,
            timeout=1.0,
            skip_local_ip=False,
        )
        assert res["ok"] is True
        assert res["found_count"] == 1
        dev = res["devices"][0]
        assert dev["ip"] == "127.0.0.1"
        assert dev["matched_device"] == "t113-local"
        assert "Buildroot" in dev["banner"]
        assert dev["guessed_hint"] == "buildroot-linux"

        # 2. 开启 --probe 深度探测（验证即使前面有错误密码设备，也会优先用已匹配设备自身凭据秒登）
        cfg_multi = tmp_path / "devices_multi.yaml"
        cfg_multi.write_text(
            f"""
profiles:
  allwinner-t113:
    arch: armv7-a
devices:
  wrong-first:
    ip: 192.168.1.222
    telnet:
      username: root
      password: wrong-password
  t113-local:
    profile: allwinner-t113
    ip: 127.0.0.1
    telnet:
      port: {srv.port}
      username: root
      password: t113pass
""",
            encoding="utf-8",
        )
        res_probe = scan_telnet_devices(
            config=load_config(cfg_multi),
            subnet="127.0.0.1/32",
            port=srv.port,
            timeout=1.0,
            probe_login=True,
            skip_local_ip=False,
        )
        pdev = res_probe["devices"][0]
        assert pdev["login_ok"] is True
        assert pdev["matched_username"] == "root"
        assert pdev["credential_source"] == "device:t113-local"
        assert "armv7l" in (pdev["uname"] or "")
        assert pdev["detected_arch"] == "armv7-a"
        assert pdev["suggested_profile"] == "allwinner-t113"

        # 3. 验证免手改 CLI：不传 devices.yaml，直接传 IP 127.0.0.1 + --telnet-port + -u/-p 执行命令
        rc = cli_main(
            [
                "--json",
                "exec",
                "127.0.0.1",
                "echo hello",
                "--telnet-port",
                str(srv.port),
                "-u",
                "root",
                "-p",
                "t113pass",
            ]
        )
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["stdout"].strip() == "hello"
        assert out["ip"] == "127.0.0.1"


def test_scan_mac_matching_and_sync_ips(tmp_path: Path, monkeypatch) -> None:
    """验证通过 ARP MAC 识别已换 DHCP IP 的同款板卡，并支持 sync_ips 自动回写 devices.yaml。"""
    with MockBusyBoxTelnetServer(username="root", password="gxpass") as srv:
        # 模拟设备配置里原本记录的旧 IP 是 192.168.1.199，但 MAC 与新扫到的 127.0.0.1 一致
        cfg_file = tmp_path / "devices.yaml"
        cfg_file.write_text(
            f"""
devices:
  gx-board-1:
    ip: 192.168.1.199
    mac: "AA-BB-CC-11-22-33"
    telnet:
      port: {srv.port}
      username: root
      password: gxpass
""",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            "soc_tools.core.scanner.read_arp_table",
            lambda: {"127.0.0.1": "aa:bb:cc:11:22:33"},
        )

        cfg = load_config(cfg_file)
        res = scan_telnet_devices(
            config=cfg,
            subnet="127.0.0.1/32",
            port=srv.port,
            timeout=1.0,
            skip_local_ip=False,
            sync_ips=True,
        )
        assert res["found_count"] == 1
        dev = res["devices"][0]
        assert dev["mac"] == "aa:bb:cc:11:22:33"
        assert dev["matched_device"] == "gx-board-1"
        assert dev["matched_by"] == "mac"
        assert dev["ip_changed"] is True
        assert dev["previous_ip"] == "192.168.1.199"
        assert len(res["synced_devices"]) == 1

        # 验证新 IP 已自动回写到 devices.yaml
        reloaded = load_config(cfg_file)
        assert reloaded.resolve_device("gx-board-1").ip == "127.0.0.1"
        assert reloaded.resolve_device("gx-board-1").mac == "aa:bb:cc:11:22:33"
