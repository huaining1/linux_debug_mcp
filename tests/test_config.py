"""设备配置加载、芯片模板继承与密码脱敏测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from soc_tools.core.config import (
    ConfigError,
    WorkspaceConfig,
    load_config,
    remove_device_entry,
    save_device_entry,
)


def test_profile_inheritance_and_env_expansion(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """验证芯片模板继承、单设备覆盖、环境变量展开及摘要脱敏。"""
    monkeypatch.setenv("TEST_SOC_PASS", "s3cr3t!")
    cfg_file = tmp_path / "devices.yaml"
    cfg_file.write_text(
        """
default_device: t113-a
profiles:
  t113:
    arch: armv7-a
    description: "Allwinner T113"
    tftp:
      port: 0
      block_size: 4096
    gdb:
      backend: wsl
      gdb_path: arm-linux-gnueabihf-gdb
      mi_version: mi2
devices:
  t113-a:
    profile: t113
    ip: 192.168.1.50
    telnet:
      username: root
      password: "${TEST_SOC_PASS}"
    tftp:
      block_size: 1468
""",
        encoding="utf-8",
    )

    cfg = load_config(cfg_file)
    dev = cfg.resolve_device()
    assert dev.name == "t113-a"
    assert dev.arch == "armv7-a"
    assert dev.telnet.password == "s3cr3t!"
    assert dev.tftp.port == 0
    assert dev.tftp.block_size == 1468  # 单设备覆盖模板默认值
    assert dev.gdb.backend == "wsl"
    assert dev.gdb.mi_version == "mi2"

    # 对外公开摘要中不得出现明文密码
    summary = dev.public_summary()
    assert "password" not in summary
    assert "s3cr3t!" not in str(summary)


def test_unknown_device_raises(tmp_path: Path) -> None:
    """验证引用未定义设备别名时抛出明确 ConfigError。"""
    cfg_file = tmp_path / "devices.yaml"
    cfg_file.write_text("devices:\n  board1:\n    ip: 10.0.0.1\n", encoding="utf-8")
    cfg = load_config(cfg_file)
    with pytest.raises(ConfigError, match="Unknown device"):
        cfg.resolve_device("nonexistent")


def test_direct_ip_resolution_and_overrides(tmp_path: Path) -> None:
    """验证免改配置直接传 IP、自动反查已配置同 IP 设备、以及 --ip 运行时覆盖。"""
    cfg_file = tmp_path / "devices.yaml"
    cfg_file.write_text(
        """
profiles:
  allwinner-t113:
    arch: armv7-a
    tftp:
      block_size: 4096
devices:
  gx-lab:
    ip: 192.168.1.105
    arch: csky-ck610
    telnet:
      username: root
      password: gxsecret
""",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)

    # 1. 直接传已登记 IP -> 自动继承 gx-lab 的密码和架构
    d1 = cfg.resolve_device("192.168.1.105")
    assert d1.name == "gx-lab"
    assert d1.arch == "csky-ck610"
    assert d1.telnet.password == "gxsecret"

    # 2. 直接传全新未登记 IP + profile + 凭据 -> 零修改 YAML 动态构造设备
    d2 = cfg.resolve_device("192.168.1.200", profile="allwinner-t113", username="admin", password="pw")
    assert d2.name == "ip-192.168.1.200"
    assert d2.ip == "192.168.1.200"
    assert d2.arch == "armv7-a"
    assert d2.tftp.block_size == 4096
    assert d2.telnet.username == "admin"
    assert d2.telnet.password == "pw"

    # 3. 已有别名通过 --ip 临时覆写 DHCP 变更后的新 IP，同时保留原密码
    d3 = cfg.resolve_device("gx-lab", ip="192.168.1.188")
    assert d3.name == "gx-lab"
    assert d3.ip == "192.168.1.188"
    assert d3.telnet.password == "gxsecret"

    # 4. 零配置文件空 WorkspaceConfig 也支持直接按 IP 解析
    empty = WorkspaceConfig()
    d4 = empty.resolve_device("192.168.1.77", username="root", password="123")
    assert d4.ip == "192.168.1.77"
    assert d4.telnet.password == "123"


def test_save_and_remove_device_entry(tmp_path: Path) -> None:
    """验证以编程方式新增、更新并删除 devices.yaml 中的设备。"""
    cfg_file = tmp_path / "devices.yaml"
    path, summary = save_device_entry(
        "t113-bench",
        config_path=cfg_file,
        ip="192.168.1.150",
        arch="armv7-a",
        username="root",
        password="pw1",
        set_default=True,
    )
    assert path == cfg_file.resolve()
    assert summary["ip"] == "192.168.1.150"
    assert "password" not in summary

    # 仅更新 IP，不覆盖已保存的用户名和密码
    _, updated = save_device_entry("t113-bench", config_path=cfg_file, ip="192.168.1.155")
    assert updated["ip"] == "192.168.1.155"
    reloaded = load_config(cfg_file)
    assert reloaded.resolve_device("t113-bench").telnet.password == "pw1"

    # 非法 profile 引用必须在写盘前拦截，不得污染已有 devices.yaml
    with pytest.raises(ConfigError, match="unknown profile"):
        save_device_entry("t113-bench", config_path=cfg_file, profile="no-such-profile")
    assert load_config(cfg_file).resolve_device("t113-bench").profile is None

    remove_device_entry("t113-bench", config_path=cfg_file)
    assert load_config(cfg_file).devices == {}
