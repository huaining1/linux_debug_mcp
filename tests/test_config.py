"""设备配置加载、芯片模板继承与密码脱敏测试。"""

from __future__ import annotations

from pathlib import Path

import pytest

from soc_tools.core.config import ConfigError, load_config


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
