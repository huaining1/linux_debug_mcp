"""多 Agent 平台配置同步器（DeepSeek Harness / VS Code / Hermes / 通用标准）测试。"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from soc_tools.setup.installer import install_for_agents


def test_agent_setup_generates_all_targets(tmp_path: Path, monkeypatch) -> None:
    """验证各平台 Skill 复制与 MCP 配置无损合并（不覆盖已有配置项）。"""
    fake_home = tmp_path / "home"
    fake_proj = tmp_path / "project"
    fake_home.mkdir()
    fake_proj.mkdir()

    # 预先写入 Hermes 原有配置，验证合并后原有模型与 MCP 不丢失
    hermes_cfg = fake_home / ".hermes" / "config.yaml"
    hermes_cfg.parent.mkdir(parents=True)
    hermes_cfg.write_text("model: deepseek-v4-pro\nmcp_servers:\n  existing:\n    command: echo\n", encoding="utf-8")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    cfg_path = fake_proj / "devices.yaml"
    cfg_path.write_text("devices: {}\n", encoding="utf-8")

    res = install_for_agents(
        targets=["dsh", "vscode", "hermes", "generic"],
        scope="project",
        project_dir=fake_proj,
        config_path=str(cfg_path),
    )
    assert res["ok"]

    # 1. VS Code（.github/skills + .vscode/mcp.json）
    vsc_skill = fake_proj / ".github" / "skills" / "soc-tftp-deploy" / "SKILL.md"
    assert vsc_skill.is_file()
    assert "soc_tools.cli.main" in vsc_skill.read_text(encoding="utf-8")
    assert str(cfg_path.resolve()) in vsc_skill.read_text(encoding="utf-8")
    assert (fake_proj / ".github" / "skills" / "soc-gdb-debug" / "SKILL.md").is_file()
    vsc_mcp = json.loads((fake_proj / ".vscode" / "mcp.json").read_text(encoding="utf-8"))
    assert vsc_mcp["servers"]["soc-gdb-mcp"]["type"] == "stdio"

    # 2. DeepSeek Harness（.agents/skills + .agents/mcp.soc-gdb.json）
    assert (fake_proj / ".agents" / "skills" / "soc-tftp-deploy" / "SKILL.md").is_file()
    dsh_mcp = json.loads((fake_proj / ".agents" / "mcp.soc-gdb.json").read_text(encoding="utf-8"))
    assert "soc-gdb-mcp" in dsh_mcp["mcpServers"]

    # 3. Hermes（~/.hermes/skills/embedded + ~/.hermes/config.yaml 无损合并）
    assert (fake_home / ".hermes" / "skills" / "embedded" / "soc-gdb-debug" / "SKILL.md").is_file()
    hermes_data = yaml.safe_load(hermes_cfg.read_text(encoding="utf-8"))
    assert hermes_data["model"] == "deepseek-v4-pro"
    assert "existing" in hermes_data["mcp_servers"]
    assert "soc_gdb" in hermes_data["mcp_servers"]

    # 4. 通用标准（.mcp.json）
    gen_mcp = json.loads((fake_proj / ".mcp.json").read_text(encoding="utf-8"))
    assert "soc-gdb-mcp" in gen_mcp["mcpServers"]
