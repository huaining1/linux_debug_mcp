"""`soc-agent-setup`：一键将通用 Skill 与 GDB MCP 配置同步至主流 AI Agent 工具。

支持目标平台：
- `dsh`     ：DeepSeek Harness（同步 Skill 到 `.agents/skills/`，输出 MCP Client 配置片段）
- `vscode`  ：VS Code 内置 AI / Copilot（同步到 `.github/skills/` 或 `~/.copilot/skills/`，合并 `.vscode/mcp.json`）
- `hermes`  ：Hermes Agent（同步到 `~/.hermes/skills/embedded/`，无损合并 `~/.hermes/config.yaml`）
- `generic` ：Claude Code / Cursor / Codex 等通用标准（`.agents/skills/` + `.mcp.json`）
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import yaml

from soc_tools import __version__

# 仓库内维护的单一真相源 Skill 列表
SKILL_NAMES = ("soc-tftp-deploy", "soc-gdb-debug")


def _find_repo_skills_dir() -> Path:
    """定位工具包自带的 canonical `skills/` 源码目录。"""
    pkg_root = Path(__file__).resolve().parents[3]
    cand = pkg_root / "skills"
    if cand.is_dir():
        return cand
    cwd_cand = Path.cwd() / "skills"
    if cwd_cand.is_dir():
        return cwd_cand
    raise FileNotFoundError(
        f"Could not locate skills/ directory (checked {cand} and {cwd_cand})."
    )


def _mcp_command_spec(
    *,
    python_exe: str,
    config_path: str | None,
    http_url: str | None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """生成各平台格式的 MCP 服务启动条目：返回 `(VS Code 条目, 通用 mcpServers 条目, Hermes 条目)`。

    默认直接绑定当前 `python_exe -m soc_tools.mcp.gdb_server`，避免 GUI 客户端未继承 `.venv` PATH 导致启动失败。
    """
    if http_url:
        vscode_entry: dict[str, Any] = {"type": "http", "url": http_url}
        portable_entry: dict[str, Any] = {"type": "http", "url": http_url}
        hermes_entry: dict[str, Any] = {"url": http_url}
        return vscode_entry, portable_entry, hermes_entry

    args = ["-m", "soc_tools.mcp.gdb_server"]
    if config_path:
        args.extend(["--config", config_path])

    vscode_entry = {
        "type": "stdio",
        "command": python_exe,
        "args": args,
    }
    portable_entry = {
        "command": python_exe,
        "args": args,
    }
    hermes_entry = {
        "command": python_exe,
        "args": args,
    }
    return vscode_entry, portable_entry, hermes_entry


def _copy_skills(src_skills_dir: Path, dst_skills_dir: Path, *, dry_run: bool) -> list[str]:
    """将标准 Skill 目录复制到目标平台发现路径下。"""
    actions: list[str] = []
    for name in SKILL_NAMES:
        src = src_skills_dir / name
        dst = dst_skills_dir / name
        if not src.is_dir():
            continue
        actions.append(f"copy skill {name} -> {dst}")
        if not dry_run:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
    return actions


def _merge_json_file(
    path: Path, top_key: str, server_name: str, entry: dict[str, Any], *, dry_run: bool
) -> str:
    """无损合并 JSON 格式 MCP 配置文件（修改前自动备份 `.bak`）。"""
    data: dict[str, Any] = {}
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            data = {}
    if not isinstance(data, dict):
        data = {}
    section = data.setdefault(top_key, {})
    if not isinstance(section, dict):
        section = {}
        data[top_key] = section
    section[server_name] = entry

    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            shutil.copy2(path, path.with_suffix(path.suffix + ".bak"))
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return f"update {path} ({top_key}.{server_name})"


def _merge_hermes_yaml(path: Path, server_name: str, entry: dict[str, Any], *, dry_run: bool) -> str:
    """无损合并 Hermes `~/.hermes/config.yaml` 中的 `mcp_servers` 段（保留原有模型与插件配置）。"""
    data: dict[str, Any] = {}
    if path.exists():
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            data = loaded
    section = data.setdefault("mcp_servers", {})
    if not isinstance(section, dict):
        section = {}
        data["mcp_servers"] = section
    section[server_name] = entry

    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            shutil.copy2(path, path.with_suffix(path.suffix + ".bak"))
        path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return f"update {path} (mcp_servers.{server_name})"


def install_for_agents(
    *,
    targets: list[str],
    scope: str = "project",
    project_dir: Path | None = None,
    config_path: str | None = None,
    python_exe: str | None = None,
    http_url: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """按选定目标平台执行 Skill 同步与 MCP 配置写入（支持 dry_run 预览）。"""
    src_skills = _find_repo_skills_dir()
    proj = (project_dir or Path.cwd()).resolve()
    home = Path.home()
    py = python_exe or sys.executable
    abs_config = str(Path(config_path).expanduser().resolve()) if config_path else None

    vscode_entry, portable_entry, hermes_entry = _mcp_command_spec(
        python_exe=py, config_path=abs_config, http_url=http_url
    )

    report: dict[str, list[str]] = {}

    for target in targets:
        actions: list[str] = []
        if target == "vscode":
            if scope == "user":
                actions.extend(_copy_skills(src_skills, home / ".copilot" / "skills", dry_run=dry_run))
                actions.append(
                    _merge_json_file(
                        home / ".copilot" / "mcp-config.json",
                        "mcpServers",
                        "soc-gdb-mcp",
                        portable_entry,
                        dry_run=dry_run,
                    )
                )
            else:
                actions.extend(_copy_skills(src_skills, proj / ".github" / "skills", dry_run=dry_run))
                # VS Code 工作区 `.vscode/mcp.json` 使用顶层 `servers` 字段
                actions.append(
                    _merge_json_file(
                        proj / ".vscode" / "mcp.json",
                        "servers",
                        "soc-gdb-mcp",
                        vscode_entry,
                        dry_run=dry_run,
                    )
                )

        elif target == "dsh":
            # DeepSeek Harness 的 @deepseek-ai/dsh-skill-filesystem 默认监听 .agents/skills
            skill_dst = (home / ".agents" / "skills") if scope == "user" else (proj / ".agents" / "skills")
            actions.extend(_copy_skills(src_skills, skill_dst, dry_run=dry_run))
            mcp_file = (
                (home / ".dsh" / "soc-gdb-mcp.json")
                if scope == "user"
                else (proj / ".agents" / "mcp.soc-gdb.json")
            )
            actions.append(
                _merge_json_file(
                    mcp_file,
                    "mcpServers",
                    "soc-gdb-mcp",
                    portable_entry,
                    dry_run=dry_run,
                )
            )

        elif target == "hermes":
            skill_dst = home / ".hermes" / "skills" / "embedded"
            actions.extend(_copy_skills(src_skills, skill_dst, dry_run=dry_run))
            actions.append(
                _merge_hermes_yaml(
                    home / ".hermes" / "config.yaml",
                    "soc_gdb",
                    hermes_entry,
                    dry_run=dry_run,
                )
            )

        elif target == "generic":
            skill_dst = (home / ".agents" / "skills") if scope == "user" else (proj / ".agents" / "skills")
            actions.extend(_copy_skills(src_skills, skill_dst, dry_run=dry_run))
            mcp_file = (home / ".mcp.json") if scope == "user" else (proj / ".mcp.json")
            actions.append(
                _merge_json_file(
                    mcp_file,
                    "mcpServers",
                    "soc-gdb-mcp",
                    portable_entry,
                    dry_run=dry_run,
                )
            )
        else:
            raise ValueError(f"Unsupported target: {target!r}. Choose from dsh, vscode, hermes, generic.")

        report[target] = actions

    return {
        "ok": True,
        "dry_run": dry_run,
        "scope": scope,
        "python": py,
        "config": abs_config,
        "http_url": http_url,
        "actions": report,
    }


def main(argv: list[str] | None = None) -> int:
    """多 Agent 配置同步 CLI 入口。"""
    parser = argparse.ArgumentParser(
        prog="soc-agent-setup",
        description="一键将 SoC Skill 与 GDB MCP 配置同步至 DeepSeek Harness、VS Code AI、Hermes 及通用 Agent。",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--targets",
        default="dsh,vscode,hermes,generic",
        help="逗号分隔的目标平台：dsh, vscode, hermes, generic（默认全部）",
    )
    parser.add_argument(
        "--scope",
        choices=["project", "user"],
        default="project",
        help="安装范围：project（当前项目目录）或 user（用户主目录），默认 project",
    )
    parser.add_argument(
        "--project-dir",
        default=".",
        help="--scope=project 时的目标项目根目录（默认当前目录）",
    )
    parser.add_argument(
        "-c",
        "--config",
        help="写入 MCP 启动参数中的 devices.yaml 绝对路径",
    )
    parser.add_argument(
        "--http-url",
        help="指向远程 Streamable HTTP 模式的 soc-gdb-mcp 地址（如 http://192.168.10.50:8765/mcp）",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅预览变更清单，不实际修改磁盘文件")
    args = parser.parse_args(argv)

    targets = [t.strip().lower() for t in args.targets.split(",") if t.strip()]
    res = install_for_agents(
        targets=targets,
        scope=args.scope,
        project_dir=Path(args.project_dir),
        config_path=args.config,
        http_url=args.http_url,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
