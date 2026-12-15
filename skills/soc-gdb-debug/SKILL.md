---
name: soc-gdb-debug
description: Perform closed-loop C/C++ user-space debugging on embedded Linux SoC devices (Allwinner T113/V3s, NationalChip GX3201H, etc.) combining the soc-gdb-mcp server with soc-tftp deployment. Supports scanning LAN for Telnet boards, passing direct IP addresses without editing devices.yaml, and saving device configs automatically. Use when the user asks to debug a crash/SIGSEGV/hang, set breakpoints, inspect stack traces/variables/memory on a board, analyze a coredump, or run a fix-rebuild-deploy-debug loop.
version: 1.0.0.1
---

# Linux SoC GDB Closed-Loop Debugging

Use the `soc-gdb-mcp` MCP server together with the `soc-tftp` CLI to run a complete embedded C/C++ debug loop: **discover/scan board -> deploy -> start gdbserver & cross-GDB -> reproduce & inspect -> stop session -> fix code -> recompile -> re-deploy -> verify**.

## MCP Tools (`soc-gdb-mcp`)

- `soc_list_devices` — discover configured device aliases, chip profiles, and active GDB sessions
- `soc_scan_devices` — scan the local LAN for all Telnet-accessible SoC IP addresses (with optional `probe_login=True`)
- `soc_save_device` — programmatically add or update a device IP/profile/credentials in `devices.yaml` without manual editing
- `gdb_session_start` — launch/attach `gdbserver` on the SoC (accepts alias OR direct IPv4 + optional `ip`/`profile`/`username`/`password` overrides; auto-pushes `gdbserver` via TFTP if missing) or open a coredump
- `gdb_breakpoint` — add/delete/list/enable/disable breakpoints and watchpoints
- `gdb_exec` — `continue` / `next` / `step` / `finish` / `until` / `interrupt` (built-in timeout auto-interrupt prevents hangs)
- `gdb_inspect` — `summary` / `backtrace` / `locals` / `args` / `eval` / `registers` / `memory` / `source`
- `gdb_threads` — inspect or switch threads
- `gdb_target_output` — read target stdout/stderr captured on the board
- `gdb_command` — escape hatch for arbitrary GDB console commands
- `gdb_session_stop` — disconnect GDB and terminate/clean up `gdbserver` on the board

## Closed-Loop Debugging Procedure

1. **Locate target board without making the user manually edit YAML**:
   - Call `soc_list_devices` first.
   - If the user doesn't know the board IP, call `soc_scan_devices(probe_login=True)` to find Telnet-accessible boards on the LAN.
   - If the user gives a new IP directly, pass it straight to `gdb_session_start(device="192.168.1.138", profile="allwinner-t113", username=..., password=...)` OR override an existing alias with `gdb_session_start(device="gx3201h-dev", ip="192.168.1.138", ...)`. If they want it remembered, call `soc_save_device`.

2. **Ensure the binary on the board matches the debug symbols**:
   - Keep an **unstripped (`-g`)** ELF file accessible to the cross-GDB backend for `symbol_file`.
   - Deploy via `soc-tftp --json update <device_or_ip> <bin> <remote_binary>`.

3. **Start the GDB session**:
   - Launch: `gdb_session_start(device=..., mode="launch", symbol_file="...", remote_binary="/usr/bin/app", remote_args=[...])`
   - Attach: `gdb_session_start(device=..., mode="attach", symbol_file="...", process_name="myapp")`
   - CoreDump: `gdb_session_start(device=..., mode="coredump", symbol_file="...", core_file="/tmp/core.1234", pull_core_from_board=True)`

4. **Set breakpoints, reproduce, and inspect**:
   - `gdb_breakpoint(session_id=..., action="add", location="file.c:123")`
   - `gdb_exec(session_id=..., action="continue", timeout=15)`
   - `gdb_inspect(session_id=..., what="summary")`, `gdb_threads`, `gdb_target_output`

5. **Clean up BEFORE re-deploying**:
   - **Always call `gdb_session_stop(session_id=...)`** before recompiling and running `soc-tftp update` again.
