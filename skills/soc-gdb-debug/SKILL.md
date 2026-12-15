---
name: soc-gdb-debug
description: Perform closed-loop C/C++ user-space debugging on embedded Linux SoC devices (Allwinner T113/V3s, NationalChip GX3201H, etc.) combining the soc-gdb-mcp server with soc-tftp deployment. Use when the user asks to debug a crash/SIGSEGV/hang, set breakpoints, inspect stack traces/variables/memory on a board, analyze a coredump, or run a fix-rebuild-deploy-debug loop.
version: 0.1.0
---

# Linux SoC GDB Closed-Loop Debugging

Use the `soc-gdb-mcp` MCP server together with the `soc-tftp` CLI to run a complete embedded C/C++ debug loop: **deploy -> start gdbserver & cross-GDB -> reproduce & inspect -> stop session -> fix code -> recompile -> re-deploy -> verify**.

## Required MCP Tools (`soc-gdb-mcp`)

- `soc_list_devices` — discover device aliases and active GDB sessions
- `gdb_session_start` — launch/attach `gdbserver` on the SoC (auto-pushes `gdbserver` via TFTP if missing) or open a coredump
- `gdb_breakpoint` — add/delete/list/enable/disable breakpoints and watchpoints
- `gdb_exec` — `continue` / `next` / `step` / `finish` / `until` / `interrupt` (built-in timeout auto-interrupt prevents hangs)
- `gdb_inspect` — `summary` / `backtrace` / `locals` / `args` / `eval` / `registers` / `memory` / `source`
- `gdb_threads` — inspect or switch threads
- `gdb_target_output` — read target stdout/stderr captured on the board
- `gdb_command` — escape hatch for arbitrary GDB console commands
- `gdb_session_stop` — disconnect GDB and terminate/clean up `gdbserver` on the board

## Closed-Loop Debugging Procedure

1. **Identify the target device and ensure no stale sessions conflict**:
   Call `soc_list_devices`. If an old session is already occupying the same device/port, stop it with `gdb_session_stop`.

2. **Ensure the binary on the board matches the debug symbols**:
   - Keep an **unstripped (`-g`)** ELF file accessible to the cross-GDB backend (local, WSL2, or remote Linux build server) for `symbol_file`.
   - Deploy the matching binary (stripped or unstripped) to the board via `soc-tftp --json update <device> <bin> <remote_binary>`.

3. **Start the GDB session**:
   - **Launch a new process**:
     Call `gdb_session_start(device=..., mode="launch", symbol_file="/path/to/app_unstripped", remote_binary="/usr/bin/app", remote_args=[...])`.
   - **Attach to a running daemon**:
     Call `gdb_session_start(device=..., mode="attach", symbol_file="/path/to/app_unstripped", process_name="myapp")` (or `pid=...`).
   - **Offline CoreDump analysis** (no `gdbserver` needed on board):
     Call `gdb_session_start(device=..., mode="coredump", symbol_file="/path/to/app_unstripped", core_file="/tmp/core.1234", pull_core_from_board=True)`.

4. **Set breakpoints and reproduce**:
   - Use `gdb_breakpoint(session_id=..., action="add", location="file.c:123")` or conditional breakpoints (`condition="ptr == 0"`).
   - Run with `gdb_exec(session_id=..., action="continue", timeout=15)`.
   - If `timed_out: true` (auto-interrupted), inspect where the program is stuck (`gdb_inspect(what="summary")` and `gdb_threads`).

5. **Inspect root cause methodically**:
   - Start with `gdb_inspect(session_id=..., what="summary")` to see stop reason (`signal-received` / `breakpoint-hit`), backtrace, and locals in one call.
   - Drill down into specific frames (`frame=1`), expressions (`what="eval", expression="*ctx"`), raw memory (`what="memory", address="buf", count=64`), or target logs (`gdb_target_output`).

6. **Clean up BEFORE re-deploying**:
   - **Always call `gdb_session_stop(session_id=...)`** before recompiling and running `soc-tftp update` again, so the board releases `gdbserver` and the target process cleanly.

7. **Verify the fix**:
   - Edit source code -> rebuild -> re-deploy via `soc-tftp update` -> re-run or re-attach with GDB to confirm the bug is resolved.

## Important Constraints

- If `gdb_session_start` reports `gdbserver` is missing on the board, instruct the user to set `gdb.gdbserver_local_path` in `devices.yaml` to their Buildroot/SDK toolchain's `gdbserver` binary for that architecture (e.g. ARMv7 for T113/V3s, C-SKY for GX3201H).
- Keep `gdb_exec` timeouts reasonable (10–30s); never leave an active `gdbserver` orphaned when ending the conversation.
