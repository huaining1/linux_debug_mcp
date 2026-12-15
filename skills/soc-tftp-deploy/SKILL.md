---
name: soc-tftp-deploy
description: Automatically push, pull, safely update, roll back, or run shell commands on embedded Linux SoC devices (e.g. Allwinner T113/V3s, NationalChip GX3201H) over Telnet and an ephemeral built-in TFTP server using the soc-tftp CLI. Use whenever the user asks to transfer files to/from a board, update an executable/.so/config file on a Linux SoC, check device connectivity, or fetch logs/coredumps from a device.
version: 0.1.0
---

# Linux SoC Automatic TFTP Deployment & Telnet Operations

Use the `soc-tftp` command-line tool to interact with embedded Linux SoC devices. It automatically logs into each device via Telnet using credentials from `devices.yaml`, starts a temporary single-file TFTP server on the right LAN interface, verifies MD5 checksums, and performs atomic updates.

## Always Follow This Workflow

1. **Discover configured devices first** (never guess IPs or ask the user for credentials already in `devices.yaml`):
   ```bash
   soc-tftp --json devices
   ```
   If the user has not set up `devices.yaml` yet, instruct them to copy `configs/devices.example.yaml` to `devices.yaml` (or `~/.soc-tools/devices.yaml`) and fill in their board IPs and Telnet credentials.

2. **Diagnose connectivity on first use or when a transfer fails**:
   ```bash
   soc-tftp --json doctor <device>
   ```
   This verifies the detected local LAN IP, UDP port binding, Telnet login, BusyBox `tftp`/`md5sum` availability, and `/tmp` disk space.

3. **Prefer `update` over raw `push` when replacing executables, `.so` libraries, or config files**:
   ```bash
   soc-tftp --json update <device> <local_or_ssh_file> <remote_path> \
     --type auto \
     --stop-cmd "killall myapp || true" \
     --start-cmd "nohup /usr/bin/myapp >/tmp/myapp.log 2>&1 </dev/null &"
   ```
   - `update` stages to `/tmp`, verifies `md5sum`, creates `<remote_path>.bak`, copies onto the destination mountpoint, sets permissions (`0755` for binaries, `0644` for `.so`), atomically renames (`mv -f`, avoiding `Text file busy` and `.so` `SIGBUS`), converts CRLF→LF for text configs, and runs `sync`.
   - If the compiled artifact sits on a remote Linux build server, pass `ssh://user@build-server/abs/path/to/file` directly as the source path.

4. **Direct push / pull / rollback / exec commands**:
   - Push a file directly:
     ```bash
     soc-tftp --json push <device> <local_file> <remote_path>
     ```
   - Pull logs, configs, or core dumps from the board:
     ```bash
     soc-tftp --json pull <device> /tmp/myapp.log ./myapp.log
     ```
   - Roll back a broken update immediately:
     ```bash
     soc-tftp --json rollback <device> <remote_path>
     ```
   - Run a diagnostic shell command on the board:
     ```bash
     soc-tftp --json exec <device> "ps; free -m; tail -n 50 /tmp/myapp.log"
     ```

## Troubleshooting & Fallback

- **Firewall blocks built-in UDP TFTP**: If `doctor` or `push` reports the board sent no UDP packets to the ephemeral server, remind the user to allow Python through Windows Firewall on Private networks, or temporarily fall back to an existing TFTP server directory:
  ```bash
  soc-tftp --json update <device> <file> <remote_path> --external-tftp-dir "D:\TFTPRoot" --port 69
  ```
- **Older BusyBox without custom port support**: Pass `--port 69` (or set `tftp.supports_custom_port: false` in `devices.yaml`).

## Safety Rules

- NEVER pass `--allow-dangerous` or `--force-path` unless the user explicitly instructs you to run a reboot or write to a protected path.
- Always inspect the JSON output (`verified: true`, `exit_code: 0`) before reporting success.
- If a newly deployed program crashes or fails health checks, proactively offer to `rollback` or start a GDB debug session (`soc-gdb-debug`).
