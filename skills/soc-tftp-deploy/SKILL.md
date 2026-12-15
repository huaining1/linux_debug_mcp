---
name: soc-tftp-deploy
description: Automatically discover LAN Telnet SoC devices, push, pull, safely update, roll back, or run shell commands on embedded Linux SoC devices (e.g. Allwinner T113/V3s, NationalChip GX3201H) over Telnet and an ephemeral built-in TFTP server using the soc-tftp CLI. Supports direct IP addresses without manually editing devices.yaml. Use whenever the user asks to scan LAN for Telnet boards, transfer files to/from a board, update an executable/.so/config file on a Linux SoC, update a board's IP, or fetch logs/coredumps.
version: 1.0.0.1
---

# Linux SoC Automatic TFTP Deployment, LAN Scan & Telnet Operations

Use the `soc-tftp` command-line tool to discover and operate on embedded Linux SoC devices. Users NEVER need to manually edit `devices.yaml`: you can pass raw IPv4 addresses directly, override an existing device's IP with `--ip`, scan the local LAN for Telnet-enabled boards, or persist updates programmatically with `soc-tftp device set`.

## Workflow

1. **When the user does NOT know the board's current IP (or has multiple identical boards on DHCP)**:
   ```bash
   # Fast port-23 + ARP MAC + banner scan on the active local LAN subnet (~1-2s)
   soc-tftp --json scan

   # Optional deep probe: try configured credentials (or -u/-p) and collect uname/arch
   soc-tftp --json scan --probe

   # Auto-bind MACs and update changed DHCP IPs back into devices.yaml
   soc-tftp --json scan --sync-ips
   ```

2. **When the user tells you an IP directly (NO manual config edit required!)**:
   - **Direct IP (auto-reuses config if that IP already exists in `devices.yaml`, otherwise builds an ad-hoc target)**:
     ```bash
     soc-tftp --json doctor 192.168.1.105 --profile allwinner-t113 -u root -p <password>
     soc-tftp --json update 192.168.1.105 ./myapp /usr/bin/myapp --profile allwinner-t113 -u root -p <password>
     ```
   - **Existing device alias whose DHCP IP changed (inherits its saved password, profile, and GDB settings)**:
     ```bash
     soc-tftp --json update gx3201h-dev --ip 192.168.1.138 ./myapp /usr/bin/myapp
     ```
   - **Save or update a device in `devices.yaml` programmatically (zero manual YAML editing)**:
     ```bash
     soc-tftp --json device set gx3201h-dev --ip 192.168.1.138
     # Or add --save-as <alias> directly on any push/pull/update/doctor command
     ```

3. **Discover already-configured devices**:
   ```bash
   soc-tftp --json devices
   ```

4. **Prefer `update` over raw `push` when replacing executables, `.so` libraries, or config files**:
   ```bash
   soc-tftp --json update <device_or_ip> <local_or_ssh_file> <remote_path> \
     --type auto \
     --stop-cmd "killall myapp || true" \
     --start-cmd "nohup /usr/bin/myapp >/tmp/myapp.log 2>&1 </dev/null &"
   ```
   - `update` stages to `/tmp`, verifies `md5sum`, creates `<remote_path>.bak`, copies onto the destination mountpoint, sets permissions (`0755` for binaries, `0644` for `.so`), atomically renames (`mv -f`), converts CRLF→LF for text configs, and runs `sync`.
   - Remote Linux build server artifacts can be passed directly as `ssh://user@build-server/abs/path/to/file`.
   - Trailing `/` on `remote_path` (e.g. `/tmp/`) automatically appends the source filename.

5. **Direct push / pull / rollback / exec commands**:
   - Push: `soc-tftp --json push <device_or_ip> <local_file> <remote_path>`
   - Pull (omitting `local_dest` saves into current directory `.`): `soc-tftp --json pull <device_or_ip> /tmp/myapp.log`
   - Rollback: `soc-tftp --json rollback <device_or_ip> <remote_path>`
   - Exec: `soc-tftp --json exec <device_or_ip> "ps; free -m; tail -n 50 /tmp/myapp.log"`

## Troubleshooting & Safety Rules

- If built-in UDP TFTP receives no packets (firewall restriction), fall back with `--external-tftp-dir "D:\TFTPRoot" --port 69`.
- NEVER pass `--allow-dangerous` or `--force-path` unless explicitly instructed by the user.
- NEVER print or echo plaintext passwords back to the user unnecessarily.
- Always verify `verified: true` / `exit_code: 0` in the JSON output before reporting success.
