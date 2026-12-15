"""GDB/MI2 仿真进程：用于在无真机硬件时端到端测试 GdbSession 与超时自动中断保护。"""

from __future__ import annotations

import re
import sys
import threading
import time

TOKEN_RE = re.compile(r"^(\d*)(.*)$")


def main() -> int:
    """模拟标准 GDB `--interpreter=mi2` 的标准输入输出协议交互。"""
    running = False
    hang_mode = False
    bp_seq = 0
    breakpoints: dict[int, dict[str, str]] = {}

    def emit(line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    emit('~"GNU gdb (Mock Cross GDB) 13.2\\n"')
    emit("(gdb)")

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        m = TOKEN_RE.match(line)
        assert m is not None
        tok, cmd = m.group(1), m.group(2)

        if cmd.startswith("-gdb-version"):
            emit('~"GNU gdb (Mock Cross GDB) 13.2\\n"')
            emit(f"{tok}^done")
        elif cmd.startswith("-file-exec-and-symbols"):
            emit(f"{tok}^done")
        elif cmd.startswith("-target-select"):
            emit(f"{tok}^connected")
            emit('*stopped,reason="signal-received",signal-name="SIGTRAP",frame={addr="0x00010400",func="_start",args=[]},thread-id="1"')
        elif cmd.startswith("-interpreter-exec console"):
            if "hang-on-continue" in cmd:
                # 模拟目标板进入死循环不再停靠，用于验证超时自动中断机制
                hang_mode = True
                emit('~"hang mode enabled\\n"')
            elif '"list"' in cmd:
                emit('~"42\\tint x = ptr->val;\\n"')
            else:
                emit('~"ok\\n"')
            emit(f"{tok}^done")
        elif cmd.startswith("-break-insert"):
            bp_seq += 1
            loc = cmd.split()[-1].strip('"')
            breakpoints[bp_seq] = {"number": str(bp_seq), "fullname": loc}
            emit(
                f'{tok}^done,bkpt={{number="{bp_seq}",type="breakpoint",enabled="y",addr="0x00010510",func="main",file="main.c",line="42"}}'
            )
        elif cmd.startswith("-break-list"):
            rows = ",".join(
                f'bkpt={{number="{n}",type="breakpoint",enabled="y",func="main"}}' for n in breakpoints
            )
            emit(f"{tok}^done,BreakpointTable={{body=[{rows}]}}")
        elif cmd.startswith("-break-delete"):
            bid = int(cmd.split()[-1])
            breakpoints.pop(bid, None)
            emit(f"{tok}^done")
        elif cmd.startswith("-exec-continue") or cmd.startswith("-exec-next") or cmd.startswith("-exec-step"):
            running = True
            emit(f"{tok}^running")
            emit('*running,thread-id="all"')
            if not hang_mode:
                def _hit_bp() -> None:
                    nonlocal running
                    time.sleep(0.05)
                    running = False
                    emit(
                        '*stopped,reason="breakpoint-hit",disp="keep",bkptno="1",'
                        'frame={addr="0x00010510",func="process_frame",file="src/app.c",line="42"},thread-id="1"'
                    )

                threading.Thread(target=_hit_bp, daemon=True).start()
        elif cmd.startswith("-exec-interrupt"):
            emit(f"{tok}^done")
            if running:
                running = False
                emit(
                    '*stopped,reason="signal-received",signal-name="SIGINT",'
                    'frame={addr="0x00010599",func="wait_loop",file="src/app.c",line="88"},thread-id="1"'
                )
        elif cmd.startswith("-stack-list-frames"):
            emit(
                f'{tok}^done,stack=['
                'frame={level="0",addr="0x00010510",func="process_frame",file="src/app.c",line="42"},'
                'frame={level="1",addr="0x00010600",func="main",file="src/main.c",line="15"}]'
            )
        elif cmd.startswith("-stack-list-locals"):
            emit(f'{tok}^done,locals=[{{name="count",type="int",value="7"}},{{name="ptr",type="void *",value="0x0"}}]')
        elif cmd.startswith("-data-evaluate-expression"):
            emit(f'{tok}^done,value="42"')
        elif cmd.startswith("-data-list-register-names"):
            emit(f'{tok}^done,register-names=["r0","r1","sp","pc"]')
        elif cmd.startswith("-data-list-register-values"):
            emit(f'{tok}^done,register-values=[{{number="0",value="0x0"}},{{number="3",value="0x10510"}}]')
        elif cmd.startswith("-thread-info"):
            emit(
                f'{tok}^done,threads=[{{id="1",target-id="Thread 101",state="stopped",'
                'frame={func="process_frame",file="src/app.c",line="42"}}],current-thread-id="1"'
            )
        elif cmd.startswith("-gdb-exit"):
            emit(f"{tok}^exit")
            return 0
        else:
            emit(f'{tok}^error,msg="Unknown mock command: {cmd}"')
        emit("(gdb)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
