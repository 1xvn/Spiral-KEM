"""Metadata only. GDB with vgdb, pinned x86-64 SysV images (see attach.py)."""
import os
import re
import gdb

base = int(os.environ["TX_BASE"])
edge = int(os.environ["TX_EDGE"])
out = os.environ["TX_OUTPUT"]


def reg(name):
    return int(gdb.selected_frame().read_register(name))


def record(label):
    with open(out + "/sites.txt", "a") as f:
        print(label, file=f)


def shadow(start):
    try:
        reply = gdb.execute(f"monitor get_vbits {start:#x} 16", to_string=True)
    except gdb.error:
        return "unavailable"
    masks = "".join(reply.split())
    if not re.fullmatch("[0-9a-fA-F]{32}", masks):
        return "unavailable"
    return str(sum(masks[i:i+2] != "00" for i in range(0, 32, 2)))


def stop(address):
    gdb.execute("continue", to_string=True)
    if reg("pc") != address:
        raise ValueError("unexpected stop")


def run():
    # lea rax,[rsp+0x38]; movups xmm0,[rax]; movups [r13+r12],xmm0
    copy = base + 0x127780
    bp = gdb.Breakpoint(f"*{copy:#x}", internal=True)
    open(out + "/ready", "x").close()
    for expected in (808, 986, 78):
        stop(copy)
        if reg("r12") != expected:
            record(f"unexpected-prefix {reg('r12')}")
            return
    dest = reg("r13")
    thread = gdb.selected_thread().ptid
    state = shadow(reg("rsp") + 0x38)
    bp.delete()
    # At the very next writev, read the descriptor only. No reads of iov_base contents.
    writev = edge + 0x1420
    gdb.Breakpoint(f"*{writev:#x}", internal=True)
    stop(writev)
    if gdb.selected_thread().ptid != thread or reg("rdx") != 1:
        record("unmatched-vector")
        return
    descriptor = bytes(gdb.selected_inferior().read_memory(reg("rsi"), 16))
    if int.from_bytes(descriptor[:8], "little") != dest or int.from_bytes(descriptor[8:], "little") != 94:
        record("unmatched-storage")
        return
    record(f"copy-source 78 16 {state}")
    record("matched-iovec 0 94")


try:
    run()
except Exception:
    record("unavailable")
    raise
finally:
    gdb.execute("detach", to_string=True)
open(out + "/done", "x").close()
