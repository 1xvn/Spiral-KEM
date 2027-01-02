"""Extend the pinned return observer with one post-store shadow query."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tls-return-0950ecb"))
from prepare import generate as previous

PREVIOUS = "1ca311ea513b47e648fe28ea959a7db90f141b6c5c5d27b4a43b4bad2fbe07b2"

# Paths in the retained image, indexed by the first result store.
# Each tuple ends at the success status store, before it executes.
STORES = {
    0xe06e1: ("rbx", (0xe06e5,)),
    0xe3bd2: ("rbx", (0xe3bd6,)),
    0xd318d: ("rax", (0xd3191,)),
    0xd3782: ("rax", (0xd3786,)),
    0xd3d67: ("rax", (0xd3d6b, 0xd3d6f)),
}

OBSERVE = '''    call = base + 0x12774f
    guard = gdb.Breakpoint(f"*{call:#x}", internal=True)
    stop(call)
    guard.delete()
    slot = reg("rsp") + 0x38
    owner = gdb.selected_thread().ptid
    if reg("r12") != 78 or reg("rdi") + 1 != slot:
        raise ValueError("unexpected result slot")
    points = [gdb.Breakpoint(f"*{base + pc:#x}", internal=True) for pc in STORES]
    gdb.execute("continue", to_string=True)
    site = reg("pc") - base
    ptr, following = STORES[site]
    for point in points:
        point.delete()

    def match_slot():
        if gdb.selected_thread().ptid != owner or reg(ptr) + 1 != slot:
            raise ValueError("unmatched store")

    match_slot()
    for pc in following:
        guard = gdb.Breakpoint(f"*{base + pc:#x}", internal=True)
        stop(base + pc)
        guard.delete()
        match_slot()
    written = shadow(slot)
'''


def generate():
    text = previous()
    if sha256(text.encode()).hexdigest() != PREVIOUS:
        raise ValueError("unexpected return observer")
    text = text.replace("def run():", f"STORES = {STORES!r}\n\ndef run():")
    mark = "    stop(returned)"
    text = text.replace(mark, OBSERVE + mark)
    mark = "    first = shadow(src)"
    text = text.replace(mark, '''    if owner != thread or slot != src:
        raise ValueError("unmatched return")
''' + mark)
    mark = '    record(f"seal-return 78 16 {first}")'
    return text.replace(mark, '    record(f"post-store {site:#x} 78 16 {written}")\n' + mark)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("prepare_slot.py NEW_WATCH_FILE")
    with Path(sys.argv[1]).open("x") as output:
        output.write(generate())
