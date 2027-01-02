"""Generate a private, single-use observer from the pinned copy observer."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ORIGINAL = HERE.parent / "tls-writev-0950ecb/watch.py"
DIGEST = "e581b7fed8a5f3ccfa65f32f7fbb211206a220921ec0618468dcc5241de63d1e"

# Stop after the call and before testing success. Only save the counts
# if the same thread then takes the success path to the matching copy.
RETURN = """    returned = base + 0x127751
    ret = gdb.Breakpoint(f"*{returned:#x}", internal=True)
    stop(returned)
    ret.delete()
    thread = gdb.selected_thread().ptid
    src, dest = reg("rsp") + 0x38, reg("r13")
    if reg("r12") != 78:
        record("unexpected-return-length")
        return
    first = shadow(src)
    stop(copy)
    if (gdb.selected_thread().ptid != thread or reg("rsp") + 0x38 != src
            or reg("r13") != dest or reg("r12") != 78):
        record("unmatched-copy")
        return
    state = shadow(src)
"""


def generate():
    data = ORIGINAL.read_bytes()
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected original observer")
    text = data.decode().replace("(808, 986, 78)", "(808, 986)")
    start = text.index('    dest = reg("r13")')
    end = text.index("    bp.delete()", start)
    text = text[:start] + RETURN + text[end:]
    marker = '    record(f"copy-source 78 16 {state}")'
    return text.replace(marker, '    record(f"seal-return 78 16 {first}")\n' + marker)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("prepare.py NEW_WATCH_FILE")
    with Path(sys.argv[1]).open("x") as output:
        output.write(generate())
