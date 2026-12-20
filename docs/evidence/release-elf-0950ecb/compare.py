"""Compare release ELF bytes without rewriting either executable. Uses GNU readelf and nm."""
from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

PIN = "0950ecb629a9da413b40e06450a16a626f4ead3c"
LOCK = "d696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428"
ID = ".note.gnu.build-id"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def inspect(label, root):
    def run(*cmd):
        return subprocess.check_output(cmd, cwd=root, env=dict(os.environ, LC_ALL="C")).decode()

    if (run("git", "rev-parse", "HEAD").strip() != PIN or run("git", "status", "--porcelain")
            or digest((root / "protocol_rust/Cargo.lock").read_bytes()) != LOCK):
        raise ValueError("expected a clean candidate tree with the recorded lock")
    elf = root / "protocol_rust/target/release/spiral-lab"
    raw = elf.read_bytes()
    sections = {}
    headers = run("readelf", "-SW", elf)
    for line in headers.splitlines():
        match = re.match(r"\s*\[\s*\d+\]\s+(\.\S+)\s+(\S+)\s+\w+\s+(\w+)\s+(\w+)", line)
        if match and match[2] != "NOBITS":
            start, length = int(match[3], 16), int(match[4], 16)
            sections[match[1]] = (start, raw[start:start + length])
    text_address = int(re.search(r"\]\s+\.text\s+PROGBITS\s+(\w+)",
                                 headers)[1], 16)
    build_id = re.search(r"Build ID: ([0-9a-f]+)", run("readelf", "-n", elf))[1]
    if not sections[ID][1].endswith(bytes.fromhex(build_id)):
        raise ValueError("unexpected build ID note")
    path = os.fsencode(root)
    print(label, "bytes", len(raw), "sha256", digest(raw))
    print("  build ID", build_id, "root bytes", len(path))
    for name in (".text", ".rodata", ".comment"):
        offset, data = sections[name]
        print(" ", name, hex(offset), len(data), digest(data))
    for loc in re.finditer(re.escape(path), raw):
        owner = next(n for n, (off, data) in sections.items() if off <= loc.start() < off + len(data))
        suffix = re.match(rb"/[-a-zA-Z0-9_./]+?\.(?:rs|c)", raw[loc.end():])
        print(" ", owner, hex(loc.start()), "<src>" + (suffix[0].decode() if suffix else ""))
    # Count the union of symbol extents once even when multiple names share an address.
    text = sections[".text"][1]
    covered = bytearray(len(text))
    symbols = []
    for line in run("nm", "-S", "-n", "-C", elf).splitlines():
        sym = re.fullmatch(r"([0-9a-f]+) ([0-9a-f]+) ([tT]) (.+)", line)
        if sym:
            pos, size = int(sym[1], 16) - text_address, int(sym[2], 16)
            if 0 <= pos < len(text) and pos + size <= len(text):
                covered[pos:pos + size] = b"\1" * size
                symbols.append((sym[3], sym[4], size))
    if not symbols:
        raise ValueError("no sized text symbols")
    print("  sized t/T symbols", len(symbols), "covered bytes", sum(covered),
          "uncovered", covered.count(0), "uncovered 0xcc",
          sum(b == 0xcc and not used for b, used in zip(text, covered)))
    if digest(elf.read_bytes()) != digest(raw):
        raise ValueError("ELF changed while reading")
    return raw, sections, symbols


def compare(left, right):
    a, sa, syma = left
    b, sb, symb = right
    changed = [s for s in sa if s not in sb or sa[s][1] != sb[s][1]]
    changed.extend(sorted(sb.keys() - sa.keys()))
    print("identical", a == b, "different section contents", ", ".join(changed) or "none")
    print("same sized t/T symbol multiset", Counter(syma) == Counter(symb),
          "same order", syma == symb)


def native(roots, samples):
    objects = []
    originals = []
    suffix = b"/protocol_rust/../native_research/spiral_native.c"
    for label, root in zip(("A", "B"), roots, strict=True):
        obj, = (root / "protocol_rust/target/release/build").glob("spiral-protocol-*/out/*-spiral_native.o")
        blob = obj.read_bytes()
        path = os.fsencode(root) + suffix
        raw, sections, _ = samples[label]
        if blob.count(path) != 1 or raw.count(path) != 1 or path not in sections[".rodata"][1]:
            raise ValueError("expected the same C source path in object and .rodata")
        print(label, "native object", digest(blob), "bytes", len(blob),
              "path offsets", hex(blob.index(path)), hex(raw.index(path)))
        originals.append(blob)
        objects.append(blob.replace(path, b"<src>" + suffix))
    a, b = originals
    if len(a) == len(b):
        delta = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        print("native differing bytes", len(delta), "first file offsets", list(map(hex, delta[:8])))
    print("C objects equal after replacing that one path in memory", objects[0] == objects[1])


if __name__ == "__main__":
    if len(sys.argv) not in (3, 5):
        raise SystemExit("usage: compare.py A B [RETAINED PREVIOUS_REBUILD]")
    roots = [Path(p).resolve() for p in sys.argv[1:]]
    if len(set(roots)) != len(roots):
        raise SystemExit("expected distinct checkout roots")
    print("source", PIN, "lock", LOCK)
    samples = {k: inspect(k, p) for k, p in zip(("A", "B", "retained", "previous"), roots)}
    native(roots[:2], samples)
    for lhs, rhs in (("A", "B"), ("A", "retained"), ("B", "retained"),
                     ("A", "previous"), ("B", "previous"), ("retained", "previous")):
        if rhs in samples:
            print(lhs, "vs", rhs)
            compare(samples[lhs], samples[rhs])
