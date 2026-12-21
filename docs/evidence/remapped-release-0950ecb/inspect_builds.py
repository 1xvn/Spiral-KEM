"""Read four local candidate builds. Never execute commands from the trace."""
import argparse
import ast
from collections import Counter
import hashlib
import os
from pathlib import Path
import re
import subprocess

PIN = "0950ecb629a9da413b40e06450a16a626f4ead3c"
LOCK = "d696e7f0adeac76f839eee9aaece66f18139876fd6b20374b600b89665b84428"
ROOTS = dict(a="src-a", b="src-b", b2="src-b", c="third-checkout")
NATIVE = b"/spiral-src/protocol_rust/../native_research/spiral_native.c"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def output(*cmd):
    return subprocess.check_output(cmd, text=True, env=dict(os.environ, LC_ALL="C"))


def check(ok, message):
    if not ok:
        raise ValueError(message)


def inventory(root, pattern):
    files = {str(p.relative_to(root)): sha(p.read_bytes()) for p in root.glob(pattern) if p.is_file()}
    check(files, "empty inventory")
    return files


def linker(trace, root):
    with trace.open() as stream:
        line, = (s for s in stream if '/rust-lld",' in s and 'spiral_lab-' in s)
    argv = ast.literal_eval(line[line.index("["):line.rindex("]") + 1])
    check(Path(argv[0]).name == "rust-lld" and line.rstrip().endswith(" = 0"), "link invocation")
    toolchain = argv[0].split("/toolchains/", 1)[0]
    check(toolchain and "/toolchains/" in argv[0], "expected rustup linker")
    args = []
    for arg in argv:
        arg = arg.replace(str(root), "<src>").replace(toolchain, "<toolchain>")
        arg = re.sub(r"deps/rustc\w{6}/", "deps/<tmp>/", arg)
        args.append(re.sub(r"/tmp/cc\w+\.res", "<res>", arg))
    return args, sha(Path(argv[0]).read_bytes())


def layout(elf):
    data = elf.read_bytes()
    sections = {}
    for line in output("readelf", "-SW", elf).splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\.\S+)\s+(\S+)\s+(\w+)\s+(\w+)\s+(\w+)", line)
        if m and m[2] != "NOBITS":
            addr, off, size = (int(m[i], 16) for i in (3, 4, 5))
            sections[m[1]] = (addr, off, data[off:off + size])
    identity = re.search(r"Build ID: ([0-9a-f]+)", output("readelf", "-n", elf))[1]
    address, offset, text = sections[".text"]
    symbols = []
    for line in output("nm", "-nSC", elf).splitlines():
        m = re.fullmatch(r"([0-9a-f]+) ([0-9a-f]+) ([tT]) (.+)", line)
        if m and address <= int(m[1], 16) < address + len(text):
            symbols.append((int(m[1], 16), m[2], m[3], m[4]))
    alloc, = (hex(s[0]) for s in symbols if s[3] == "__rustc::__rust_alloc")
    print("  ELF", len(data), sha(data), "build ID", identity)
    print("  .text VA", hex(address), "offset", hex(offset), "size", len(text), "sha256", sha(text))
    print("  __rustc::__rust_alloc", alloc, "sized t/T", len(symbols))
    return data, sections, [row[1:] for row in symbols]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("--link", choices=ROOTS, help="print one normalized rust-lld argv")
    args = parser.parse_args()
    lab = args.lab.resolve()
    for label, name in ROOTS.items():
        root, run = lab / name, lab / "runs" / label
        if args.link and label != args.link:
            continue
        link, lld = linker(run / "execve", root)
        if args.link:
            print(*link, sep="\n")
            return
        check(output("git", "-C", root, "rev-parse", "HEAD").strip() == PIN
              and not output("git", "-C", root, "status", "--porcelain")
              and sha((root / "protocol_rust/Cargo.lock").read_bytes()) == LOCK, "checkout")
        target = run / "original/target" if label == "b" else root / "protocol_rust/target"
        release = target / "release"
        native, = (release / "build").glob("spiral-protocol-*/out/*-spiral_native.o")
        blob = native.read_bytes()
        generated = inventory(release, "build/*/out/**/*")
        libs = inventory(release / "deps", "*.rlib")
        objs = [Path(x).name for x in link if x.endswith(".o") and "spiral_lab-" in x]
        print(label, "source", PIN, "lock", LOCK, "root bytes", len(os.fsencode(root)))
        print("  linker", lld, "argc", len(link), "spiral_lab objects", len(objs),
              "argv sha256", sha(("\n".join(link) + "\n").encode()))
        raw, sections, sym = layout(release / "spiral-lab")
        tree = output("git", "-C", root, "rev-parse", "HEAD^{tree}").strip()
        check((run / "source").read_text().splitlines() == [PIN, tree], "recorded source")
        check(sha(blob) == (run / "c.sha").read_text().split()[0], "C object hash")
        check(sha(raw) == (run / "sha").read_text().split()[0]
              and (run / "exit").read_text() == "0\n", "build hash or exit")
        check(blob.count(NATIVE) == raw.count(NATIVE) == 1, "C macro path")
        check(all(os.fsencode(lab / n) not in data for n in ROOTS.values() for data in (blob, raw)),
              "unmapped checkout path")
        print("  native", len(blob), sha(blob), "checkout occurrences 0")
        paths = sorted(re.findall(rb"/spiral-src/[-a-zA-Z0-9_./]+?\.(?:rs|c)", sections[".rodata"][2]))
        check(len(paths) == raw.count(b"/spiral-src/") == 5, "expected five mapped paths")
        check(len(objs) > 0 and len(objs) == len(set(objs)), "link object list")
        if label == "a":
            print("  mapped", *(p.decode() for p in paths))
            first = blob, raw, sections, sym, link, paths, generated, libs, lld
            continue
        c0, e0, s0, y0, l0, p0, g0, r0, linker0 = first
        check(lld == linker0 and paths == p0, "linker or path set changed")
        changed = [k for k in sorted(sections.keys() | s0.keys())
                   if k not in sections or k not in s0 or sections[k][2] != s0[k][2]]
        print("  vs a: C equal", blob == c0, "ELF equal", raw == e0, "argv equal", link == l0)
        print("  changed section bytes", ", ".join(changed) or "none")
        print("  symbol multiset equal", Counter(sym) == Counter(y0), "order equal", sym == y0)
        print("  generated", len(generated), "equal", g0 == generated, "rlibs", len(libs),
              "same name and bytes", len(libs.items() & r0.items()))
        print("  equal rlib content hashes counting duplicates",
              sum((Counter(libs.values()) & Counter(r0.values())).values()))
        if libs != r0:
            print("  different rlibs", *sorted(k for k, _ in libs.items() - r0.items()))
        check(blob == c0 and (label == "b" or raw == e0), "shared-source comparison failed")


if __name__ == "__main__":
    main()
