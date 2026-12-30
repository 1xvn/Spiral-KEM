"""Delay client TLS shutdown until the server reports a pending EOF read."""
import hashlib
import json
from pathlib import Path
import sys
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
RUNS = ("1-tls", "2-spiral", "3-spiral", "4-tls")


def pending_prefix(raw):
    """Return the complete prefix through the first pending one-byte read."""
    cursor = 0
    stage = 0
    wanted = (b"READ end 17", b"READ begin 1", b"READ pending")
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            return None
        cursor += len(line)
        if not line.startswith(b"READ "):
            continue
        item = line[:-1]
        if not stage and item != wanted[0]:
            if item in (b"READ begin 1", b"READ end 0", b"READ error"):
                raise ValueError("unexpected read before body completion")
            continue
        if item != wanted[stage]:
            raise ValueError("unexpected EOF read sequence")
        stage += 1
        if stage == len(wanted):
            return raw[:cursor]
    return None


def wait_for_pending(log, deadline):
    limit = min(deadline, time.monotonic() + 2)
    while time.monotonic() < limit:
        prefix = pending_prefix(log.read_bytes())
        if prefix is not None and time.monotonic() < limit:
            return prefix
        time.sleep(0.001)
    raise TimeoutError("no pending EOF marker before shutdown")


def main():
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("gate.py NEW_RAW_DIRECTORY")
    sys.path.insert(0, str(Path.cwd() / "protocol_rust"))
    sys.path.insert(0, str(HERE.parent / "tls-record-lengths-0950ecb"))
    import interop
    import observe_lengths

    out = Path(sys.argv[1]).resolve()
    gates = []

    class Client(interop.TLSTransport):
        def shutdown(self, deadline):
            if len(self.headers.groups) != 4 or self.headers.current is not None:
                raise ValueError("expected four completed sends")
            run = RUNS[len(gates)]
            start = time.monotonic_ns()
            prefix = wait_for_pending(out / (run + ".log"), deadline)
            elapsed = time.monotonic_ns() - start
            self.headers.current = []
            try:
                super().shutdown(deadline)
                if self.headers.failed or not self.headers.current:
                    raise ValueError("missing outbound shutdown header")
                gates.append(dict(run=run, wait_ns=elapsed, prefix_bytes=len(prefix),
                                  prefix_sha256=hashlib.sha256(prefix).hexdigest(),
                                  lengths=self.headers.current))
            finally:
                self.headers.current = None

    with patch.object(interop, "TLSTransport", Client):
        try:
            observe_lengths.main()
        except SystemExit as result:
            if result.code not in (0, 1) or len(gates) != 4:
                raise ValueError("incomplete shutdown series") from result
            with (out / "gates.json").open("x") as stream:
                json.dump(gates, stream, indent=2)
                stream.write("\n")
            raise
    raise ValueError("missing collector exit")


if __name__ == "__main__":
    main()
