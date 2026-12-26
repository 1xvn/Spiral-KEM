"""Run the existing four-session collector with client TLS header counts."""
import json
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

from OpenSSL import SSL

HERE = Path(__file__).resolve().parent
COLLECTOR = HERE.parent / "matched-tls-0950ecb" / "observe.py"


class Headers:
    def __init__(self):
        self.groups = []
        self.current = None
        self.failed = False

    def error(self, *_):
        self.failed = True

    def observe(self, writing, version, kind, buf, size, connection, arg):
        # SSL3_RT_HEADER only. Do not dereference any other callback buffer.
        if self.current is None or writing != 1 or kind != 0x100:
            return
        if size != 5:
            self.failed = True
            return
        header = SSL._ffi.buffer(buf, 5)[:]
        if header[:3] != b"\x17\x03\x03":
            self.failed = True
            return
        self.current.append(int.from_bytes(header[3:], "big"))

    def finish(self):
        if self.failed or self.current is not None or not self.groups or not all(self.groups):
            raise ValueError("incomplete outbound headers")
        return self.groups


def main():
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("python3 -I -B observe_lengths.py NEW_RAW_DIRECTORY")
    sys.path.insert(0, str(Path.cwd() / "protocol_rust"))
    import interop

    captures = []
    callbacks = []  # Keep the CFFI callbacks alive until all TLS connections close.

    class Client(interop.TLSTransport):
        def __init__(self, sock, ctx, **kwargs):
            self.headers = Headers()
            captures.append(self.headers)
            install = SSL._lib.SSL_CTX_set_msg_callback
            cb = SSL._ffi.callback(SSL._ffi.typeof(install).args[1],
                                   self.headers.observe, onerror=self.headers.error)
            callbacks.append(cb)
            install(ctx._context, cb)
            super().__init__(sock, ctx, **kwargs)

        def send(self, raw, deadline):
            if self.headers.current is not None:
                raise ValueError("overlapping sends")
            self.headers.current = []
            try:
                super().send(raw, deadline)
                self.headers.groups.append(self.headers.current)
            finally:
                self.headers.current = None

    out = Path(sys.argv[1]).resolve()
    with patch.object(interop, "TLSTransport", Client):
        try:
            runpy.run_path(str(COLLECTOR), run_name="__main__")
        except SystemExit as result:
            if result.code not in (0, 1) or len(captures) != 4:
                raise ValueError("incomplete series") from result
            groups = [capture.finish() for capture in captures]
            if any(len(row) != 4 for row in groups):
                raise ValueError("incomplete sends")
            with (out / "headers.json").open("x") as stream:
                json.dump(groups, stream)
                stream.write("\n")
            raise
    raise ValueError("collector did not return an exit code")


if __name__ == "__main__":
    main()
