"""Extract a pinned rustls archive into a new lab and mark server record processing."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tarfile

ARCHIVE = "48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf"
SOURCE = "949fa2a34f9ec44c6fe074adc035c1c09398126131fedd155fac856a703af412"


def prepare(crate, output):
    data = crate.read_bytes()
    if sha256(data).hexdigest() != ARCHIVE:
        raise ValueError("unexpected rustls archive")
    output.mkdir(mode=0o700)
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
        archive.extractall(output, filter="data")
    source = output / "rustls-0.23.46/src/record_layer.rs"
    raw = source.read_bytes()
    if sha256(raw).hexdigest() != SOURCE:
        raise ValueError("unexpected record layer")
    for anchor, line in [
        (b"        let encrypted_len = encr.payload.len();\n",
         b'        std::eprintln!("RECORD begin {}", encrypted_len);\n'),
        (b"            Ok(plaintext) => {\n",
         b'                std::eprintln!("RECORD ok");\n'),
    ]:
        if raw.count(anchor) != 1:
            raise ValueError("unexpected source layout")
        raw = raw.replace(anchor, anchor + line)
    source.write_bytes(raw)
    print(sha256(raw).hexdigest(), "instrumented record_layer.rs")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("prepare.py RUSTLS_CRATE NEW_DIRECTORY")
    prepare(Path(sys.argv[1]), Path(sys.argv[2]))
