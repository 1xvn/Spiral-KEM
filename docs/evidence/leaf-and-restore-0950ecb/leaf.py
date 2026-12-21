"""Change only the test leaf key selection and observe the validated TLS peer."""
import hashlib
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding

if not __debug__ or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != (
    "0950ecb629a9da413b40e06450a16a626f4ead3c"
):
    raise SystemExit("Use the candidate checkout with Python assertions enabled")
sys.path.insert(0, str(Path.cwd() / "protocol_rust"))
import memcheck
import interop

kind = sys.argv.pop(1)
if kind not in ("ed25519", "rsa2048"):
    raise SystemExit("Expected ed25519 or rsa2048")

factory = interop.identities
seen = []


def identities(folder):
    # The candidate fixture creates the CA, TLS leaf and Spiral signer in order.
    generate = ed25519.Ed25519PrivateKey.generate
    leaf = generate() if kind == "ed25519" else rsa.generate_private_key(65537, 2048)
    with patch.object(interop, "Ed25519PrivateKey") as keys:
        keys.generate.side_effect = [generate(), leaf, generate()]
        result = factory(folder)
        assert keys.generate.call_count == 3
    cert = x509.load_pem_x509_certificate((folder / "cert.pem").read_bytes())
    assert cert.public_key() == leaf.public_key()
    seen.append(cert.public_bytes(Encoding.DER))
    return result


class ObservedTLS(memcheck.TLSTransport):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        cert = self.connection.get_peer_certificate().to_cryptography()
        assert cert.public_bytes(Encoding.DER) == seen.pop()
        public = cert.public_key()
        if kind == "ed25519":
            assert isinstance(public, ed25519.Ed25519PublicKey)
        else:
            assert isinstance(public, rsa.RSAPublicKey) and public.key_size == 2048
        print("verified peer", kind, "certificate_sha256",
              hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(), flush=True)


with (
    patch.object(interop, "identities", identities),
    patch.object(memcheck, "TLSTransport", ObservedTLS),
    patch.object(interop, "TLSTransport", ObservedTLS),
):
    memcheck.main()
