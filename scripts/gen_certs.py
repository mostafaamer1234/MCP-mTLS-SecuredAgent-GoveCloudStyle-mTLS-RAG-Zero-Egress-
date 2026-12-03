"""Generate a throwaway development PKI for local mutual TLS.

Creates one CA, a server certificate and one client certificate per workload identity.
Each client certificate carries its identity twice: as the subject common name (CN) and
as a SPIFFE-style URI SAN. The server derives the caller's identity from the certificate,
and `config/policy.yaml` grants tools per identity.

Also creates `rogue-agent`, signed by an unrelated CA, so tests can prove that a
certificate from the wrong CA is rejected during the handshake.

Everything written here is git-ignored. In production these certificates come from
AWS Private CA (see infra/terraform/pca.tf).

    python scripts/gen_certs.py --out certs
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ORG = "govcloud-mcp-agent"
TRUST_DOMAIN = "govcloud-mcp.local"
# research-agent / readonly-agent / auditor / monitor are enrolled in config/policy.yaml;
# unenrolled-agent has a valid certificate from the right CA but no policy entry.
CLIENT_IDENTITIES = ("research-agent", "readonly-agent", "auditor", "monitor", "unenrolled-agent")
SERVER_SANS = ("localhost", "mcp-server")


def spiffe_id(name: str) -> str:
    return f"spiffe://{TRUST_DOMAIN}/agent/{name}"


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _write(base: Path, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> None:
    key_path, cert_path = base.with_suffix(".key"), base.with_suffix(".crt")
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key_path.chmod(0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key, now = _key(), dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_leaf(cn: str, ca_key: ec.EllipticCurvePrivateKey, ca_cert: x509.Certificate, *, server: bool) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key, now = _key(), dt.datetime.now(dt.UTC)
    if server:
        sans: list[x509.GeneralName] = [x509.DNSName(n) for n in SERVER_SANS] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    else:
        sans = [x509.UniformResourceIdentifier(spiffe_id(cn))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))  # short-lived: there is no CRL/OCSP in dev
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def generate(out: str | Path, identities: tuple[str, ...] = CLIENT_IDENTITIES) -> Path:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ca_key, ca_cert = make_ca(f"{ORG} dev CA")
    _write(out / "ca", ca_key, ca_cert)
    _write(out / "server", *make_leaf("mcp-server", ca_key, ca_cert, server=True))
    for name in identities:
        _write(out / name, *make_leaf(name, ca_key, ca_cert, server=False))
    rogue_key, rogue_cert = make_ca("untrusted CA")
    _write(out / "rogue-agent", *make_leaf("research-agent", rogue_key, rogue_cert, server=False))  # same CN, wrong CA
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="certs")
    args = parser.parse_args()
    print(f"wrote CA, server and {len(CLIENT_IDENTITIES)} client certificates to {generate(args.out)}")
