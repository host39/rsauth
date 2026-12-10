"""Writes packed-x5c-es256.json: a `packed` registration with a real X.509 attestation
certificate, and an assertion of the new credential, made with Python's `cryptography` package
(OpenSSL) and a CBOR writer of its own, so nothing of rsauth-webauthn or its tests is involved.

Run from the repository root: python3 -I crates/rsauth-webauthn/tests/fixtures/packed_x5c.py
The keys come from fixed scalars, so a new run keeps the keys and the certificates' contents;
ECDSA signatures are randomized, so the signature bytes change. Commit the output, not a rerun.
"""

import base64
import datetime
import hashlib
import json
import pathlib
import struct

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

RP_ID = "example.org"
ORIGIN = "https://example.org"
AAGUID = bytes.fromhex("6a5f1c2e9b3d4f708192a3b4c5d6e7f8")
CREDENTIAL_ID = hashlib.sha256(b"example credential id").digest()
REGISTER_CHALLENGE = hashlib.sha256(b"example registration challenge").digest()
ASSERT_CHALLENGE = hashlib.sha256(b"example assertion challenge").digest()
# id-fido-gen-ce-aaguid: the AAGUID extension of a FIDO attestation certificate.
AAGUID_EXTENSION = ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")
UP, UV, AT = 0x01, 0x04, 0x40


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def key(seed):
    scalar = int.from_bytes(hashlib.sha256(seed).digest(), "big") % (2**255)
    return ec.derive_private_key(scalar, ec.SECP256R1())


# CBOR (RFC 8949), definite lengths only.
def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    if value < 0x100:
        return bytes([major << 5 | 24, value])
    if value < 0x10000:
        return bytes([major << 5 | 25]) + struct.pack(">H", value)
    return bytes([major << 5 | 26]) + struct.pack(">I", value)


def cbor(value):
    if isinstance(value, bool):
        raise TypeError("not used")
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        out = head(5, len(value))
        for name, item in value.items():
            out += cbor(name) + cbor(item)
        return out
    raise TypeError(type(value))


def cose(public):
    numbers = public.public_numbers()
    return {
        1: 2,
        3: -7,
        -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }


def name(common):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Authenticators"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
            x509.NameAttribute(NameOID.COMMON_NAME, common),
        ]
    )


def certificates(ca_key, leaf_key):
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    end = datetime.datetime(2046, 1, 1, tzinfo=datetime.timezone.utc)
    ca = (
        x509.CertificateBuilder()
        .subject_name(name("Example Attestation Root"))
        .issuer_name(name("Example Attestation Root"))
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    # The extension's value is an OCTET STRING holding the 16 bytes.
    aaguid = bytes([0x04, len(AAGUID)]) + AAGUID
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name("Example Attestation Key"))
        .issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(2)
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.UnrecognizedExtension(AAGUID_EXTENSION, aaguid), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return ca, leaf


def client_data(kind, challenge):
    return json.dumps(
        {"type": kind, "challenge": b64(challenge), "origin": ORIGIN, "crossOrigin": False},
        separators=(",", ":"),
    ).encode()


def sign(private, message):
    return private.sign(message, ec.ECDSA(hashes.SHA256()))


def main():
    ca_key = key(b"example attestation root")
    leaf_key = key(b"example attestation key")
    credential = key(b"example credential key")
    ca, leaf = certificates(ca_key, leaf_key)
    rp_hash = hashlib.sha256(RP_ID.encode()).digest()

    attested = AAGUID + struct.pack(">H", len(CREDENTIAL_ID)) + CREDENTIAL_ID
    attested += cbor(cose(credential.public_key()))
    auth_data = rp_hash + bytes([UP | UV | AT]) + struct.pack(">I", 0) + attested
    register_data = client_data("webauthn.create", REGISTER_CHALLENGE)
    statement = {
        "alg": -7,
        "sig": sign(leaf_key, auth_data + hashlib.sha256(register_data).digest()),
        "x5c": [leaf.public_bytes(serialization.Encoding.DER)],
    }
    attestation = cbor({"fmt": "packed", "attStmt": statement, "authData": auth_data})

    assert_auth = rp_hash + bytes([UP | UV]) + struct.pack(">I", 1)
    assert_data = client_data("webauthn.get", ASSERT_CHALLENGE)
    signature = sign(credential, assert_auth + hashlib.sha256(assert_data).digest())

    fixture = {
        "source": "packed_x5c.py in this directory (Python cryptography, see README.md)",
        "rpId": RP_ID,
        "origin": ORIGIN,
        "format": "packed",
        "aaguid": b64(AAGUID),
        "credentialId": b64(CREDENTIAL_ID),
        "attestationRoot": b64(ca.public_bytes(serialization.Encoding.DER)),
        "registration": {
            "challenge": b64(REGISTER_CHALLENGE),
            "clientDataJSON": b64(register_data),
            "attestationObject": b64(attestation),
        },
        "assertion": {
            "challenge": b64(ASSERT_CHALLENGE),
            "clientDataJSON": b64(assert_data),
            "authenticatorData": b64(assert_auth),
            "signature": b64(signature),
        },
    }
    out = pathlib.Path(__file__).with_name("packed-x5c-es256.json")
    out.write_text(json.dumps(fixture, indent=2) + "\n")


if __name__ == "__main__":
    main()
