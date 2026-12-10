# Recorded Ceremonies

`tests/recorded.rs` checks `WebAuthnVerifier` against these files. None of them comes from this crate or its test encoders, so a mistake shared by the verifier and the tests' own CBOR writer and software authenticator (`tests/ceremonies.rs`) cannot hide here.

| File | Format | Source |
| --- | --- | --- |
| `w3c-none-es256.json` | `none`, ES256 | W3C Web Authentication Level 3, section 16 (Test Vectors), `#sctn-test-vectors-none-es256` |
| `w3c-packed-self-es256.json` | `packed` self attestation, ES256 | W3C Web Authentication Level 3, section 16, `#sctn-test-vectors-packed-self-es256` |
| `packed-x5c-es256.json` | `packed` with an `x5c` attestation certificate, ES256 | `packed_x5c.py` in this directory |

Each file holds the relying party id, the origin, the credential id, the AAGUID, a registration (challenge, `clientDataJSON`, `attestationObject`), and an assertion of the same credential (challenge, `clientDataJSON`, `authenticatorData`, `signature`), with binary values as base64url without padding.

## W3C Test Vectors

The two `w3c-*` files are the specification's test vectors (relying party `example.org`, origin `https://example.org`), copied from the hex in the `webauthn_rp` crate 0.3.0 (MIT OR Apache-2.0), `src/response/register.rs`, tests `es256_test_vector` and `es256_self_attest_test_vector`, which cite the spec anchors above. W3C documents are published under the W3C Software and Document License. The hex was converted to base64url once with a short Python script and nothing else changed.

## Packed With a Certificate

`packed-x5c-es256.json` was made once with Python's `cryptography` package (OpenSSL) and a CBOR writer of the script's own:

```sh
python3 -I crates/rsauth-webauthn/tests/fixtures/packed_x5c.py
```

The script makes an attestation root (P-256, self-signed, `CA:TRUE`) and an attestation certificate it signs (P-256, `CA:FALSE`, subject `OU=Authenticator Attestation`, the AAGUID extension `1.3.6.1.4.1.45724.1.1.4`), a P-256 credential key, the authenticator data, and the attestation statement signed by the attestation key over the authenticator data and the client data hash; then an assertion signed by the credential key with signature counter 1. The root is stored as `attestationRoot`, outside `x5c`, as the specification asks. `openssl verify -CAfile root.pem leaf.pem` accepts the chain. The keys come from fixed seeds, but ECDSA signatures are randomized, so a rerun changes the signature bytes: keep the committed file unless the format changes.
