"""Rules for the optional `spki_sha256` key on Electrum server entries.

The value is the SHA-256 of the DER SubjectPublicKeyInfo of the server's TLS
certificate: one string, or a list of 1 to 4 strings, each 64 hexadecimal
digits (colons are ignored). It belongs to the SSL endpoint of an entry only:
a TCP or WSS entry that carries it is dropped by the wallet daemon.
"""
import hashlib
import re

PIN_KEY = "spki_sha256"
MAX_PINS = 4
_HEX64 = re.compile(r"[0-9A-Fa-f]{64}")


def _is_valid_pin(value):
    return isinstance(value, str) and _HEX64.fullmatch(value.replace(":", "")) is not None


def is_valid_pin_value(value):
    if isinstance(value, list):
        return 1 <= len(value) <= MAX_PINS and all(_is_valid_pin(v) for v in value)
    return _is_valid_pin(value)


def normalize_pin_value(value):
    """Lower case, colons removed; a string stays a string, a list stays a list."""
    if isinstance(value, list):
        return [v.replace(":", "").lower() for v in value]
    return value.replace(":", "").lower()


def pin_list(value):
    """The pins of a valid value as a list of normalized strings."""
    value = normalize_pin_value(value)
    return value if isinstance(value, list) else [value]


def validate_pins(coin, electrums):
    """Raise ValueError if an entry of electrums/<coin> has an unusable pin.

    A pin must be well formed and the entry must have an SSL endpoint
    ("protocol": "SSL"), because the pin is never emitted for TCP or WSS.
    The message names the file and the server, not the value.
    """
    for entry in electrums:
        if not isinstance(entry, dict) or PIN_KEY not in entry:
            continue
        server = entry.get("url", entry.get("ws_url", "<entry without url>"))
        if not is_valid_pin_value(entry[PIN_KEY]):
            raise ValueError(
                f"electrums/{coin}: server {server}: {PIN_KEY} must be a string or a list "
                f"of 1 to {MAX_PINS} strings, each 64 hexadecimal digits (colons allowed)"
            )
        if str(entry.get("protocol", "")).upper() != "SSL":
            raise ValueError(
                f"electrums/{coin}: server {server}: {PIN_KEY} is only valid on an entry "
                f'with "protocol": "SSL"'
            )


def apply_pin_rule(entry):
    """Keep the pin (normalized) on an SSL entry, remove it from any other entry."""
    if PIN_KEY in entry:
        if entry.get("protocol") == "SSL":
            entry[PIN_KEY] = normalize_pin_value(entry[PIN_KEY])
        else:
            del entry[PIN_KEY]
    return entry


def spki_sha256_of_der_cert(der_cert):
    """SHA-256 (lower-case hex) of the SubjectPublicKeyInfo of a DER certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    public_key = x509.load_der_x509_certificate(der_cert).public_key()
    spki = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()
