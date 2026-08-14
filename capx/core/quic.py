"""QUIC v1 Initial packet decryption for ClientHello SNI extraction.

The first flight of an IETF QUIC connection is encrypted with the
publicly-known RFC 9001 / 9002 "Initial" keys, which are derived from the
packet's connection ID via HKDF. Decrypting the CRYPTO frame reveals the
TLS ClientHello, so the SNI hostname can be read without a keylog file.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Iterator, Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from capx.core.l7 import _parse_handshake_sni, _sni_from_stream

_QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
_QUIC_V1 = 0x00000001


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    okm = b""
    t = b""
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def _expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    full_label = b"tls13 " + label
    info = (
        struct.pack(">H", length)
        + bytes([len(full_label)])
        + full_label
        + b"\x00"
    )
    return _hkdf_expand(secret, info, length)


def _initial_keys(conn_id: bytes) -> tuple[bytes, bytes, bytes]:
    """Return ``(key, iv, hp)`` for a QUIC v1 Initial packet."""
    secret = _hkdf_extract(_QUIC_V1_SALT, conn_id)
    secret = _expand_label(secret, b"client in", 32)
    return (
        _expand_label(secret, b"quic key", 16),
        _expand_label(secret, b"quic iv", 12),
        _expand_label(secret, b"quic hp", 16),
    )


def _read_varint(buf: bytes, off: int) -> tuple[int, int]:
    first = buf[off]
    two_bits = first >> 6
    if two_bits == 0:
        return first & 0x3F, off + 1
    if two_bits == 1:
        return ((first & 0x3F) << 8) | buf[off + 1], off + 2
    if two_bits == 2:
        return (
            ((first & 0x3F) << 16)
            | (buf[off + 1] << 8)
            | buf[off + 2],
            off + 3,
        )
    return (
        ((first & 0x3F) << 24)
        | (buf[off + 1] << 16)
        | (buf[off + 2] << 8)
        | buf[off + 3],
        off + 4,
    )


def _aes_ecb(key: bytes, data: bytes) -> bytes:
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(data) + enc.finalize()


def _iter_crypto_frames(buf: bytes) -> Iterator[bytes]:
    """Yield the data of each CRYPTO frame in a decrypted QUIC payload."""
    pos = 0
    while pos < len(buf):
        ftype = buf[pos]
        if ftype == 0x00 or ftype == 0x01:  # PADDING / PING
            pos += 1
            continue
        if ftype == 0x06:  # CRYPTO
            _, pos = _read_varint(buf, pos + 1)
            length, pos = _read_varint(buf, pos)
            yield buf[pos : pos + length]
            pos += length
            continue
        break


def extract_quic_sni(payload: bytes) -> Optional[str]:
    """Decrypt a QUIC v1 Initial packet and return its ClientHello SNI."""
    try:
        if len(payload) < 20 or payload[0] & 0x80 == 0 or payload[0] & 0x40 == 0:
            return None
        if (payload[0] >> 4) & 0x03 != 0x00:  # not an Initial packet
            return None
        if int.from_bytes(payload[1:5], "big") != _QUIC_V1:
            return None

        off = 5
        dcid_len = payload[off]
        off += 1
        dcid = payload[off : off + dcid_len]
        off += dcid_len
        scid_len = payload[off]
        off += 1 + scid_len
        token_len, off = _read_varint(payload, off)
        off += token_len
        _, off = _read_varint(payload, off)
        pn_offset = off  # start of the protected packet number

        if pn_offset + 20 > len(payload):
            return None
        key, iv, hp = _initial_keys(dcid)

        sample = payload[pn_offset + 4 : pn_offset + 20]
        mask = _aes_ecb(hp, sample)
        # Long-header packets protect the four low bits (reserved + pn length).
        unmasked_first = (payload[0] & 0xF0) | ((payload[0] ^ (mask[0] & 0x0F)) & 0x0F)
        pn_len = (unmasked_first & 0x03) + 1
        pn_bytes = bytes(
            b ^ mask[i + 1] for i, b in enumerate(payload[pn_offset : pn_offset + pn_len])
        )
        pn = int.from_bytes(pn_bytes, "big")
        pn_len = len(pn_bytes)

        aad = bytes([unmasked_first]) + payload[1:pn_offset] + pn_bytes
        nonce = int.to_bytes(int.from_bytes(iv, "big") ^ pn, 12, "big")
        ciphertext = payload[pn_offset + pn_len :]
        if len(ciphertext) < 16:
            return None
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception:
        return None

    for data in _iter_crypto_frames(plaintext):
        name = _parse_handshake_sni(data)
        if name is None:
            name = _sni_from_stream(data)
        if name:
            return name
    return None
