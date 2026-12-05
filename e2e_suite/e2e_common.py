"""Shared pure-Python stdlib helpers, independent crypto/PoW oracle,
process/server lifecycle manager, HTTP/SSE client, and test runner for
the opaque-box btc_stratum_engine_rs E2E suite.

Zero third-party dependencies; Python 3.10+ stdlib only.
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import hashlib
import http.client
import json
import math
import os
import py_compile
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from ctypes import wintypes
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable


# ---------------------------------------------------------------------------
# Constants & Domain Parameters
# ---------------------------------------------------------------------------

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_INDEX = {c: i for i, c in enumerate(B58_ALPHABET)}

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_INDEX = {c: i for i, c in enumerate(BECH32_CHARSET)}
BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

DIFF_1_INT = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
MAX_U256 = (1 << 256) - 1

RESERVED_PORTS = frozenset({8080, 8888, 9010, 9222})

FORBIDDEN_JARGON_REQUIRED = (
    "lop3",
    "shf.r.wrap",
    "midstate",
    "e_61",
    "0xa41f32e7",
    "compactsize",
    "sm_86",
)
FORBIDDEN_JARGON_EXTENDED = FORBIDDEN_JARGON_REQUIRED + (
    "nvcuda",
    "bcryptgenrandom",
)

WIF_RE = re.compile(r"\b[KL][1-9A-HJ-NP-Za-km-z]{51}\b")
SECRET_KEY_RE = re.compile(r"(^|_)(wif|priv|private_key|privkey|secret)(_|$)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Pure-Python Hash Primitives (SHA-256, SHA-256d, COSIC RIPEMD-160, HASH160)
# ---------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


_RMD_R1 = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RMD_R2 = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_RMD_S1 = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_RMD_S2 = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_RMD_K1 = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_RMD_K2 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rol32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | ((~x & 0xFFFFFFFF) & z)
    if j < 48:
        return (x | (~y & 0xFFFFFFFF)) ^ z
    if j < 64:
        return (x & z) | (y & (~z & 0xFFFFFFFF))
    return x ^ (y | (~z & 0xFFFFFFFF))


def ripemd160(data: bytes) -> bytes:
    """Pure-Python COSIC RIPEMD-160 (immune to OpenSSL legacy provider config)."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(bit_len.to_bytes(8, "little"))

    h0, h1, h2, h3, h4 = (
        0x67452301,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    )

    for offset in range(0, len(padded), 64):
        block = padded[offset : offset + 64]
        x = [int.from_bytes(block[i : i + 4], "little") for i in range(0, 64, 4)]

        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4

        for j in range(80):
            rnd = j >> 4
            tl = (al + _rmd_f(j, bl, cl, dl) + x[_RMD_R1[j]] + _RMD_K1[rnd]) & 0xFFFFFFFF
            tl = (_rol32(tl, _RMD_S1[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, tl

            tr = (ar + _rmd_f(79 - j, br, cr, dr) + x[_RMD_R2[j]] + _RMD_K2[rnd]) & 0xFFFFFFFF
            tr = (_rol32(tr, _RMD_S2[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, tr

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return b"".join(w.to_bytes(4, "little") for w in (h0, h1, h2, h3, h4))


def hash160(data: bytes) -> bytes:
    return ripemd160(sha256(data))


# ---------------------------------------------------------------------------
# Pure-Python secp256k1 Curve & Key Verification
# ---------------------------------------------------------------------------

def _secp_point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def secp_scalar_mult(
    k: int, point: tuple[int, int] = SECP_G
) -> tuple[int, int]:
    if not (1 <= k < SECP_N):
        raise ValueError(f"secp256k1 scalar out of range [1, n-1]: {k}")
    acc: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            acc = _secp_point_add(acc, addend)
        addend = _secp_point_add(addend, addend)
        k >>= 1
    if acc is None:
        raise ValueError("secp256k1 point at infinity")
    return acc


def privkey_to_compressed_pubkey(priv32: bytes) -> bytes:
    if len(priv32) != 32:
        raise ValueError(f"expected 32-byte private key, got {len(priv32)}")
    k = int.from_bytes(priv32, "big")
    x, y = secp_scalar_mult(k, SECP_G)
    prefix = 0x02 | (y & 1)
    return bytes([prefix]) + x.to_bytes(32, "big")


def verify_compressed_pubkey_on_curve(pubkey: bytes) -> bool:
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        return False
    x = int.from_bytes(pubkey[1:], "big")
    if not (0 <= x < SECP_P):
        return False
    y2 = (pow(x, 3, SECP_P) + 7) % SECP_P
    return pow(y2, (SECP_P - 1) // 2, SECP_P) == 1


# ---------------------------------------------------------------------------
# Base58Check & Compressed WIF Codec
# ---------------------------------------------------------------------------

def b58encode_check(payload: bytes) -> str:
    full = payload + sha256d(payload)[:4]
    num = int.from_bytes(full, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(B58_ALPHABET[rem])
    leading_zeros = len(full) - len(full.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def b58decode_check(s: str) -> bytes:
    if not s:
        raise ValueError("empty Base58 string")
    num = 0
    for ch in s:
        if ch not in B58_INDEX:
            raise ValueError(f"invalid Base58 character: {ch!r}")
        num = num * 58 + B58_INDEX[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_ones = len(s) - len(s.lstrip("1"))
    full = (b"\x00" * leading_ones) + raw
    if len(full) < 4:
        raise ValueError("Base58Check payload too short")
    payload, checksum = full[:-4], full[-4:]
    if sha256d(payload)[:4] != checksum:
        raise ValueError("Base58Check checksum mismatch")
    return payload


def encode_wif_compressed(priv32: bytes) -> str:
    if len(priv32) != 32:
        raise ValueError("priv32 must be 32 bytes")
    k = int.from_bytes(priv32, "big")
    if not (1 <= k < SECP_N):
        raise ValueError("private key out of secp256k1 range")
    return b58encode_check(b"\x80" + priv32 + b"\x01")


def decode_wif_compressed(wif: str) -> bytes:
    payload = b58decode_check(wif)
    if len(payload) != 34:
        raise ValueError(f"compressed WIF payload must be 34 bytes, got {len(payload)}")
    if payload[0] != 0x80:
        raise ValueError(f"expected mainnet WIF prefix 0x80, got {payload[0]:#x}")
    if payload[33] != 0x01:
        raise ValueError(f"expected compressed WIF suffix 0x01, got {payload[33]:#x}")
    priv32 = payload[1:33]
    k = int.from_bytes(priv32, "big")
    if not (1 <= k < SECP_N):
        raise ValueError("WIF scalar out of secp256k1 range")
    return priv32


# ---------------------------------------------------------------------------
# BIP-173 Bech32 Decoder / Encoder & Wallet Consistency Verifier
# ---------------------------------------------------------------------------

def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_verify_checksum(hrp: str, data: list[int]) -> bool:
    # Strictly BIP-173 (constant == 1), never Bech32m.
    return _bech32_polymod(_bech32_hrp_expand(hrp) + data) == 1


def _bech32_create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: list[int]) -> str:
    combined = data + _bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in combined)


def bech32_decode(bech: str) -> tuple[str | None, list[int] | None]:
    if not bech or len(bech) > 90:
        return None, None
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        return None, None
    if bech.lower() != bech and bech.upper() != bech:
        return None, None
    bech_l = bech.lower()
    pos = bech_l.rfind("1")
    if pos < 1 or pos + 7 > len(bech_l):
        return None, None
    hrp = bech_l[:pos]
    data_part = bech_l[pos + 1 :]
    data: list[int] = []
    for ch in data_part:
        if ch not in BECH32_INDEX:
            return None, None
        data.append(BECH32_INDEX[ch])
    if not _bech32_verify_checksum(hrp, data):
        return None, None
    return hrp, data[:-6]


def _convertbits(data: bytes | list[int], frombits: int, tobits: int, pad: bool = True) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def decode_segwit_address(expected_hrp: str, addr: str) -> tuple[int | None, bytes | None]:
    hrp, data = bech32_decode(addr)
    if hrp is None or data is None or hrp != expected_hrp or len(data) < 1:
        return None, None
    witver = data[0]
    if witver > 16:
        return None, None
    # BIP-173 only covers witness v0; reject v1+ here too (requires Bech32m).
    if witver != 0:
        return None, None
    decoded = _convertbits(data[1:], 5, 8, pad=False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return None, None
    if witver == 0 and len(decoded) not in (20, 32):
        return None, None
    return witver, bytes(decoded)


def encode_p2wpkh_mainnet(program20: bytes) -> str:
    if len(program20) != 20:
        raise ValueError(f"P2WPKH witness program must be 20 bytes, got {len(program20)}")
    words = _convertbits(program20, 8, 5, pad=True)
    assert words is not None
    return bech32_encode("bc", [0] + words)


def address_to_script_pubkey(addr: str) -> bytes:
    if not isinstance(addr, str) or not addr:
        raise ValueError("empty address")
    witver, prog = decode_segwit_address("bc", addr)
    if witver != 0 or prog is None or len(prog) != 20:
        raise ValueError(f"invalid mainnet P2WPKH bc1q address: {addr!r}")
    return b"\x00\x14" + prog


def verify_wallet_consistency(
    address: str,
    pubkey_hex: str,
    wif: str | None = None,
    privkey_hex: str | None = None,
) -> dict[str, bytes]:
    if not isinstance(address, str) or not address.islower():
        raise AssertionError(f"address must be lowercase bc1q..., got {address!r}")
    witver, program20 = decode_segwit_address("bc", address)
    if witver != 0 or program20 is None or len(program20) != 20:
        raise AssertionError(f"invalid BIP-173 P2WPKH address: {address!r}")

    pubkey = bytes.fromhex(pubkey_hex)
    if len(pubkey) != 33 or pubkey[0] not in (0x02, 0x03):
        raise AssertionError(f"expected 33-byte compressed pubkey, got {pubkey_hex!r}")
    if not verify_compressed_pubkey_on_curve(pubkey):
        raise AssertionError(f"pubkey is not on secp256k1 curve: {pubkey_hex!r}")

    derived_prog = hash160(pubkey)
    if derived_prog != program20:
        raise AssertionError(
            f"HASH160(pubkey)={derived_prog.hex()} != witness_program={program20.hex()}"
        )
    if encode_p2wpkh_mainnet(program20) != address:
        raise AssertionError("Bech32 re-encode mismatch")

    priv_from_wif: bytes | None = None
    if wif is not None:
        priv_from_wif = decode_wif_compressed(wif)
        if privkey_to_compressed_pubkey(priv_from_wif) != pubkey:
            raise AssertionError("WIF derived pubkey != pubkey_hex")

    if privkey_hex is not None:
        if len(privkey_hex) != 64 or privkey_hex != privkey_hex.lower():
            raise AssertionError(f"privkey_hex must be 64 lowercase hex chars: {privkey_hex!r}")
        priv_raw = bytes.fromhex(privkey_hex)
        if priv_from_wif is not None and priv_raw != priv_from_wif:
            raise AssertionError("privkey_hex != WIF decoded private key")
        if privkey_to_compressed_pubkey(priv_raw) != pubkey:
            raise AssertionError("privkey_hex derived pubkey != pubkey_hex")

    return {"program20": program20, "script_pubkey": b"\x00\x14" + program20}


# ---------------------------------------------------------------------------
# Difficulty, Target, Coinbase Builder, 80-Byte Header & PoW Oracle
# ---------------------------------------------------------------------------

def difficulty_to_target_le(diff: float) -> bytes:
    if not isinstance(diff, (int, float)) or isinstance(diff, bool):
        raise ValueError(f"invalid difficulty type: {diff!r}")
    if not math.isfinite(diff) or diff <= 0.0:
        raise ValueError(f"difficulty must be finite > 0, got {diff!r}")
    frac = Fraction(diff)
    t = (DIFF_1_INT * frac.denominator) // frac.numerator
    if t > MAX_U256:
        t = MAX_U256
    return t.to_bytes(32, "little")


def nbits_to_target_le(nbits_u32: int) -> bytes:
    exp = (nbits_u32 >> 24) & 0xFF
    mant = nbits_u32 & 0x007FFFFF
    if nbits_u32 & 0x00800000:
        raise ValueError(f"negative compact target nbits: {nbits_u32:#010x}")
    if exp <= 3:
        t = mant >> (8 * (3 - exp))
    else:
        t = mant << (8 * (exp - 3))
    if t > MAX_U256:
        t = MAX_U256
    return t.to_bytes(32, "little")


def hash_le_to_difficulty(hash_le: bytes) -> float:
    if len(hash_le) != 32:
        raise ValueError("hash_le must be 32 bytes")
    h = int.from_bytes(hash_le, "little")
    if h == 0:
        return float("inf")
    return float(Fraction(DIFF_1_INT, h))


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("compact_size cannot encode negative integer")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def encode_bip34_height(height: int) -> bytes:
    if height < 0:
        raise ValueError("block height must be >= 0")
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    raw = height.to_bytes((height.bit_length() + 7) // 8, "little")
    if raw[-1] & 0x80:
        raw += b"\x00"
    return bytes([len(raw)]) + raw


def build_coinbase_parts(
    height: int,
    extranonce1_len: int,
    extranonce2_len: int,
    outputs: list[tuple[int, bytes]],
    pool_tag: bytes = b"Public-Pool",
    locktime: int = 0,
) -> tuple[bytes, bytes]:
    script_sig_prefix = encode_bip34_height(height) + pool_tag
    total_script_sig_len = len(script_sig_prefix) + extranonce1_len + extranonce2_len
    if not (2 <= total_script_sig_len <= 100):
        raise ValueError(f"coinbase scriptSig length out of Bitcoin [2,100] range: {total_script_sig_len}")
    coinb1 = (
        (2).to_bytes(4, "little")
        + b"\x01"
        + (b"\x00" * 32)
        + b"\xff\xff\xff\xff"
        + compact_size(total_script_sig_len)
        + script_sig_prefix
    )
    out_bytes = bytearray()
    for sats, spk in outputs:
        out_bytes.extend(sats.to_bytes(8, "little"))
        out_bytes.extend(compact_size(len(spk)))
        out_bytes.extend(spk)
    coinb2 = (
        b"\xff\xff\xff\xff"
        + compact_size(len(outputs))
        + bytes(out_bytes)
        + locktime.to_bytes(4, "little")
    )
    return coinb1, coinb2


def reconstruct_coinbase_and_merkle(
    coinb1_hex: str,
    extranonce1_hex: str,
    extranonce2_hex: str,
    coinb2_hex: str,
    merkle_branches_hex: list[str],
) -> tuple[bytes, bytes, bytes]:
    coinbase = bytes.fromhex(coinb1_hex + extranonce1_hex + extranonce2_hex + coinb2_hex)
    coinbase_txid_le = sha256d(coinbase)
    cur = coinbase_txid_le
    for branch_hex in merkle_branches_hex:
        branch = bytes.fromhex(branch_hex)
        if len(branch) != 32:
            raise ValueError(f"merkle branch must be 32 bytes, got {len(branch)}")
        cur = sha256d(cur + branch)
    return coinbase, coinbase_txid_le, cur


def reconstruct_header_80b(
    version_be8: str,
    prevhash_stratum_hex: str,
    merkle_root: bytes,
    ntime_be8: str,
    nbits_be8: str,
    nonce_be8: str,
) -> bytes:
    version_le = int(version_be8, 16).to_bytes(4, "little")
    prev_raw = bytes.fromhex(prevhash_stratum_hex)
    if len(prev_raw) != 32:
        raise ValueError(f"prevhash must be 32 bytes, got {len(prev_raw)}")
    prevhash_le = b"".join(prev_raw[i : i + 4][::-1] for i in range(0, 32, 4))
    if len(merkle_root) != 32:
        raise ValueError("merkle_root must be 32 bytes")
    ntime_le = int(ntime_be8, 16).to_bytes(4, "little")
    nbits_le = int(nbits_be8, 16).to_bytes(4, "little")
    nonce_le = int(nonce_be8, 16).to_bytes(4, "little")
    header = version_le + prevhash_le + merkle_root + ntime_le + nbits_le + nonce_le
    if len(header) != 80:
        raise AssertionError(f"expected 80B header, got {len(header)}")
    return header


@dataclasses.dataclass(frozen=True)
class PowVerificationResult:
    meets_target: bool
    hash_le: bytes
    hash_be_hex: str
    target_le: bytes
    achieved_difficulty: float
    header_80b: bytes
    merkle_root: bytes
    coinbase_txid_le: bytes


def verify_pow_share(
    job: Any,
    extranonce1_hex: str,
    extranonce2_hex: str,
    ntime_be8: str,
    nonce_be8: str,
    difficulty: float,
) -> PowVerificationResult:
    if isinstance(job, dict):
        coinb1_hex = job["coinb1_hex"]
        coinb2_hex = job["coinb2_hex"]
        merkle_branches_hex = job["merkle_branches_hex"]
        version_be8 = job["version_be8"]
        prevhash_stratum_hex = job["prevhash_stratum_hex"]
        nbits_be8 = job["nbits_be8"]
    else:
        coinb1_hex = job.coinb1_hex
        coinb2_hex = job.coinb2_hex
        merkle_branches_hex = job.merkle_branches_hex
        version_be8 = job.version_be8
        prevhash_stratum_hex = job.prevhash_stratum_hex
        nbits_be8 = job.nbits_be8

    _, coinbase_txid_le, merkle_root = reconstruct_coinbase_and_merkle(
        coinb1_hex,
        extranonce1_hex,
        extranonce2_hex,
        coinb2_hex,
        merkle_branches_hex,
    )
    header_80b = reconstruct_header_80b(
        version_be8,
        prevhash_stratum_hex,
        merkle_root,
        ntime_be8,
        nbits_be8,
        nonce_be8,
    )
    hash_le = sha256d(header_80b)
    target_le = difficulty_to_target_le(difficulty)
    meets_target = int.from_bytes(hash_le, "little") <= int.from_bytes(target_le, "little")
    return PowVerificationResult(
        meets_target=meets_target,
        hash_le=hash_le,
        hash_be_hex=hash_le[::-1].hex(),
        target_le=target_le,
        achieved_difficulty=hash_le_to_difficulty(hash_le),
        header_80b=header_80b,
        merkle_root=merkle_root,
        coinbase_txid_le=coinbase_txid_le,
    )


# ---------------------------------------------------------------------------
# Binary Discovery, Ephemeral Port Allocator & CLI Capability Probing
# ---------------------------------------------------------------------------

def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def find_exe_path(explicit: str | None = None) -> str:
    candidates: list[Path] = []
    env_override = explicit or os.environ.get("E2E_EXE_PATH", "").strip()
    if env_override:
        p = Path(env_override)
        if not p.is_file():
            raise FileNotFoundError(f"Specified btc_stratum_engine_rs binary not found: {p}")
        return str(p.resolve())

    root = repo_root()
    candidates.append(root / "target" / "release" / "btc_stratum_engine_rs.exe")
    candidates.append(root / "target" / "debug" / "btc_stratum_engine_rs.exe")
    for cand in candidates:
        if cand.is_file():
            return str(cand.resolve())
    raise FileNotFoundError(
        "Could not locate btc_stratum_engine_rs.exe in target\\release or target\\debug. "
        "Build with `cargo build --release` or pass -ExePath."
    )


def alloc_ephemeral_port() -> int:
    for _ in range(16):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        finally:
            s.close()
        if port not in RESERVED_PORTS and port > 1024:
            return port
    raise RuntimeError("Failed to allocate non-reserved ephemeral TCP port")


@dataclasses.dataclass(frozen=True)
class CliCapabilities:
    help_text: str
    port_flag: str = "--port"
    port_eq: bool = False
    no_browser_flag: str | None = None
    data_dir_flag: str | None = None
    host_flag: str | None = None


_CLI_CACHE: dict[str, CliCapabilities] = {}


def _parse_port_flag(help_text: str) -> tuple[str, bool]:
    m_long = re.search(r"(--port|--http-port|--listen-port)(?![-\w])(=?)", help_text)
    if m_long:
        return m_long.group(1), m_long.group(2) == "="
    m_short = re.search(r"(-p)(?![-\w])(=?)", help_text)
    if m_short:
        return m_short.group(1), m_short.group(2) == "="
    return "--port", False


def probe_cli_flags(exe_path: str) -> CliCapabilities:
    resolved = str(Path(exe_path).resolve())
    if resolved in _CLI_CACHE:
        return _CLI_CACHE[resolved]

    help_text = ""
    tmp_dir = tempfile.mkdtemp(prefix="btc_e2e_probe_")
    try:
        for flag in ("--help", "-h"):
            try:
                proc = subprocess.run(
                    [resolved, flag],
                    cwd=tmp_dir,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=5.0,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                if proc.stdout and len(proc.stdout.strip()) > 0:
                    help_text = proc.stdout
                    break
            except (subprocess.SubprocessError, OSError):
                continue
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    port_flag, port_eq = _parse_port_flag(help_text)

    no_browser_flag = None
    m_nb = re.search(r"(--no-browser|--no-open|--headless|--server-only)\b", help_text)
    if m_nb:
        no_browser_flag = m_nb.group(1)

    data_dir_flag = None
    m_dd = re.search(r"(--data-dir|--wallet-dir|--work-dir)\b", help_text)
    if m_dd:
        data_dir_flag = m_dd.group(1)

    host_flag = None
    m_host = re.search(r"(--host|--bind)\b", help_text)
    if m_host:
        host_flag = m_host.group(1)

    caps = CliCapabilities(
        help_text=help_text,
        port_flag=port_flag,
        port_eq=port_eq,
        no_browser_flag=no_browser_flag,
        data_dir_flag=data_dir_flag,
        host_flag=host_flag,
    )
    _CLI_CACHE[resolved] = caps
    return caps


# ---------------------------------------------------------------------------
# Windows Job Object (KILL_ON_JOB_CLOSE) & ManagedServer
# ---------------------------------------------------------------------------

class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _WindowsJobObject:
    JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

    def __init__(self) -> None:
        self.handle: int | None = None
        if os.name != "nt":
            return
        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k32.SetInformationJobObject.restype = wintypes.BOOL
        k32.SetInformationJobObject.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        h = k32.CreateJobObjectW(None, None)
        if not h:
            raise OSError("CreateJobObjectW failed")
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = k32.SetInformationJobObject(
            h,
            self.JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            k32.CloseHandle(h)
            raise OSError("SetInformationJobObject failed")
        self.handle = h

    def assign(self, pid: int) -> None:
        if os.name != "nt" or not self.handle:
            return
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        p_handle = k32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)
        if not p_handle:
            return
        try:
            k32.AssignProcessToJobObject(self.handle, p_handle)
        finally:
            k32.CloseHandle(p_handle)

    def close(self) -> None:
        if os.name == "nt" and self.handle:
            ctypes.windll.kernel32.CloseHandle(self.handle)
            self.handle = None


class HttpClient:
    def __init__(self, host: str, port: int, timeout: float = 10.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            hdrs = dict(headers or {})
            payload: bytes | None
            if isinstance(body, str):
                payload = body.encode("utf-8")
            else:
                payload = body
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def get_json(self, path: str) -> tuple[int, dict[str, str], Any, str]:
        status, headers, raw = self.request("GET", path)
        text = raw.decode("utf-8", errors="replace")
        obj = json.loads(text) if text.strip() else None
        return status, headers, obj, text

    def post_json(self, path: str, payload: Any) -> tuple[int, dict[str, str], Any, str]:
        raw_body = json.dumps(payload).encode("utf-8")
        status, headers, raw = self.request(
            "POST",
            path,
            body=raw_body,
            headers={"Content-Type": "application/json"},
        )
        text = raw.decode("utf-8", errors="replace")
        try:
            obj = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            obj = None
        return status, headers, obj, text

    def raw_tcp(self, payload: bytes, read_timeout: float = 2.0) -> bytes:
        s = socket.create_connection((self.host, self.port), timeout=read_timeout)
        try:
            s.settimeout(read_timeout)
            s.sendall(payload)
            chunks: list[bytes] = []
            while True:
                try:
                    data = s.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                except socket.timeout:
                    break
            return b"".join(chunks)
        finally:
            s.close()


class SSEStream:
    """Raw-socket HTTP/1.1 SSE reader supporting non-chunked and chunked streams."""

    def __init__(self, host: str, port: int, path: str = "/api/events", connect_timeout: float = 5.0) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.connect_timeout = connect_timeout
        self._sock: socket.socket | None = None
        self.status: int = 0
        self.headers: dict[str, str] = {}
        self._raw_buf = bytearray()
        self._buf = bytearray()
        self._chunked: bool = False
        self._chunk_rem: int | None = None
        self._chunk_eof: bool = False
        self._eof: bool = False

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
        self._sock = sock
        try:
            sock.settimeout(self.connect_timeout)
            req = (
                f"GET {self.path} HTTP/1.1\r\n"
                f"Host: {self.host}:{self.port}\r\n"
                f"Accept: text/event-stream\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(req)

            deadline = time.monotonic() + self.connect_timeout
            while True:
                sep_idx = self._raw_buf.find(b"\r\n\r\n")
                if sep_idx != -1:
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"SSE headers timed out after {self.connect_timeout}s")
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("SSE connection closed before HTTP headers completed")
                self._raw_buf.extend(chunk)

            header_bytes = bytes(self._raw_buf[:sep_idx])
            del self._raw_buf[: sep_idx + 4]

            lines = header_bytes.decode("latin-1", errors="replace").split("\r\n")
            if not lines or " " not in lines[0]:
                raise ValueError(f"Malformed HTTP status line from SSE: {lines[:1]!r}")
            parts = lines[0].split(" ", 2)
            self.status = int(parts[1])
            self.headers = {}
            for hdr_line in lines[1:]:
                if ":" in hdr_line:
                    k, v = hdr_line.split(":", 1)
                    k_low = k.strip().lower()
                    v_str = v.strip()
                    if k_low in self.headers:
                        self.headers[k_low] = f"{self.headers[k_low]}, {v_str}"
                    else:
                        self.headers[k_low] = v_str

            self._chunked = "chunked" in self.headers.get("transfer-encoding", "").lower()
            self._chunk_rem = None
            self._chunk_eof = False
            self._eof = False
            self._drain_raw_to_buf()
            sock.settimeout(0.35)
        except Exception:
            self.close()
            raise

    def __enter__(self) -> "SSEStream":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _drain_raw_to_buf(self) -> int:
        added = 0
        if not self._chunked:
            if self._raw_buf:
                added = len(self._raw_buf)
                self._buf.extend(self._raw_buf)
                self._raw_buf.clear()
            return added

        while not self._chunk_eof:
            if self._chunk_rem is None:
                nl = self._raw_buf.find(b"\r\n")
                if nl == -1:
                    break
                line = bytes(self._raw_buf[:nl])
                del self._raw_buf[: nl + 2]
                size_part = line.split(b";", 1)[0].strip()
                if not size_part:
                    continue
                sz = int(size_part, 16)
                if sz == 0:
                    self._chunk_eof = True
                    break
                self._chunk_rem = sz
            elif self._chunk_rem > 0:
                if not self._raw_buf:
                    break
                take = min(self._chunk_rem, len(self._raw_buf))
                self._buf.extend(self._raw_buf[:take])
                del self._raw_buf[:take]
                self._chunk_rem -= take
                added += take
            else:
                if len(self._raw_buf) < 2:
                    break
                if self._raw_buf[:2] == b"\r\n":
                    del self._raw_buf[:2]
                elif self._raw_buf[:1] == b"\n":
                    del self._raw_buf[:1]
                self._chunk_rem = None
        return added

    def _read_some(self) -> bool:
        if self._eof or self._chunk_eof or self._sock is None:
            return False
        try:
            chunk = self._sock.recv(4096)
        except (TimeoutError, socket.timeout):
            return True
        except OSError:
            self._eof = True
            return False
        if not chunk:
            self._eof = True
            added = self._drain_raw_to_buf()
            return added > 0
        self._raw_buf.extend(chunk)
        self._drain_raw_to_buf()
        return True

    def _pop_event(self) -> dict[str, Any] | None:
        while True:
            idx_rn = self._buf.find(b"\r\n\r\n")
            idx_nn = self._buf.find(b"\n\n")
            if idx_rn == -1 and idx_nn == -1:
                return None
            if idx_rn != -1 and (idx_nn == -1 or idx_rn < idx_nn):
                raw_block = bytes(self._buf[:idx_rn])
                del self._buf[: idx_rn + 4]
            else:
                raw_block = bytes(self._buf[:idx_nn])
                del self._buf[: idx_nn + 2]

            event_name = "message"
            event_id = None
            data_lines: list[str] = []
            for raw_line in raw_block.splitlines():
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r")
                if not line or line.startswith(":"):
                    continue
                if ":" in line:
                    field, val = line.split(":", 1)
                    if val.startswith(" "):
                        val = val[1:]
                else:
                    field, val = line, ""
                if field == "event":
                    event_name = val
                elif field == "data":
                    data_lines.append(val)
                elif field == "id":
                    event_id = val

            if not data_lines:
                continue
            data_str = "\n".join(data_lines)
            parsed = None
            try:
                parsed = json.loads(data_str)
            except json.JSONDecodeError:
                parsed = None
            return {
                "event": event_name,
                "id": event_id,
                "data": data_str,
                "json": parsed,
            }

    def read_events(self, timeout_s: float = 5.0, max_events: int | None = None) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            ev = self._pop_event()
            if ev is not None:
                events.append(ev)
                if max_events is not None and len(events) >= max_events:
                    break
                continue
            if not self._read_some():
                break
        return events

    def wait_for_event(
        self,
        predicate: Callable[[dict[str, Any]], bool],
        timeout_s: float = 10.0,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        seen: list[dict[str, Any]] = []
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            ev = self._pop_event()
            if ev is not None:
                seen.append(ev)
                if predicate(ev):
                    return ev, seen
                continue
            if not self._read_some():
                break
        return None, seen


class ManagedServer:
    """Isolated btc_stratum_engine_rs.exe instance with Job Object & clean teardown."""

    def __init__(
        self,
        exe_path: str,
        work_dir: str | Path | None = None,
        extra_args: list[str] | None = None,
        ready_timeout_s: float = 15.0,
        keep_on_fail: bool = False,
    ) -> None:
        self.exe_path = str(Path(exe_path).resolve())
        self.caps = probe_cli_flags(self.exe_path)
        self.owns_temp_dir = work_dir is None
        self.work_dir = (
            Path(work_dir)
            if work_dir is not None
            else Path(tempfile.mkdtemp(prefix="btc_e2e_"))
        )
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.extra_args = list(extra_args or [])
        self.ready_timeout_s = ready_timeout_s
        self.keep_on_fail = keep_on_fail

        self.port: int = 0
        self.proc: subprocess.Popen[bytes] | None = None
        self._job: _WindowsJobObject | None = None
        self._stdout_fh: Any = None
        self._stderr_fh: Any = None
        self.stdout_path = self.work_dir / "server.stdout.log"
        self.stderr_path = self.work_dir / "server.stderr.log"
        self._failed = False

    def __enter__(self) -> "ManagedServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            self._failed = True
        self.stop()

    def http(self, timeout: float = 10.0) -> HttpClient:
        return HttpClient("127.0.0.1", self.port, timeout=timeout)

    def get_state(self) -> dict[str, Any]:
        status, _, obj, text = self.http().get_json("/api/state")
        if status != 200 or not isinstance(obj, dict):
            raise AssertionError(f"GET /api/state failed: status={status}, body={text[:400]!r}")
        return obj

    def read_logs(self) -> str:
        parts: list[str] = []
        for label, path in (("STDOUT", self.stdout_path), ("STDERR", self.stderr_path)):
            if path.is_file():
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                tail = "\n".join(lines[-40:])
                parts.append(f"--- {label} (tail 40) ---\n{tail}")
        return "\n".join(parts)

    def _build_cmd(self, port: int) -> list[str]:
        cmd = [self.exe_path]
        if self.caps.port_eq:
            cmd.append(f"{self.caps.port_flag}={port}")
        else:
            cmd.extend([self.caps.port_flag, str(port)])
        if self.caps.host_flag:
            cmd.extend([self.caps.host_flag, "127.0.0.1"])
        if self.caps.no_browser_flag:
            cmd.append(self.caps.no_browser_flag)
        if self.caps.data_dir_flag:
            cmd.extend([self.caps.data_dir_flag, str(self.work_dir)])
        cmd.extend(self.extra_args)
        return cmd

    def start(self) -> None:
        last_err: Exception | None = None
        for attempt in range(3):
            port = alloc_ephemeral_port()
            self.port = port
            cmd = self._build_cmd(port)
            self._stdout_fh = open(self.stdout_path, "wb")
            self._stderr_fh = open(self.stderr_path, "wb")
            creation_flags = 0
            if os.name == "nt":
                creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW

            try:
                self._job = _WindowsJobObject()
                self.proc = subprocess.Popen(
                    cmd,
                    cwd=str(self.work_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=self._stdout_fh,
                    stderr=self._stderr_fh,
                    creationflags=creation_flags,
                )
            except OSError:
                self._failed = True
                self._cleanup_process_only()
                if self.owns_temp_dir and not self.keep_on_fail:
                    self._remove_work_dir()
                raise
            self._job.assign(self.proc.pid)

            deadline = time.monotonic() + self.ready_timeout_s
            client = HttpClient("127.0.0.1", port, timeout=0.25)
            while time.monotonic() < deadline:
                rc = self.proc.poll()
                if rc is not None:
                    logs = self.read_logs()
                    self._cleanup_process_only()
                    last_err = RuntimeError(
                        f"Server exited prematurely (attempt {attempt + 1}, rc={rc}):\n{logs}"
                    )
                    break
                try:
                    status, _, obj, _ = client.get_json("/api/state")
                    if status == 200 and isinstance(obj, dict):
                        return
                except (OSError, http.client.HTTPException, json.JSONDecodeError):
                    pass
                time.sleep(0.1)
            else:
                rc = self.proc.poll()
                logs = self.read_logs()
                self._cleanup_process_only()
                if rc is not None:
                    last_err = RuntimeError(
                        f"Server exited prematurely (attempt {attempt + 1}, rc={rc}):\n{logs}"
                    )
                else:
                    last_err = TimeoutError(
                        f"Server did not become ready on 127.0.0.1:{port} within {self.ready_timeout_s}s:\n{logs}"
                    )

        self._failed = True
        self.stop()
        raise last_err if last_err is not None else RuntimeError("ManagedServer failed to start")

    def _cleanup_process_only(self) -> None:
        had_proc = self.proc is not None
        if self.proc is not None:
            try:
                if self.proc.poll() is None and self.port:
                    try:
                        HttpClient("127.0.0.1", self.port, timeout=1.5).post_json(
                            "/api/mining/stop", {"gpu": True, "cpu": True}
                        )
                    except Exception:
                        pass
                if self.proc.poll() is None:
                    if os.name == "nt":
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5.0,
                        )
                    try:
                        self.proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=3.0)
            finally:
                self.proc = None

        if self._job is not None:
            self._job.close()
            self._job = None

        for fh in (self._stdout_fh, self._stderr_fh):
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        self._stdout_fh = None
        self._stderr_fh = None

        if had_proc and self.port:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.settimeout(0.2)
                    s.connect(("127.0.0.1", self.port))
                except OSError:
                    break
                finally:
                    s.close()
                time.sleep(0.05)

    def _remove_work_dir(self) -> None:
        for _ in range(4):
            if not self.work_dir.exists():
                return
            try:
                shutil.rmtree(self.work_dir)
                return
            except OSError:
                time.sleep(0.2)

    def stop(self) -> None:
        self._cleanup_process_only()
        if self.owns_temp_dir and not (self._failed and self.keep_on_fail):
            self._remove_work_dir()


# ---------------------------------------------------------------------------
# Schema-Resilient StateView Extractor & Secret Non-Leakage Validator
# ---------------------------------------------------------------------------

def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z0-9]", "", k.lower())


def pick(obj: Any, *paths: str, default: Any = None) -> Any:
    if not isinstance(obj, dict):
        return default
    for path in paths:
        cur: Any = obj
        found = True
        for seg in path.split("."):
            if isinstance(cur, dict) and seg in cur:
                cur = cur[seg]
            elif isinstance(cur, dict):
                target_norm = _norm_key(seg)
                matched = None
                for k, v in cur.items():
                    if _norm_key(str(k)) == target_norm:
                        matched = v
                        break
                if matched is None:
                    found = False
                    break
                cur = matched
            else:
                found = False
                break
        if found and cur is not None:
            return cur
    return default


class StateView:
    """Layout-tolerant extractor over GET /api/state and wallet JSON payloads."""

    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw

    @property
    def address(self) -> str | None:
        v = pick(self.raw, "wallet.address", "wallet_info.address", "address", "wallet.bc1q")
        return str(v) if isinstance(v, str) and v else None

    @property
    def pubkey_hex(self) -> str | None:
        v = pick(
            self.raw,
            "wallet.pubkey_hex",
            "wallet_info.pubkey_hex",
            "wallet.pubkey",
            "wallet.public_key",
            "pubkey_hex",
            "pubkey",
        )
        return str(v) if isinstance(v, str) and v else None

    @property
    def gpu_active(self) -> bool:
        v = pick(
            self.raw,
            "mining.gpu_active",
            "gpu_active",
            "gpu.active",
            "miner.gpu_running",
            "gpu.running",
            default=False,
        )
        return bool(v)

    @property
    def cpu_active(self) -> bool:
        v = pick(
            self.raw,
            "mining.cpu_active",
            "cpu_active",
            "cpu.active",
            "miner.cpu_running",
            "cpu.running",
            default=False,
        )
        return bool(v)

    def _extract_ghs(self, ghs_paths: tuple[str, ...], hs_paths: tuple[str, ...]) -> float:
        v = pick(self.raw, *ghs_paths)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
        v_hs = pick(self.raw, *hs_paths)
        if isinstance(v_hs, (int, float)) and not isinstance(v_hs, bool):
            return float(v_hs) / 1e9
        return 0.0

    @property
    def gpu_ghs(self) -> float:
        return self._extract_ghs(
            ("hashrate.gpu_ghs", "mining.gpu_ghs", "gpu_ghs", "gpu.hashrate_ghs", "gpu.ghs"),
            ("hashrate.gpu_hs", "mining.gpu_hs", "gpu_hs", "gpu.hashrate_hs"),
        )

    @property
    def cpu_ghs(self) -> float:
        return self._extract_ghs(
            ("hashrate.cpu_ghs", "mining.cpu_ghs", "cpu_ghs", "cpu.hashrate_ghs", "cpu.ghs"),
            ("hashrate.cpu_hs", "mining.cpu_hs", "cpu_hs", "cpu.hashrate_hs"),
        )

    @property
    def total_ghs(self) -> float:
        v = self._extract_ghs(
            ("hashrate.total_ghs", "mining.total_ghs", "total_ghs", "hashrate_ghs"),
            ("hashrate.total_hs", "mining.total_hs", "total_hs", "hashrate_hs"),
        )
        return v if v > 0.0 else (self.gpu_ghs + self.cpu_ghs)

    @property
    def accepted(self) -> int:
        v = pick(self.raw, "shares.accepted", "accepted_shares", "stats.accepted", "accepted", default=0)
        return int(v) if isinstance(v, (int, float)) else 0

    @property
    def rejected(self) -> int:
        v = pick(self.raw, "shares.rejected", "rejected_shares", "stats.rejected", "rejected", default=0)
        return int(v) if isinstance(v, (int, float)) else 0

    @property
    def stale(self) -> int:
        v = pick(self.raw, "shares.stale", "stale_shares", "stats.stale", "stale", default=0)
        return int(v) if isinstance(v, (int, float)) else 0

    @property
    def best_diff(self) -> float:
        v = pick(
            self.raw,
            "shares.best_diff",
            "shares.best_difficulty",
            "best_difficulty",
            "best_diff",
            "stats.best_diff",
            default=0.0,
        )
        return float(v) if isinstance(v, (int, float)) else 0.0

    @property
    def block_height(self) -> int | None:
        v = pick(
            self.raw,
            "network.block_height",
            "stratum.block_height",
            "block_height",
            "network_height",
            "height",
        )
        return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

    @property
    def audit_passed(self) -> bool | None:
        v = pick(
            self.raw,
            "stratum.audit_passed",
            "coinbase_audit.passed",
            "audit_passed",
            "coinbase_audit_passed",
            "coinbase_audit",
            "audit_status",
        )
        if isinstance(v, bool):
            return v
        if isinstance(v, dict):
            sub = pick(v, "passed", "ok", "valid", "status")
            if isinstance(sub, bool):
                return sub
            v = sub
        if isinstance(v, str):
            low = v.strip().lower()
            if low in ("pass", "passed", "ok", "true", "verified", "valid"):
                return True
            if low in ("fail", "failed", "false", "rejected", "invalid"):
                return False
        return None

    @property
    def activity(self) -> list[Any]:
        v = pick(self.raw, "activity", "recent_activity", "events", "logs", default=[])
        return v if isinstance(v, list) else []

    @property
    def pool(self) -> str | None:
        v = pick(self.raw, "pool.url", "pool.endpoint", "stratum.pool", "config.pool", "pool")
        return str(v) if isinstance(v, str) and v else None

    @property
    def suggested_diff(self) -> float | None:
        v = pick(
            self.raw,
            "pool.suggested_diff",
            "stratum.suggested_diff",
            "config.suggested_diff",
            "suggested_diff",
            "suggested_difficulty",
        )
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def assert_no_secret_leak(
    obj: Any = None,
    raw_text: str | None = None,
    known_secrets: tuple[str, ...] = (),
    context: str = "response",
) -> None:
    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                k_str = str(k)
                if SECRET_KEY_RE.search(k_str):
                    # Permit boolean status flags (e.g., has_secret: True/False);
                    # strictly block any string or non-bool non-empty value.
                    if isinstance(v, bool):
                        pass
                    elif v not in (None, ""):
                        raise AssertionError(
                            f"Secret key {path}.{k_str} leaked non-empty value in {context}"
                        )
                _walk(v, f"{path}.{k_str}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    if obj is not None:
        _walk(obj, "$")

    text = raw_text if raw_text is not None else (json.dumps(obj) if obj is not None else "")
    if text:
        m = WIF_RE.search(text)
        if m:
            raise AssertionError(f"WIF-shaped string leaked in {context}: {m.group(0)[:8]}...")
        text_low = text.lower()
        for secret in known_secrets:
            if not secret:
                continue
            if secret in text or (len(secret) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", secret) and secret.lower() in text_low):
                raise AssertionError(f"Known secret leaked in {context}")


def assert_zero_jargon(text: str, extended: bool = False, context: str = "UI") -> None:
    low = text.lower()
    terms = FORBIDDEN_JARGON_EXTENDED if extended else FORBIDDEN_JARGON_REQUIRED
    for term in terms:
        if term in low:
            raise AssertionError(f"Forbidden internal jargon {term!r} found in {context}")


def wait_until(
    predicate: Callable[[], Any],
    timeout_s: float = 15.0,
    interval_s: float = 0.15,
    desc: str = "condition",
) -> Any:
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            res = predicate()
            if res:
                return res
        except Exception as exc:
            last_exc = exc
        time.sleep(interval_s)
    if last_exc is not None:
        raise AssertionError(f"Timed out waiting for {desc} ({timeout_s}s): {last_exc}")
    raise AssertionError(f"Timed out waiting for {desc} ({timeout_s}s)")


# ---------------------------------------------------------------------------
# Test Runner & Reporter
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class TestCaseResult:
    case_id: str
    feature: str
    status: str  # PASS | FAIL | SKIP
    duration_s: float
    detail: str = ""


class TestSuiteRunner:
    def __init__(self) -> None:
        self.results: list[TestCaseResult] = []

    def run_case(self, case_id: str, feature: str, fn: Callable[[], str | None]) -> None:
        t0 = time.monotonic()
        try:
            note = fn()
            dt = time.monotonic() - t0
            status = "PASS"
            detail = note or ""
            if detail.startswith("SKIP:"):
                status = "SKIP"
            self.results.append(TestCaseResult(case_id, feature, status, dt, detail))
            print(f"[{status}] {case_id} ({feature}) [{dt:.2f}s] {detail}", flush=True)
        except Exception as exc:
            dt = time.monotonic() - t0
            tb = traceback.format_exc(limit=4).strip().splitlines()[-1]
            msg = f"{exc} | {tb}"
            self.results.append(TestCaseResult(case_id, feature, "FAIL", dt, msg))
            print(f"[FAIL] {case_id} ({feature}) [{dt:.2f}s] {msg}", flush=True)

    def summary(self) -> dict[str, int]:
        counts = {"PASS": 0, "FAIL": 0, "SKIP": 0, "TOTAL": len(self.results)}
        for r in self.results:
            counts[r.status] = counts.get(r.status, 0) + 1
        return counts


def record_group_setup_failure(
    runner: TestSuiteRunner,
    tier: str,
    cases: list[tuple[str, str]],
    exc: Exception,
) -> None:
    tb = traceback.format_exc(limit=4).strip().splitlines()[-1]
    msg = f"{tier} group setup failed: {exc} | {tb}"
    already = {r.case_id for r in runner.results}
    for case_id, feature in cases:
        if case_id not in already:
            runner.results.append(TestCaseResult(case_id, feature, "FAIL", 0.0, msg))
            print(f"[FAIL] {case_id} ({feature}) [0.00s] {msg}", flush=True)


# ---------------------------------------------------------------------------
# Pre-Build Self-Test (-SuiteCheckOnly)
# ---------------------------------------------------------------------------

def self_test() -> None:
    """Verify crypto/Bech32/Genesis/Stratum oracle and FakeStratumServer."""
    # 1. Compile all .py modules in e2e_suite
    suite_dir = Path(__file__).resolve().parent
    for py_file in sorted(suite_dir.glob("*.py")):
        py_compile.compile(str(py_file), doraise=True)

    # 2. Windows Job Object struct size sanity on NT
    if os.name == "nt":
        job = _WindowsJobObject()
        try:
            assert job.handle is not None
        finally:
            job.close()

    # 3. COSIC RIPEMD-160 test vectors
    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    assert (
        ripemd160(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").hex()
        == "b0e20b6e3116640286ed3a87a5713079b21f5189"
    )

    # 4. Bitcoin Genesis Block Header SHA-256d vector
    genesis_merkle_be = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
    genesis_merkle_le = bytes.fromhex(genesis_merkle_be)[::-1]
    genesis_hdr = reconstruct_header_80b(
        version_be8="00000001",
        prevhash_stratum_hex="00" * 32,
        merkle_root=genesis_merkle_le,
        ntime_be8="495fab29",
        nbits_be8="1d00ffff",
        nonce_be8="7c2bac1d",
    )
    genesis_hash_be = sha256d(genesis_hdr)[::-1].hex()
    assert genesis_hash_be == "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f", genesis_hash_be
    assert nbits_to_target_le(0x1D00FFFF) == DIFF_1_INT.to_bytes(32, "little")

    # 5. Difficulty target boundaries
    t_low = difficulty_to_target_le(0.0001)
    assert int.from_bytes(t_low[28:32], "little") == 0x270F
    t_two = difficulty_to_target_le(2.0)
    assert int.from_bytes(t_two[28:32], "little") == 0
    assert int.from_bytes(t_two[24:28], "little") == 0x7FFF8000

    # 6. secp256k1 + WIF + BIP-173 Bech32 valid vectors
    k1 = (1).to_bytes(32, "big")
    pk1 = privkey_to_compressed_pubkey(k1)
    assert pk1.hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    wif1 = encode_wif_compressed(k1)
    assert wif1 == "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    addr1 = encode_p2wpkh_mainnet(hash160(pk1))
    assert addr1 == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    verify_wallet_consistency(addr1, pk1.hex(), wif=wif1, privkey_hex=k1.hex())

    k2 = (2).to_bytes(32, "big")
    pk2 = privkey_to_compressed_pubkey(k2)
    assert pk2.hex() == "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    verify_wallet_consistency(
        encode_p2wpkh_mainnet(hash160(pk2)),
        pk2.hex(),
        wif=encode_wif_compressed(k2),
        privkey_hex=k2.hex(),
    )

    kn = (SECP_N - 1).to_bytes(32, "big")
    pkn = privkey_to_compressed_pubkey(kn)
    assert pkn.hex() == "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    verify_wallet_consistency(
        encode_p2wpkh_mainnet(hash160(pkn)),
        pkn.hex(),
        wif=encode_wif_compressed(kn),
        privkey_hex=kn.hex(),
    )

    # 7. Official BIP-173 invalid SegWit vectors
    invalid_bech32 = [
        "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",  # wrong hrp
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",  # invalid checksum
        "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",  # invalid witness version
        "bc1rw5uspcuh",  # invalid program length
        "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",  # >40B
        "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",  # invalid v0 length (16B)
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",  # mixed case
        "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",  # zero padding >4 bits
        "bc1gmk9yu",  # empty data
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",  # Bech32m v1 rejected
    ]
    for bad in invalid_bech32:
        try:
            address_to_script_pubkey(bad)
        except ValueError:
            continue
        raise AssertionError(f"Expected BIP-173 invalid address to be rejected: {bad!r}")

    # 8. BIP-34 height + coinbase parts sanity
    assert encode_bip34_height(977322) == b"\x03\xaa\xe9\x0e"
    cb1, cb2 = build_coinbase_parts(
        height=977322,
        extranonce1_len=4,
        extranonce2_len=8,
        outputs=[(314_611_717, address_to_script_pubkey(addr1))],
    )
    assert cb1.startswith(b"\x02\x00\x00\x00\x01" + b"\x00" * 32 + b"\xff\xff\xff\xff\x1b\x03\xaa\xe9\x0ePublic-Pool")

    # 9. FakeStratumServer synthetic client test
    import fake_stratum  # local module in e2e_suite

    fake_stratum.run_synthetic_client_self_test()

    # 10. All-digit lowercase hex validation (T1-F9-04 regression check)
    assert re.fullmatch(r"[0-9a-f]{8}", "00012345") is not None
    assert re.fullmatch(r"[0-9a-f]{8}", "67428400") is not None
    assert re.fullmatch(r"[0-9a-f]{8}", "0001234A") is None
    assert re.fullmatch(r"[0-9a-f]+", "0000000000000000") is not None

    # 11. CLI flag parser preference & secret leak boolean flag tolerance
    assert _parse_port_flag("Usage: app [-p, --port=<PORT>] [--http-port <P>]") == ("--port", True)
    assert _parse_port_flag("Usage: app [-p <PORT>]") == ("-p", False)
    assert_no_secret_leak(obj={"wallet": {"has_secret": True, "has_wif": False}}, context="self_test_bool")
    try:
        assert_no_secret_leak(obj={"wallet": {"secret": "deadbeef"}}, context="self_test_leak")
        raise AssertionError("Expected non-bool secret key to fail assert_no_secret_leak")
    except AssertionError as exc:
        assert "Secret key" in str(exc)

    # 12. SSEStream self-tests: unchunked (1-packet & 2-packet) + split-chunk chunked
    def _run_sse_probe(send_fn: Callable[[socket.socket], None]) -> list[dict[str, Any]]:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(4)
        srv_sock.settimeout(3.0)
        port = int(srv_sock.getsockname()[1])

        def _serve() -> None:
            try:
                conn, _ = srv_sock.accept()
                try:
                    conn.settimeout(2.0)
                    req_buf = b""
                    while b"\r\n\r\n" not in req_buf:
                        ch = conn.recv(1024)
                        if not ch:
                            break
                        req_buf += ch
                    send_fn(conn)
                finally:
                    conn.close()
            except OSError:
                pass

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            with SSEStream("127.0.0.1", port) as sse:
                assert sse.status == 200
                assert "text/event-stream" in sse.headers.get("content-type", "").lower()
                evs = sse.read_events(timeout_s=2.0, max_events=2)
            return evs
        finally:
            srv_sock.close()
            t.join(timeout=2.0)

    def _send_unchunked_1pkt(conn: socket.socket) -> None:
        conn.sendall(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Connection: close\r\n\r\n"
            b'data: {"seq": 1, "mode": "1pkt"}\n\n'
        )
        time.sleep(0.05)
        conn.sendall(b'data: {"seq": 2, "mode": "1pkt"}\n\n')

    evs_1pkt = _run_sse_probe(_send_unchunked_1pkt)
    assert len(evs_1pkt) == 2 and evs_1pkt[0]["json"] == {"seq": 1, "mode": "1pkt"}, evs_1pkt

    def _send_unchunked_2pkt(conn: socket.socket) -> None:
        conn.sendall(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Cache-Control: no-cache\r\n\r\n"
        )
        time.sleep(0.05)
        conn.sendall(b'data: {"seq": 1, "mode": "2pkt"}\n\n')
        time.sleep(0.05)
        conn.sendall(b'data: {"seq": 2, "mode": "2pkt"}\n\n')

    evs_2pkt = _run_sse_probe(_send_unchunked_2pkt)
    assert len(evs_2pkt) == 2 and evs_2pkt[1]["json"] == {"seq": 2, "mode": "2pkt"}, evs_2pkt

    def _send_chunked_split(conn: socket.socket) -> None:
        c1 = b'data: {"seq": 1, "mode": "chunked"}\n\n'
        c2 = b'data: {"seq": 2, "mode": "chunked"}\n\n'
        p1 = f"{len(c1):x}\r\n".encode("ascii") + c1 + b"\r\n"
        p2 = f"{len(c2):x}\r\n".encode("ascii") + c2 + b"\r\n0\r\n\r\n"
        first_blob = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            + p1[:12]
        )
        conn.sendall(first_blob)
        time.sleep(0.05)
        conn.sendall(p1[12:] + p2[:10])
        time.sleep(0.05)
        conn.sendall(p2[10:])

    evs_chunked = _run_sse_probe(_send_chunked_split)
    assert len(evs_chunked) == 2 and evs_chunked[0]["json"] == {"seq": 1, "mode": "chunked"}, evs_chunked

    # 13. ManagedServer FileNotFoundError & keep_on_fail=True cleanup checks (0 leftover dirs)
    missing_srv = ManagedServer(str(suite_dir / "__nonexistent_btc_bin__.exe"), keep_on_fail=False)
    missing_wd = missing_srv.work_dir
    try:
        try:
            missing_srv.start()
            raise AssertionError("Expected FileNotFoundError for missing binary")
        except FileNotFoundError:
            pass
        assert missing_srv._stdout_fh is None and missing_srv._stderr_fh is None
        assert missing_srv._job is None
        assert not missing_wd.exists(), f"work_dir leaked after FileNotFoundError: {missing_wd}"
    finally:
        shutil.rmtree(missing_wd, ignore_errors=True)

    if os.name == "nt":
        bin_dir = Path(tempfile.mkdtemp(prefix="btc_e2e_stbin_"))
        keep_wd: Path | None = None
        try:
            fail_cmd = bin_dir / "fail_fast.cmd"
            fail_cmd.write_text("@echo off\r\nexit /b 42\r\n", encoding="ascii")
            k_srv = ManagedServer(str(fail_cmd), ready_timeout_s=0.4, keep_on_fail=True)
            keep_wd = k_srv.work_dir
            try:
                k_srv.start()
                raise AssertionError("Expected RuntimeError for failing cmd")
            except RuntimeError:
                pass
            assert k_srv._failed is True
            assert keep_wd.exists(), "keep_on_fail=True failed to preserve work_dir on startup crash"
            assert k_srv.stdout_path.exists() and k_srv.stderr_path.exists()
        finally:
            if keep_wd is not None:
                shutil.rmtree(keep_wd, ignore_errors=True)
            shutil.rmtree(bin_dir, ignore_errors=True)

    print("[SELF-TEST OK] Crypto/Bech32/Genesis/Target/FakeStratum/SSE/ManagedServer checks passed.", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="btc_stratum_engine_rs E2E suite")
    parser.add_argument("--tier", choices=["all", "1", "2", "3", "4"], default="all")
    parser.add_argument("--exe", default="", help="Path to btc_stratum_engine_rs.exe")
    parser.add_argument("--skip-live", action="store_true")
    parser.add_argument("--suite-check-only", action="store_true")
    parser.add_argument("--keep-logs-on-fail", action="store_true")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()

    if args.suite_check_only:
        self_test()
        return 0

    exe_path = find_exe_path(args.exe or None)
    print(f"[E2E] Binary: {exe_path}", flush=True)
    print(f"[E2E] Tier: {args.tier} | SkipLive: {args.skip_live}", flush=True)

    runner = TestSuiteRunner()

    import tier1_features
    import tier2_boundaries
    import tier3_pairwise
    import tier4_workloads

    if args.tier in ("all", "1"):
        tier1_features.register_and_run(runner, exe_path, keep_on_fail=args.keep_logs_on_fail)
    if args.tier in ("all", "2"):
        tier2_boundaries.register_and_run(runner, exe_path, keep_on_fail=args.keep_logs_on_fail)
    if args.tier in ("all", "3"):
        tier3_pairwise.register_and_run(runner, exe_path, keep_on_fail=args.keep_logs_on_fail)
    if args.tier in ("all", "4"):
        tier4_workloads.register_and_run(
            runner, exe_path, skip_live=args.skip_live, keep_on_fail=args.keep_logs_on_fail
        )

    counts = runner.summary()
    print(
        f"[E2E SUMMARY] TOTAL={counts['TOTAL']} PASS={counts['PASS']} "
        f"FAIL={counts['FAIL']} SKIP={counts['SKIP']}",
        flush=True,
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.write_text(
            json.dumps(
                {
                    "summary": counts,
                    "results": [dataclasses.asdict(r) for r in runner.results],
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    return 0 if counts["FAIL"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
