import struct
from typing import Tuple

import numpy as np
import cv2

import base64
from os import urandom

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet


# Constants
PBKDF2_ITER = 100_000
SALT_SIZE = 16


def derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a URL-safe base64-encoded 32-byte key for Fernet from a passphrase."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITER,
        backend=default_backend(),
    )
    key = kdf.derive(passphrase.encode('utf-8'))
    return base64.urlsafe_b64encode(key)


def encrypt_message(passphrase: str, plaintext: bytes) -> bytes:
    """Encrypt using Fernet. Returns salt||token where token is Fernet ciphertext."""
    salt = urandom(SALT_SIZE)
    fkey = derive_fernet_key(passphrase, salt)
    token = Fernet(fkey).encrypt(plaintext)
    return salt + token


def decrypt_message(passphrase: str, payload: bytes) -> bytes:
    """Decrypt payload produced by encrypt_message (salt||token)."""
    if len(payload) < SALT_SIZE + 1:
        raise ValueError('Payload too short')
    salt = payload[:SALT_SIZE]
    token = payload[SALT_SIZE:]
    fkey = derive_fernet_key(passphrase, salt)
    return Fernet(fkey).decrypt(token)


def _bytes_to_bits(data: bytes):
    for b in data:
        for i in range(7, -1, -1):
            yield (b >> i) & 1


def _bits_to_bytes(bits):
    b = 0
    count = 0
    out = bytearray()
    for bit in bits:
        b = (b << 1) | (bit & 1)
        count += 1
        if count == 8:
            out.append(b)
            b = 0
            count = 0
    return bytes(out)


def embed_payload_in_image(img: np.ndarray, payload: bytes) -> np.ndarray:
    """Embed payload bytes into image LSBs (one bit per byte) and return stego image copy."""
    if img.dtype != np.uint8:
        raise ValueError('Image must be uint8')
    flat = img.flatten()
    capacity = flat.size
    needed = len(payload) * 8
    if needed > capacity:
        raise ValueError(f'Payload too large for this image: need {needed} bits, capacity {capacity}')
    arr = flat.copy()
    payload_bits = _bytes_to_bits(payload)
    for i, bit in enumerate(payload_bits):
        arr[i] = (arr[i] & 0xFE) | bit
    stego = arr.reshape(img.shape)
    return stego


def extract_payload_from_image(img: np.ndarray, payload_len_bytes: int) -> bytes:
    """Extract exactly payload_len_bytes from the image LSBs and return bytes."""
    flat = img.flatten()
    needed = payload_len_bytes * 8
    if needed > flat.size:
        raise ValueError('Image too small to contain indicated payload length')
    bits = [(flat[i] & 1) for i in range(needed)]
    return _bits_to_bytes(bits)


def prepare_payload_for_embedding(encrypted_payload: bytes) -> bytes:
    """Prepend 4-byte big-endian length header to the encrypted payload."""
    length = len(encrypted_payload)
    return struct.pack('>I', length) + encrypted_payload


def parse_embedded_payload(raw_header_and_payload: bytes) -> Tuple[int, bytes]:
    if len(raw_header_and_payload) < 4:
        raise ValueError('Not enough data for length header')
    length = struct.unpack('>I', raw_header_and_payload[:4])[0]
    payload = raw_header_and_payload[4:4 + length]
    if len(payload) != length:
        raise ValueError('Incomplete payload')
    return length, payload
