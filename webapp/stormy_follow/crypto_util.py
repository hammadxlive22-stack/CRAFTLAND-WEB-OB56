import struct
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

CRC7_TABLE = [
    0, 9, 18, 27, 36, 45, 54, 63, 72, 65, 90, 83, 108, 101, 126, 119,
    25, 16, 11, 2, 61, 52, 47, 38, 81, 88, 67, 74, 117, 124, 103, 110,
    50, 59, 32, 41, 22, 31, 4, 13, 122, 115, 104, 97, 94, 87, 76, 69,
    43, 34, 57, 48, 15, 6, 29, 20, 99, 106, 113, 120, 71, 78, 85, 92,
    100, 109, 118, 127, 64, 73, 82, 91, 44, 37, 62, 55, 8, 1, 26, 19,
    125, 116, 111, 102, 89, 80, 75, 66, 53, 60, 39, 46, 17, 24, 3, 10,
    86, 95, 68, 77, 114, 123, 96, 105, 30, 23, 12, 5, 58, 51, 40, 33,
    79, 70, 93, 84, 107, 98, 121, 112, 7, 14, 21, 28, 35, 42, 49, 56,
    65, 72, 83, 90, 101, 108, 119, 126, 9, 0, 27, 18, 45, 36, 63, 54,
    88, 81, 74, 67, 124, 117, 110, 103, 16, 25, 2, 11, 52, 61, 38, 47,
    115, 122, 97, 104, 87, 94, 69, 76, 59, 50, 41, 32, 31, 22, 13, 4,
    106, 99, 120, 113, 78, 71, 92, 85, 34, 43, 48, 57, 6, 15, 20, 29,
    37, 44, 55, 62, 1, 8, 19, 26, 109, 100, 127, 118, 73, 64, 91, 82,
    60, 53, 46, 39, 24, 17, 10, 3, 116, 125, 102, 111, 80, 89, 66, 75,
    23, 30, 5, 12, 51, 58, 33, 40, 95, 86, 77, 68, 123, 114, 105, 96,
    14, 7, 28, 21, 42, 35, 56, 49, 70, 79, 84, 93, 98, 107, 112, 121,
]

DELTA = 2654435769
M = 0xFFFFFFFF
ROUNDS = 16


def aes_enc(data: bytes, key: bytes, iv: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(data, AES.block_size))


def aes_dec(data: bytes, key: bytes, iv: bytes) -> bytes | None:
    if not data or len(data) % 16 != 0:
        return None
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        dec = cipher.decrypt(data)
        pad_len = dec[-1]
        if pad_len <= 0 or pad_len > 16 or pad_len > len(dec):
            return dec
        return dec[:-pad_len]
    except Exception:
        return None


def crc7(data: bytes, init: int = 0) -> int:
    v = init & 127
    for b in data:
        v = CRC7_TABLE[((v * 2) ^ b) & 255] & 127
    return v


def from_hex(hex_str: str) -> bytes:
    return bytes.fromhex(hex_str)


def to_hex(data: bytes) -> str:
    return data.hex()


def _key_words(key: bytes) -> tuple[int, int, int, int]:
    return struct.unpack("<4I", key[:16])


def _tea_enc(v0: int, v1: int, k: tuple[int, int, int, int]) -> tuple[int, int]:
    s = 0
    for _ in range(ROUNDS):
        s = (DELTA + s) & M
        v0 = (v0 + ((((v1 << 4) + k[0]) & M) ^ ((v1 + s) & M) ^ ((v1 >> 5) + k[1]))) & M
        v1 = (v1 + ((((v0 << 4) + k[2]) & M) ^ ((v0 + s) & M) ^ ((v0 >> 5) + k[3]))) & M
    return v0, v1


def _tea_dec(v0: int, v1: int, k: tuple[int, int, int, int]) -> tuple[int, int]:
    s = 3816266640
    for _ in range(ROUNDS):
        v1 = (v1 - ((((v0 << 4) + k[2]) & M) ^ ((v0 + s) & M) ^ ((v0 >> 5) + k[3]))) & M
        v0 = (v0 - ((((v1 << 4) + k[0]) & M) ^ ((v1 + s) & M) ^ ((v1 >> 5) + k[1]))) & M
        s = (s - DELTA) & M
    return v0, v1


def _udp_pad(data: bytes) -> bytes:
    pad_len = (8 - ((len(data) + 10) % 8)) % 8
    out = bytearray(pad_len + 2 + 1 + len(data) + 7)
    out[0] = pad_len & 0xFF
    start = 1 + pad_len + 2
    out[start : start + len(data)] = data
    return bytes(out)


def strip_tea_pad(data: bytes) -> bytes:
    if len(data) < 10:
        return data
    start = data[0] + 3
    end = len(data) - 7
    if start < end:
        return data[start:end]
    return b""


def udp_enc(data: bytes, key: bytes) -> bytes:
    padded = _udp_pad(data)
    k = _key_words(key)
    out = bytearray(len(padded))
    prev_cipher = b"\x00" * 8
    prev_plain = b"\x00" * 8

    for offset in range(0, len(padded), 8):
        block = bytes(padded[offset + i] ^ prev_cipher[i] for i in range(8))
        v0, v1 = struct.unpack("<2I", block)
        e0, e1 = _tea_enc(v0, v1, k)
        enc_block = struct.pack("<2I", e0, e1)
        out_block = bytes(enc_block[i] ^ prev_plain[i] for i in range(8))
        out[offset : offset + 8] = out_block
        prev_cipher = out_block
        prev_plain = block

    return bytes(out)


def udp_dec(data: bytes, key: bytes) -> bytes:
    if not data or len(data) % 8 != 0:
        return b""
    k = _key_words(key)
    out = bytearray(len(data))
    prev_cipher = b"\x00" * 8
    prev_plain = b"\x00" * 8

    for offset in range(0, len(data), 8):
        block = data[offset : offset + 8]
        xored = bytes(block[i] ^ prev_plain[i] for i in range(8))
        v0, v1 = struct.unpack("<2I", xored)
        d0, d1 = _tea_dec(v0, v1, k)
        dec_block = struct.pack("<2I", d0, d1)
        out_block = bytes(dec_block[i] ^ prev_cipher[i] for i in range(8))
        out[offset : offset + 8] = out_block
        prev_cipher = block
        prev_plain = dec_block

    return bytes(out)
