import base64


def fold(data: bytes, key: int) -> str:
    out = bytes((b ^ ((key + i) & 0xFF)) for i, b in enumerate(data))
    return base64.b64encode(out).decode("ascii")


def rev(encoded: str, key: int) -> str:
    return rev_bytes(encoded, key).decode("utf-8")


def rev_bytes(encoded: str, key: int) -> bytes:
    raw = base64.b64decode(encoded)
    return bytes((b ^ ((key + i) & 0xFF)) for i, b in enumerate(raw))
