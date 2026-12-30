import re
from typing import Any

IP_PORT_RE = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})")


def wv(val: int) -> bytes:
    out = bytearray()
    v = val & 0xFFFFFFFFFFFFFFFF
    while True:
        b = v & 0x7F
        v >>= 7
        if v != 0:
            b |= 0x80
        out.write if False else out.append(b)
        if v == 0:
            break
    return bytes(out)


def _rv(data: bytes, cursor: list[int]) -> int:
    val = 0
    shift = 0
    while True:
        idx = cursor[0]
        cursor[0] = idx + 1
        b = data[idx]
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val


def fv(field_num: int, val: int) -> bytes:
    return wv((field_num << 3) | 0) + wv(val)


def fb(field_num: int, data: bytes) -> bytes:
    return wv((field_num << 3) | 2) + wv(len(data)) + data


def fs(field_num: int, text: str) -> bytes:
    return fb(field_num, text.encode("utf-8"))


def serialize(fields: dict[int, Any]) -> bytes:
    out = bytearray()
    for field_num, val in fields.items():
        if isinstance(val, bool):
            out.extend(fv(field_num, 1 if val else 0))
        elif isinstance(val, int):
            out.extend(fv(field_num, val))
        elif isinstance(val, str):
            out.extend(fs(field_num, val))
        elif isinstance(val, (bytes, bytearray)):
            out.extend(fb(field_num, bytes(val)))
    return bytes(out)


def _is_printable(data: bytes) -> bool:
    for b in data:
        if not ((32 <= b < 127) or b in (9, 10, 13)):
            return False
    return True


def _decode_len(data: bytes, depth: int) -> Any:
    if data and _is_printable(data):
        return data.decode("utf-8", errors="replace")
    if depth < 6 and len(data) >= 2:
        cursor = [0]
        parsed = _parse_into(data, cursor, depth + 1)
        if cursor[0] == len(data) and parsed:
            return parsed
    return data


def _parse_into(data: bytes, cursor: list[int], depth: int) -> dict[int, Any]:
    result: dict[int, Any] = {}
    while cursor[0] < len(data):
        try:
            tag = _rv(data, cursor)
            field_num = tag >> 3
            wire_type = tag & 7
        except Exception:
            break

        if field_num == 0:
            break

        if wire_type == 0:
            try:
                val = _rv(data, cursor)
            except Exception:
                break
        elif wire_type == 1:
            if cursor[0] + 8 > len(data):
                break
            val = data[cursor[0] : cursor[0] + 8]
            cursor[0] += 8
        elif wire_type == 2:
            try:
                length = _rv(data, cursor)
            except Exception:
                break
            if length < 0 or cursor[0] + length > len(data):
                break
            raw = data[cursor[0] : cursor[0] + length]
            cursor[0] += length
            val = _decode_len(raw, depth)
        elif wire_type == 5:
            if cursor[0] + 4 > len(data):
                break
            val = data[cursor[0] : cursor[0] + 4]
            cursor[0] += 4
        else:
            break

        if field_num not in result:
            result[field_num] = val
        else:
            existing = result[field_num]
            if isinstance(existing, list):
                existing.append(val)
            else:
                result[field_num] = [existing, val]

    return result


def parse(data: bytes) -> dict[int, Any]:
    if not data:
        return {}
    try:
        return _parse_into(data, [0], 0)
    except Exception:
        return {}


def first(mapping: dict[int, Any], field_num: int) -> Any:
    val = mapping.get(field_num)
    if isinstance(val, list):
        return val[0] if val else None
    return val


def to_int(val: Any, default: int = 0) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, (bytes, bytearray)):
        try:
            return int(bytes(val).decode("ascii").strip())
        except Exception:
            return default
    if isinstance(val, str):
        try:
            return int(val.strip())
        except Exception:
            return default
    return default


def to_str(val: Any, default: str = "") -> str:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val).decode("utf-8", errors="replace")
    if isinstance(val, str):
        return val
    if val is not None:
        return str(val)
    return default


def resolve_mask(mask: str | None) -> str:
    if mask and len(mask) >= 5:
        tail = mask[-5:]
        if "".join(sorted(tail)) == "01234":
            return tail
    return "01324"


def _valid_ip_port(ip: str, port_str: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        for p in parts:
            n = int(p)
            if n < 0 or n > 255:
                return False
        port = int(port_str)
        if port < 1 or port > 65535:
            return False
        if (parts[0] in ("0", "127")) and parts[3] == "1":
            return False
        return True
    except Exception:
        return False


def find_udp_server(obj: Any, depth: int = 0) -> str | None:
    if depth > 10 or obj is None:
        return None
    if isinstance(obj, dict):
        for v in obj.values():
            if isinstance(v, str) and ":" in v:
                idx = v.find(":")
                if idx > 0 and _valid_ip_port(v[:idx], v[idx + 1 :]):
                    return v
            found = find_udp_server(v, depth + 1)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = find_udp_server(item, depth + 1)
            if found is not None:
                return found
    elif isinstance(obj, (bytes, bytearray)):
        text = bytes(obj).decode("latin-1")
        m = IP_PORT_RE.search(text)
        if m and _valid_ip_port(m.group(1), m.group(2)):
            return f"{m.group(1)}:{m.group(2)}"
        parsed = parse(bytes(obj))
        if parsed:
            return find_udp_server(parsed, depth + 1)
    return None
