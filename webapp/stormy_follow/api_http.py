import time
from dataclasses import dataclass
import requests

from . import constants, proxy_pool


@dataclass
class ApiResponse:
    status: int
    body: bytes
    error: str | None = None

    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 300

    def server_hint(self) -> str:
        parts: list[str] = []
        cur: list[str] = []
        for b in self.body:
            if 32 <= b < 127:
                cur.append(chr(b))
            else:
                if len(cur) >= 6 and len(parts) < 3:
                    parts.append("".join(cur))
                cur.clear()
        if len(cur) >= 6 and len(parts) < 3:
            parts.append("".join(cur))
        return " | ".join(parts)


def post(host: str, path: str, jwt: str, body: bytes, proxy: str | None = None) -> ApiResponse:
    url = f"https://{host}{path}"
    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 13; A063 Build/TKQ1.221220.001)",
        "Accept": "*/*",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "ReleaseVersion": constants.RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.11f1",
    }
    try:
        resp = requests.post(
            url,
            data=body,
            headers=headers,
            proxies=proxy_pool.requests_proxies(proxy),
            timeout=(10, 15),
        )
        return ApiResponse(status=resp.status_code, body=resp.content, error=None)
    except requests.RequestException as exc:
        return ApiResponse(status=-1, body=b"", error=str(exc))
