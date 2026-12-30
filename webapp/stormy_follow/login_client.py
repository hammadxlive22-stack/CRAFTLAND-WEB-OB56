import time
from datetime import datetime, timezone
from urllib.parse import urlencode
import requests

from . import constants, crypto_util, proto, proxy_pool
from .models import Session


class LoginFailed(Exception):
    def __init__(self, message: str, rate_limited: bool = False):
        super().__init__(message)
        self.rate_limited = rate_limited


def _as_key_iv(val) -> bytes | None:
    if isinstance(val, (bytes, bytearray)) and len(val) == 16:
        return bytes(val)
    if isinstance(val, str) and len(val) == 32:
        try:
            return crypto_util.from_hex(val)
        except Exception:
            return None
    return None


def _http_post(
    url: str,
    headers: dict[str, str],
    body: bytes,
    timeout_s: float,
    proxy: str | None = None,
) -> bytes:
    resp = requests.post(
        url,
        data=body,
        headers=headers,
        proxies=proxy_pool.requests_proxies(proxy),
        timeout=(timeout_s, timeout_s),
    )
    if 200 <= resp.status_code < 300:
        return resp.content
    text = resp.content.decode("utf-8", errors="replace")
    msg = f"HTTP {resp.status_code}: {text}"
    rate_limited = resp.status_code == 429 or "too_many_requests" in msg.lower()
    raise LoginFailed(msg, rate_limited=rate_limited)


def _oauth(uid: str, password: str, proxy: str | None = None) -> tuple[str, str]:
    body_str = urlencode(
        {
            "uid": uid,
            "password": password,
            "response_type": "token",
            "client_type": "2",
            "client_secret": constants.CLIENT_SECRET,
            "client_id": constants.APP_ID,
        }
    )
    headers = {
        "User-Agent": "GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;en;IN;)",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    try:
        raw = _http_post(constants.OAUTH_URL, headers, body_str.encode("utf-8"), 20.0, proxy=proxy)
    except LoginFailed:
        raise
    except requests.RequestException as exc:
        raise LoginFailed(f"OAuth network error: {exc}") from exc

    try:
        import json

        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise LoginFailed(f"OAuth response not JSON: {exc}") from exc

    open_id = data.get("open_id")
    access_token = data.get("access_token")
    if not open_id or not access_token:
        raise LoginFailed("OAuth missing open_id/access_token")
    return open_id, access_token


def _build_major_fields(open_id: str, access_token: str) -> dict[int, object]:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    return {
        3: now_str,
        4: "free fire",
        5: 4,
        7: constants.CLIENT_VERSION,
        8: "Android OS 10 / API-29 (QKQ1.190828.002)",
        9: "Handheld",
        10: "Vi India",
        11: "CarrierDataNetwork",
        12: 1080,
        13: 2340,
        14: "409",
        15: "ARM64 FP ASIMD AES VMH | 3052 | 10",
        16: 4086,
        17: "Adreno (TM) 640",
        18: "OpenGL ES 3.2 v1.r42p1",
        19: "Google|34b05560-0abf-4641-bbfa-9f7f494c95ff",
        20: "182.69.243.141",
        21: "hi",
        22: open_id,
        23: "4",
        24: "Handheld",
        25: "MI 9 SE",
        26: constants.REGION.upper(),
        29: access_token,
        30: 1,
        41: "Vi India",
        42: "CarrierDataNetwork",
        57: "1ac4b80ecf0478a44203bf8fac6120f5",
        60: 84552,
        61: 72757,
        62: 4425,
        63: 2992,
        64: 72757,
        65: 84552,
        66: 72757,
        67: 84552,
        73: 2,
        74: "/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64",
        76: 2,
        77: "8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk",
        78: 2,
        79: 2,
        81: "64",
        83: constants.JOIN448_VERSION_CODE,
        85: 3,
        86: "OpenGLES3",
        87: 8191,
        88: 4,
        92: 8780,
        93: "android",
        94: "7428b253de6c1640148c604a1ebbfebdfa",
        95: 111207,
        96: '{"cur_rate":[60,45,90],"support_etc2":true}',
        97: 1,
        99: "4",
        100: "4",
        104: 12780,
        105: 1,
        106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
        107: "1.1686d744a88f55b9",
    }


def _major_login(open_id: str, access_token: str, proxy: str | None = None) -> dict:
    payload = crypto_util.aes_enc(
        proto.serialize(_build_major_fields(open_id, access_token)),
        constants.AES_KEY,
        constants.AES_IV,
    )
    headers = {
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer ",
        "X-GA": "v1 1",
        "ReleaseVersion": constants.RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2022.3.47f1",
        "Content-Length": str(len(payload)),
    }
    try:
        raw = _http_post(constants.MAJOR_LOGIN_URL, headers, payload, 30.0, proxy=proxy)
    except LoginFailed:
        raise
    except requests.RequestException as exc:
        raise LoginFailed(f"MajorLogin network error: {exc}") from exc

    for offset in (0, 64):
        if len(raw) <= offset:
            continue
        parsed = proto.parse(raw[offset:])
        jwt_val = proto.first(parsed, 8)
        jwt_str = (
            jwt_val.decode("utf-8", errors="replace")
            if isinstance(jwt_val, (bytes, bytearray))
            else jwt_val if isinstance(jwt_val, str) else None
        )
        if jwt_str and jwt_str.count(".") == 2 and len(jwt_str) > 100:
            key = _as_key_iv(proto.first(parsed, 22))
            iv = _as_key_iv(proto.first(parsed, 23))
            if key is not None and iv is not None:
                return {
                    "jwt": jwt_str,
                    "key": key,
                    "iv": iv,
                    "acc": proto.to_int(proto.first(parsed, 1), 0),
                    "kts": proto.to_int(proto.first(parsed, 21), int(time.time())),
                }
    raise LoginFailed("JWT/keys not found in MajorLogin")


def _get_login_data(
    jwt: str,
    open_id: str,
    access_token: str,
    proxy: str | None = None,
) -> dict:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    fields = {
        3: now_str,
        4: "free fire",
        5: 1,
        7: constants.CLIENT_VERSION,
        8: "Android OS 10 / API-29 (QKQ1.190828.002/V12.0.3.0.QFBCNXM)",
        9: "Handheld",
        10: "Singtel",
        11: "WIFI",
        12: 1280,
        13: 720,
        14: "320",
        15: "ARM64 FP ASIMD AES | 2256 | 8",
        16: 5618,
        17: "Mali-G610",
        18: "OpenGL ES 3.2 v1.g12p0-01eac0.d80164e2f5b37cc3667103831c67a8c0",
        19: "Google|c59691bd-9018-493a-9265-77e452c9685e",
        20: "69.17.15.181",
        21: "en",
        22: open_id,
        23: "4",
        24: "Handheld",
        25: "Xiaomi MI 9 SE",
        29: access_token,
        30: 1,
        41: "Singtel",
        42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 51974,
        61: 15445,
        62: 2107,
        64: 15573,
        65: 51974,
        66: 15573,
        67: 51974,
        73: 1,
        74: "/data/app/com.garena.game.ffi-_qOqfEiPn62i770BVuEIqg==/lib/arm64",
        76: 3,
        77: "c36f629f511d029e451d306176defc22|/data/app/com.garena.game.ffi-_qOqfEiPn62i770BVuEIqg==/base.apk",
        78: 3,
        79: 2,
        81: "64",
        83: constants.JOIN448_VERSION_CODE,
        86: "OpenGLES2",
        87: 4095,
        88: 4,
        90: "Memphis",
        91: "TN",
        92: 12862,
        93: "android_max",
        94: "KqsHTyZ1qCN3SwgTaxpYptJDnON50AgjEYkamKVH2uiGn5odITjnZJhGwoTfx5//D3Q8Orn2XECnF3FZKoqL/DIs3EeUN+3ii7Gv0DyQQI2/BlRN",
        95: 21111107,
        96: '{"cur_rate":[60,45,30],"support_etc2":false}',
        97: 1,
        98: 1,
        99: "0",
        100: "4",
        102: "",
        104: 95200,
        105: 1,
        106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.caeafc5795425ebd",
        108: crypto_util.from_hex(constants.DEVICE_BLOB_HEX),
    }
    payload = crypto_util.aes_enc(proto.serialize(fields), constants.AES_KEY, constants.AES_IV)
    headers = {
        "Host": constants.GETLOGIN_HOST,
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*",
        "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}",
        "X-GA": "v1 1",
        "ReleaseVersion": constants.RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2022.3.47f1",
        "Content-Length": str(len(payload)),
    }
    try:
        raw = _http_post(
            f"https://{constants.GETLOGIN_HOST}/GetLoginData",
            headers,
            payload,
            20.0,
            proxy=proxy,
        )
    except LoginFailed:
        raise
    except requests.RequestException as exc:
        raise LoginFailed(f"GetLoginData network error: {exc}") from exc

    for offset in (0, 64):
        if len(raw) <= offset:
            continue
        parsed = proto.parse(raw[offset:])
        online_val = proto.first(parsed, 14)
        online_str = (
            online_val.decode("utf-8", errors="replace")
            if isinstance(online_val, (bytes, bytearray))
            else online_val if isinstance(online_val, str) else None
        )
        if online_str and ":" in online_str:
            return {
                "online": online_str,
                "region": proto.to_str(proto.first(parsed, 3), constants.REGION).upper(),
                "nickname": proto.to_str(proto.first(parsed, 4), ""),
            }
    raise LoginFailed("no online_ip_port in GetLoginData")


def _login_once(uid: str, password: str, proxy: str | None) -> Session:
    open_id, access_token = _oauth(uid, password, proxy=proxy)
    major = _major_login(open_id, access_token, proxy=proxy)
    gld = _get_login_data(major["jwt"], open_id, access_token, proxy=proxy)
    host, port_str = gld["online"].rsplit(":", 1)
    return Session(
        jwt=major["jwt"],
        key=major["key"],
        iv=major["iv"],
        acc_id=major["acc"],
        kts=major["kts"],
        host=host,
        port=int(port_str),
        region=gld["region"],
        nickname=gld["nickname"],
        login_ts=int(time.time() * 1000),
        proxy=proxy or "",
    )


def login(uid: str, password: str, proxy: str | None = None) -> Session:
    chosen = proxy_pool.proxy_for(uid) if proxy is None else proxy
    try:
        return _login_once(uid, password, chosen)
    except Exception as exc:
        if chosen and proxy_pool.is_proxy_error(exc):
            proxy_pool.note_proxy_failure(chosen)
            return _login_once(uid, password, None)
        raise
