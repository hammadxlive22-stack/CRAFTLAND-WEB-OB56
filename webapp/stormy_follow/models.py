from dataclasses import dataclass


@dataclass
class Session:
    jwt: str = ""
    key: bytes = b""
    iv: bytes = b""
    acc_id: int = 0
    kts: int = 0
    host: str = ""
    port: int = 0
    region: str = "IND"
    nickname: str = ""
    login_ts: int = 0
    proxy: str = ""


@dataclass
class MatchInfo:
    udp_server: str = ""
    udp_key: str = ""
    match_id: int = 0
    room_code: str = ""
    room_name: str = ""
    mask: str = "01324"
    account_id: int = 0
