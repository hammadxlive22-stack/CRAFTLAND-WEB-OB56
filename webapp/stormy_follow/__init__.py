"""This src by STORMY FX | TG: @storm_fx — Python VPS port (com.crypto.crafts)."""

import socket
import urllib3.util.connection as _urllib3_cn

# Force IPv4 for HTTPS requests (prevents Errno 101 Network is unreachable on VPS/WSL without IPv6)
_urllib3_cn.allowed_gai_family = lambda: socket.AF_INET
