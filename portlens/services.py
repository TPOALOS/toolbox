"""Passive service identification from banners and HTTP responses. No vulnerability checks."""
import re

from .ports import service_name

SSH_RE = re.compile(rb"^SSH-(\d\.\d+)-(\S+)")
HTTP_RE = re.compile(rb"^HTTP/(\d\.\d) (\d{3})")
VERSION_RE = re.compile(r"^([A-Za-z][\w.+-]*?)[/_ -]v?(\d[\w.+~-]*)")


def split_product(text):
    """'nginx/1.22.1' -> ('nginx', '1.22.1'); 'OpenSSH_9.2p1 Debian' -> ('OpenSSH', '9.2p1')."""
    m = VERSION_RE.match(text.strip())
    return (m.group(1), m.group(2)) if m else (text.strip().split(" ")[0] or None, None)


def printable(data, limit=120):
    return "".join(chr(b) if 32 <= b < 127 else " " if b in (9, 10, 13) else "." for b in data[:limit]).strip()


def parse_http_response(raw):
    """Return {'status', 'server', 'powered_by', 'headers'} from the start of an HTTP response, or None."""
    m = HTTP_RE.match(raw)
    if not m:
        return None
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    headers = {}
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    return {"status": int(m.group(2)), "server": headers.get("server"), "powered_by": headers.get("x-powered-by"),
            "location": headers.get("location"), "headers": headers}


def identify(port, banner=b"", http=None, tls=None):
    """Best-effort service guess. Returns {'service','product','version','via'}."""
    result = {"service": service_name(port), "product": None, "version": None, "via": "port"}
    if http:
        result.update(service="https" if tls else "http", via="http")
        if http.get("server"):
            result["product"], result["version"] = split_product(http["server"])
        return result
    if tls:
        result.update(service=service_name(port) if service_name(port) != "unknown" else "ssl/tls", via="tls")
        if result["service"] in ("http", "http-alt", "unknown"):
            result["service"] = "ssl/tls"
        return result
    if not banner:
        return result
    m = SSH_RE.match(banner)
    if m:
        product, version = split_product(m.group(2).decode("latin-1"))
        return {"service": "ssh", "product": product, "version": version, "via": "banner", "protocol": m.group(1).decode()}
    text = banner[:200].decode("latin-1", "replace")
    if re.match(r"^RFB \d{3}\.\d{3}", text):
        return {"service": "vnc", "product": None, "version": text[4:11], "via": "banner"}
    if banner[:2] in (b"\xff\xfd", b"\xff\xfb", b"\xff\xfe", b"\xff\xfc"):
        return {"service": "telnet", "product": None, "version": None, "via": "banner"}
    if len(banner) > 5 and banner[4] == 0x0A and re.match(rb"\d+\.\d+\.\d+", banner[5:20]):
        ver = banner[5:].split(b"\x00", 1)[0].decode("latin-1")
        return {"service": "mysql", "product": "MariaDB" if "mariadb" in ver.lower() else "MySQL", "version": ver.split("-")[0], "via": "banner"}
    if text.startswith("+OK"):
        return {"service": "pop3", "product": None, "version": None, "via": "banner"}
    if text.startswith("* OK"):
        return {"service": "imap", "product": None, "version": None, "via": "banner"}
    if text.startswith(("-ERR", "-NOAUTH", "-DENIED", "+PONG")):
        return {"service": "redis", "product": "Redis", "version": None, "via": "banner"}
    if banner.startswith(b"AMQP"):
        return {"service": "amqp", "product": None, "version": None, "via": "banner"}
    if text.startswith("220"):
        low = text.lower()
        kind = "smtp" if ("smtp" in low or port in (25, 465, 587, 2525)) else "ftp" if ("ftp" in low or port in (21, 990, 2121)) else "smtp/ftp"
        product = None
        for name in ("Postfix", "Exim", "Sendmail", "vsFTPd", "ProFTPD", "Pure-FTPd", "FileZilla", "Microsoft ESMTP"):
            if name.lower() in low:
                product = name
                break
        return {"service": kind, "product": product, "version": None, "via": "banner"}
    return result
