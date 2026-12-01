"""TLS probing and a small, bounds-checked X.509 reader (no third-party libraries)."""
import datetime
import socket
import ssl

OID_CN, OID_ORG, OID_SAN = b"\x55\x04\x03", b"\x55\x04\x0a", b"\x55\x1d\x11"
LEGACY = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _tlv(data, off):
    if off + 2 > len(data):
        raise ValueError("truncated DER")
    tag, ln, off = data[off], data[off + 1], off + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or off + n > len(data):
            raise ValueError("bad DER length")
        ln, off = int.from_bytes(data[off:off + n], "big"), off + n
    if off + ln > len(data):
        raise ValueError("DER element exceeds data")
    return tag, off, off + ln


def _children(data, start, end):
    out, off = [], start
    while off < end:
        tag, s, e = _tlv(data, off)
        out.append((tag, s, e))
        off = e
    return out


def _string(data, tag, s, e):
    raw = data[s:e]
    if tag == 0x1E:
        return raw.decode("utf-16-be", "replace")
    return raw.decode("utf-8" if tag == 0x0C else "latin-1", "replace")


def _name(data, s, e):
    out = {}
    for _t, ss, se in _children(data, s, e):                  # RDN sets
        for _t2, as_, ae in _children(data, ss, se):          # AttributeTypeAndValue
            parts = _children(data, as_, ae)
            if len(parts) == 2 and parts[0][0] == 0x06:
                oid = data[parts[0][1]:parts[0][2]]
                key = {OID_CN: "CN", OID_ORG: "O"}.get(oid)
                if key and key not in out:
                    out[key] = _string(data, parts[1][0], parts[1][1], parts[1][2])
    return out


def _time(data, tag, s, e):
    text = data[s:e].decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:
            yy = int(text[:2])
            text = ("20" if yy < 50 else "19") + text
        return datetime.datetime.strptime(text[:14], "%Y%m%d%H%M%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise ValueError("bad time value") from exc


def parse_certificate(der, now=None):
    """Return subject/issuer CN+O, validity, SAN names, self-signed and expiry flags. Raises ValueError if malformed."""
    try:
        return _parse_certificate(der, now or datetime.datetime.now(datetime.timezone.utc))
    except (IndexError, KeyError, TypeError, UnicodeError, OverflowError) as exc:
        raise ValueError("malformed certificate: %s" % type(exc).__name__) from exc


def _parse_certificate(der, now):
    tag, s, e = _tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a certificate")
    tbs_tag, ts, te = _tlv(der, s)
    if tbs_tag != 0x30:
        raise ValueError("bad TBSCertificate")
    items = _children(der, ts, te)
    if items and items[0][0] == 0xA0:       # explicit version
        items = items[1:]
    if len(items) < 6:
        raise ValueError("incomplete certificate")
    _serial, _alg, issuer, validity, subject = items[0], items[1], items[2], items[3], items[4]
    times = _children(der, validity[1], validity[2])
    if len(times) != 2:
        raise ValueError("bad validity")
    not_before, not_after = (_time(der, t[0], t[1], t[2]) for t in times)
    san = []
    for tag, xs, xe in items[6:]:
        if tag != 0xA3:
            continue
        for ext in _children(der, *_children(der, xs, xe)[0][1:]):
            parts = _children(der, ext[1], ext[2])
            if parts and parts[0][0] == 0x06 and der[parts[0][1]:parts[0][2]] == OID_SAN:
                octets = parts[-1]
                inner = _tlv(der, octets[1])
                for gt, gs, ge in _children(der, inner[1], inner[2]):
                    if gt == 0x82:
                        san.append(der[gs:ge].decode("ascii", "replace"))
    subj, iss = _name(der, subject[1], subject[2]), _name(der, issuer[1], issuer[2])
    same_dn = der[subject[1]:subject[2]] == der[issuer[1]:issuer[2]]
    return {"subject": subj, "issuer": iss, "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
            "days_left": (not_after - now).days, "expired": not_after < now, "not_yet_valid": not_before > now,
            "san": san, "self_signed": same_dn}


def make_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                 # we inspect, we do not trust: nothing is sent over this connection
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("ALL:@SECLEVEL=0")          # also see legacy-only servers so they can be reported
    except (ssl.SSLError, ValueError):
        pass
    return ctx


def tls_probe(addr, port, timeout=2.0, server_name=None, http_head=None):
    """Handshake and inspect. Returns a dict or None when the port does not speak TLS.

    When http_head is given (bytes), it is sent over the established TLS session and the raw
    response start is returned under 'http_raw'.
    """
    try:
        with socket.create_connection((addr, port), timeout=timeout) as raw:
            with make_context().wrap_socket(raw, server_hostname=server_name) as tls:
                info = {"version": tls.version(), "cipher": (tls.cipher() or (None,))[0], "cert": None}
                der = tls.getpeercert(binary_form=True)
                if der:
                    try:
                        info["cert"] = parse_certificate(der)
                    except ValueError as exc:
                        info["cert_error"] = str(exc)
                if http_head:
                    try:
                        tls.settimeout(timeout)
                        tls.sendall(http_head)
                        info["http_raw"] = tls.recv(4096)
                    except (OSError, ssl.SSLError):
                        pass
                return info
    except (OSError, ssl.SSLError, ValueError):
        return None
