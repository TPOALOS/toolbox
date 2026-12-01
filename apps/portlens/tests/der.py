"""Build tiny fake X.509 certificates (DER) for parser tests. They are not signed and not real."""
import datetime


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def seq(*items):
    return tlv(0x30, b"".join(items))


OID_CN = tlv(6, b"\x55\x04\x03")
OID_O = tlv(6, b"\x55\x04\x0a")
OID_SAN = tlv(6, b"\x55\x1d\x11")
OID_SIG = tlv(6, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b")


def name(cn, org=None, string_tag=0x0C):
    rdns = [tlv(0x31, seq(OID_CN, tlv(string_tag, cn.encode("utf-8"))))]
    if org:
        rdns.append(tlv(0x31, seq(OID_O, tlv(0x0C, org.encode()))))
    return seq(*rdns)


def when(dt):
    if dt.year >= 2050:
        return tlv(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode())
    return tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())


def build_cert(subject="host.test", issuer=None, not_before=None, not_after=None, san=(), org=None, version=True, critical_san=False):
    utc = datetime.timezone.utc
    not_before = not_before or datetime.datetime(2024, 1, 1, tzinfo=utc)
    not_after = not_after or datetime.datetime(2034, 1, 1, tzinfo=utc)
    parts = []
    if version:
        parts.append(tlv(0xA0, tlv(2, b"\x02")))
    parts += [tlv(2, b"\x01\x02\x03"), seq(OID_SIG), name(issuer or subject, org), seq(when(not_before), when(not_after)),
              name(subject, org), seq(seq(tlv(6, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")), tlv(3, b"\x00\x01"))]
    if san:
        gn = seq(*[tlv(0x82, s.encode()) for s in san])
        ext = seq(OID_SAN, *([tlv(1, b"\xff")] if critical_san else []), tlv(4, gn))
        parts.append(tlv(0xA3, seq(ext)))
    return seq(seq(*parts), seq(OID_SIG), tlv(3, b"\x00" + b"\x01" * 16))
