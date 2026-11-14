#!/usr/bin/env python3
"""apispec-lint: offline security lint of OpenAPI 3.x / Swagger 2.0 specs in JSON.

Reads the spec as data only. Never fetches a URL, never follows an external
$ref, never executes anything from the file. YAML is not supported.

Exit codes: 0 clean, 1 findings, 2 usage or input error.
"""
import argparse
import json
import os
import re
import stat
import sys
from urllib.parse import unquote

__version__ = "1.0.0"

MAX_BYTES_DEFAULT = 8 * 1024 * 1024
MAX_SCHEMA_DEPTH = 40
SCHEMA_BUDGET = 20000
SEVERITIES = ("info", "low", "medium", "high")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
WRITE_METHODS = ("post", "put", "patch", "delete")

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(value, limit=200):
    """Make any value safe to print on one line."""
    s = value if isinstance(value, str) else repr(value)
    s = _CTRL.sub(lambda m: "\\x%02x" % ord(m.group(0)), s)
    if len(s) > limit:
        s = s[:limit] + "..."
    return s


class InputError(Exception):
    pass


# ---------------------------------------------------------------- reading

def read_capped(path, max_bytes):
    if path == "-":
        data = sys.stdin.buffer.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise InputError("stdin larger than %d bytes" % max_bytes)
        return data
    lower = path.lower()
    if lower.endswith((".yaml", ".yml")):
        raise InputError(
            "YAML is not supported (no standard-library YAML parser). "
            "Convert the spec to JSON first, for example: "
            "python3 -c 'import sys,yaml,json; print(json.dumps(yaml.safe_load(sys.stdin)))' < spec.yaml > spec.json")
    try:
        st = os.lstat(path)
    except OSError as e:
        raise InputError("cannot read %s: %s" % (clean(path), e.strerror or e))
    if stat.S_ISLNK(st.st_mode):
        raise InputError("%s is a symlink; refusing to follow it" % clean(path))
    if not stat.S_ISREG(st.st_mode):
        raise InputError("%s is not a regular file" % clean(path))
    if st.st_size > max_bytes:
        raise InputError("%s is larger than %d bytes" % (clean(path), max_bytes))
    try:
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as e:
        raise InputError("cannot read %s: %s" % (clean(path), e.strerror or e))
    if len(data) > max_bytes:
        raise InputError("%s is larger than %d bytes" % (clean(path), max_bytes))
    return data


def parse_spec(data):
    if b"\x00" in data[:4096]:
        raise InputError("input looks binary (NUL bytes), not a JSON spec")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("input is not valid UTF-8")
    stripped = text.lstrip()
    if not stripped.startswith("{"):
        hint = ""
        if re.match(r"^(openapi|swagger)\s*:", stripped):
            hint = " This looks like YAML, which is not supported; convert it to JSON first."
        raise InputError("input is not a JSON object." + hint)
    try:
        doc = json.loads(text)
    except RecursionError:
        raise InputError("JSON nesting is too deep")
    except ValueError as e:
        raise InputError("invalid JSON: %s" % clean(str(e)))
    if not isinstance(doc, dict):
        raise InputError("top-level JSON value is not an object")
    return doc


# ---------------------------------------------------------------- linter

SENSITIVE_EXACT = {
    "password", "passwd", "pwd", "pass", "passphrase", "secret", "clientsecret",
    "token", "accesstoken", "refreshtoken", "authtoken", "idtoken", "sessiontoken",
    "apikey", "privatekey", "ssn", "socialsecuritynumber", "creditcard",
    "creditcardnumber", "cardnumber", "cvv", "cvc", "pin", "sessionid",
}
SENSITIVE_SUFFIX = ("password", "passwd", "secret", "apikey", "privatekey", "accesstoken", "refreshtoken")

_SAFE_STRING_FORMATS = {"date", "date-time", "time", "uuid", "ipv4", "ipv6", "binary", "int32", "int64"}
_RATE_HEADER = re.compile(r"^(x-)?rate-?limit|^retry-after$", re.I)
_ID_NAME = re.compile(r"(^id$|_id$|-id$|Id$|^uuid$|_uuid$|Uuid$|UUID$|ID$)")
_AUTHZ_HINT = re.compile(r"owner|authori[sz]|permission|tenant|scope|access|belongs|only the|forbidden|role", re.I)


def norm_name(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def is_sensitive_name(name):
    if not isinstance(name, str):
        return False
    n = norm_name(name)
    if not n:
        return False
    if n in SENSITIVE_EXACT:
        return True
    return any(n.endswith(s) and len(n) > len(s) - 1 for s in SENSITIVE_SUFFIX)


class Linter:
    def __init__(self, spec):
        self.spec = spec
        self.findings = []
        self._seen = set()
        self.budget = SCHEMA_BUDGET
        self.version = None
        self.global_security = None
        self.schemes = {}
        self.http_server = False
        self.rate_seen = False
        self.op_count = 0

    # -- helpers
    def add(self, rule, name, severity, location, message):
        key = (rule, location, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "rule": rule, "name": name, "severity": severity,
            "location": clean(location, 300), "message": clean(message, 400),
        })

    def resolve(self, ref):
        if not isinstance(ref, str):
            return None
        if not ref.startswith("#"):
            return None
        pointer = ref[1:]
        if pointer == "":
            return self.spec
        if not pointer.startswith("/"):
            return None
        node = self.spec
        for raw in pointer[1:].split("/"):
            tok = unquote(raw).replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict):
                if tok not in node:
                    return None
                node = node[tok]
            elif isinstance(node, list):
                if not tok.isdigit() or int(tok) >= len(node):
                    return None
                node = node[int(tok)]
            else:
                return None
        return node

    def deref(self, node, where="?"):
        """Follow a chain of local $refs (cycle-safe). Returns dict/list/other or None."""
        seen = set()
        while isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str):
                return None
            if ref in seen:
                self.add("APL018", "unresolved-ref", "low", where, "cyclic $ref chain: %s" % ref)
                return None
            seen.add(ref)
            if not ref.startswith("#"):
                self.add("APL018", "unresolved-ref", "info", where,
                         "external $ref not followed (offline tool): %s" % ref)
                return None
            target = self.resolve(ref)
            if target is None:
                self.add("APL018", "unresolved-ref", "low", where, "$ref does not resolve: %s" % ref)
                return None
            node = target
        return node

    def walk(self, schema, ptr, where, name=None, trail=(), depth=0):
        """Yield (pointer, schema_dict, property_name) for a schema tree, cycle-safe."""
        if self.budget <= 0 or depth > MAX_SCHEMA_DEPTH:
            return
        self.budget -= 1
        if isinstance(schema, dict) and "$ref" in schema:
            ref = schema["$ref"]
            if not isinstance(ref, str) or ref in trail:
                return
            if not ref.startswith("#"):
                self.add("APL018", "unresolved-ref", "info", where,
                         "external $ref not followed (offline tool): %s" % ref)
                return
            target = self.resolve(ref)
            if target is None:
                self.add("APL018", "unresolved-ref", "low", where, "$ref does not resolve: %s" % ref)
                return
            for item in self.walk(target, ref, where, name, trail + (ref,), depth + 1):
                yield item
            return
        if not isinstance(schema, dict):
            return
        yield ptr, schema, name
        props = schema.get("properties")
        if isinstance(props, dict):
            for pname, sub in props.items():
                for item in self.walk(sub, "%s/properties/%s" % (ptr, pname), where, pname, trail, depth + 1):
                    yield item
        items = schema.get("items")
        if isinstance(items, dict):
            for item in self.walk(items, ptr + "/items", where, None, trail, depth + 1):
                yield item
        elif isinstance(items, list):
            for i, sub in enumerate(items):
                for item in self.walk(sub, "%s/items/%d" % (ptr, i), where, None, trail, depth + 1):
                    yield item
        ap = schema.get("additionalProperties")
        if isinstance(ap, dict):
            for item in self.walk(ap, ptr + "/additionalProperties", where, None, trail, depth + 1):
                yield item
        for key in ("allOf", "anyOf", "oneOf"):
            subs = schema.get(key)
            if isinstance(subs, list):
                for i, sub in enumerate(subs):
                    for item in self.walk(sub, "%s/%s/%d" % (ptr, key, i), where, None, trail, depth + 1):
                        yield item

    # -- top level
    def run(self):
        spec = self.spec
        if isinstance(spec.get("openapi"), str) and spec["openapi"].startswith("3."):
            self.version = "openapi " + spec["openapi"]
            self.v3 = True
        elif spec.get("swagger") == "2.0" or spec.get("swagger") == 2.0:
            self.version = "swagger 2.0"
            self.v3 = False
        else:
            raise InputError("not an OpenAPI 3.x or Swagger 2.0 document (missing 'openapi'/'swagger' version)")
        self.check_servers()
        self.collect_schemes()
        gs = spec.get("security")
        self.global_security = gs if isinstance(gs, list) else None
        self.check_schemes()
        self.check_operations()
        if self.op_count and not self.rate_seen:
            self.add("APL017", "no-rate-limit-info", "info", "(spec)",
                     "no response declares rate-limit headers (X-RateLimit-*, RateLimit-*, Retry-After) or a 429 response")
        order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
        self.findings.sort(key=lambda f: (order[f["severity"]], f["rule"], f["location"], f["message"]))
        return self.findings

    def check_servers(self):
        urls = []
        if self.v3:
            servers = self.spec.get("servers")
            if isinstance(servers, list):
                for i, s in enumerate(servers):
                    if isinstance(s, dict) and isinstance(s.get("url"), str):
                        urls.append(("servers[%d]" % i, s["url"]))
        else:
            schemes = self.spec.get("schemes")
            host = self.spec.get("host") if isinstance(self.spec.get("host"), str) else ""
            if isinstance(schemes, list):
                for sc in schemes:
                    if isinstance(sc, str) and sc.lower() in ("http", "ws"):
                        urls.append(("schemes", "%s://%s" % (sc.lower(), host)))
                if schemes and not any(isinstance(sc, str) and sc.lower() in ("https", "wss") for sc in schemes):
                    pass
        for loc, url in urls:
            low = url.lower()
            if low.startswith(("http://", "ws://")):
                m = re.match(r"^(?:http|ws)://(\[[^\]]*\]|[^/:?#]*)", low)
                host = m.group(1) if m else ""
                local = host in ("localhost", "127.0.0.1", "[::1]") or host.endswith(".localhost")
                if local:
                    self.add("APL001", "http-server", "info", loc, "server uses cleartext %s (local host)" % url)
                else:
                    self.http_server = True
                    self.add("APL001", "http-server", "medium", loc,
                             "server uses cleartext %s; credentials and data travel unencrypted" % url)

    def collect_schemes(self):
        if self.v3:
            comps = self.spec.get("components")
            raw = comps.get("securitySchemes") if isinstance(comps, dict) else None
        else:
            raw = self.spec.get("securityDefinitions")
        if isinstance(raw, dict):
            for k, v in raw.items():
                d = self.deref(v, "securitySchemes/%s" % k)
                if isinstance(d, dict):
                    self.schemes[k] = d

    def check_schemes(self):
        if not self.schemes:
            self.add("APL002", "no-security-schemes", "medium", "(spec)",
                     "no security schemes defined (%s); the API declares no authentication"
                     % ("components.securitySchemes" if self.v3 else "securityDefinitions"))
        for name, s in self.schemes.items():
            loc = "securityScheme %s" % name
            stype = s.get("type")
            if self.v3:
                is_basic = stype == "http" and isinstance(s.get("scheme"), str) and s["scheme"].lower() == "basic"
            else:
                is_basic = stype == "basic"
            if is_basic:
                if self.http_server:
                    self.add("APL004", "basic-over-http", "high", loc,
                             "HTTP Basic authentication is used while a server is plain http://; credentials are sent in clear text")
                else:
                    self.add("APL004", "basic-over-http", "info", loc,
                             "HTTP Basic authentication in use; make sure every server is https")
            if stype == "apiKey" and s.get("in") == "query":
                self.add("APL005", "apikey-in-query", "medium", loc,
                         "API key '%s' is sent in the query string; it ends up in logs, history and referrers"
                         % clean(s.get("name", "?"), 60))
            if stype == "oauth2":
                self.check_oauth(s, loc)
        self.check_requirement_refs(self.global_security, "global security")

    def check_oauth(self, s, loc):
        flows = []
        if self.v3:
            f = s.get("flows")
            if isinstance(f, dict):
                for fname, fd in f.items():
                    if isinstance(fd, dict):
                        flows.append((fname, fd))
        else:
            flows.append((s.get("flow"), s))
        for fname, fd in flows:
            if fname in ("implicit", "password"):
                self.add("APL006", "oauth-weak-flow", "medium", loc,
                         "OAuth2 '%s' flow is deprecated/insecure (use authorization code with PKCE or client credentials)" % fname)
            for key in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                u = fd.get(key)
                if isinstance(u, str) and u.lower().startswith("http://"):
                    self.add("APL007", "oauth-http-url", "high", loc,
                             "OAuth2 %s is plain http://: %s" % (key, u))

    def check_requirement_refs(self, sec, where):
        if not isinstance(sec, list):
            return
        for req in sec:
            if isinstance(req, dict):
                for name in req:
                    if self.schemes and name not in self.schemes:
                        self.add("APL009", "undefined-scheme", "low", where,
                                 "security requirement references undefined scheme '%s'" % name)

    @staticmethod
    def protected(sec):
        return isinstance(sec, list) and len(sec) > 0 and all(isinstance(r, dict) and len(r) > 0 for r in sec)

    def check_operations(self):
        paths = self.spec.get("paths")
        if not isinstance(paths, dict):
            return
        for path, item in paths.items():
            item = self.deref(item, "path %s" % path)
            if not isinstance(item, dict):
                continue
            for method in METHODS:
                op = item.get(method)
                if not isinstance(op, dict):
                    continue
                self.op_count += 1
                self.check_operation(str(path), method, item, op)

    def merged_params(self, item, op, where):
        merged = {}
        for src in (item.get("parameters"), op.get("parameters")):
            if isinstance(src, list):
                for p in src:
                    p = self.deref(p, where)
                    if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("in"), str):
                        merged[(p["in"], p["name"])] = p
        return merged

    def check_operation(self, path, method, item, op):
        where = "%s %s" % (method.upper(), path)
        sec = op["security"] if "security" in op else self.global_security
        if "security" in op:
            self.check_requirement_refs(op["security"], where)
        prot = self.protected(sec)
        write = method in WRITE_METHODS
        if not prot:
            if write:
                self.add("APL010", "write-without-auth", "high", where,
                         "%s operation has no authentication (no effective 'security' requirement)" % method.upper())
            elif self.schemes:
                self.add("APL003", "operation-without-security", "low", where,
                         "operation has no effective 'security' requirement (public); confirm that is intended")
        params = self.merged_params(item, op, where)
        responses = op.get("responses")
        responses = responses if isinstance(responses, dict) else {}
        codes = {str(k).strip() for k in responses}

        if prot and not ({"401", "403"} & codes) and "default" not in codes:
            self.add("APL011", "missing-401-403", "low", where,
                     "protected operation declares neither a 401 nor a 403 response")

        # id-like path params with no authz hint (info)
        desc = " ".join(str(x) for x in (op.get("description"), op.get("summary"), item.get("description")) if isinstance(x, str))
        for (loc_in, pname), p in params.items():
            if loc_in == "path" and _ID_NAME.search(pname):
                if "403" not in codes and not _AUTHZ_HINT.search(desc):
                    self.add("APL012", "object-id-no-authz-hint", "info", where,
                             "path parameter '%s' looks like an object id; no 403 response or authorization note "
                             "(check for object-level authorization / IDOR)" % clean(pname, 60))

        # sensitive names in GET query parameters
        if method == "get":
            for (loc_in, pname), p in params.items():
                if loc_in == "query" and is_sensitive_name(pname):
                    self.add("APL016", "sensitive-in-query", "medium", where,
                             "query parameter '%s' carries sensitive data in the URL (logged, cached, in history)" % clean(pname, 60))

        # request bodies
        for ptr, schema in self.request_schemas(op, params):
            self.check_request_schema(where, ptr, schema)

        # responses
        for code, resp in responses.items():
            resp = self.deref(resp, where)
            if not isinstance(resp, dict):
                continue
            if str(code).strip() == "429":
                self.rate_seen = True
            headers = resp.get("headers")
            if isinstance(headers, dict):
                for hname in headers:
                    if isinstance(hname, str) and _RATE_HEADER.search(hname):
                        self.rate_seen = True
            for sptr, schema in self.response_schemas(resp, str(code)):
                for p2, sch, pname in self.walk(schema, sptr, where):
                    if pname is not None and is_sensitive_name(pname) and not sch.get("writeOnly"):
                        self.add("APL016", "sensitive-in-response", "medium", where,
                                 "response %s schema exposes sensitive-looking field '%s' (at %s)"
                                 % (clean(code, 10), clean(pname, 60), clean(p2, 120)))

    def request_schemas(self, op, params):
        out = []
        if self.v3:
            rb = self.deref(op.get("requestBody"), "requestBody")
            if isinstance(rb, dict) and isinstance(rb.get("content"), dict):
                for mt, media in rb["content"].items():
                    if isinstance(media, dict) and "schema" in media:
                        out.append(("requestBody/%s" % clean(mt, 60), media["schema"]))
        else:
            for (loc_in, pname), p in params.items():
                if loc_in == "body" and "schema" in p:
                    out.append(("body parameter %s" % clean(pname, 60), p["schema"]))
                elif loc_in == "formData":
                    out.append(("formData %s" % clean(pname, 60), p))
        return out

    def response_schemas(self, resp, code):
        out = []
        if self.v3:
            content = resp.get("content")
            if isinstance(content, dict):
                for mt, media in content.items():
                    if isinstance(media, dict) and "schema" in media:
                        out.append(("response %s/%s" % (clean(code, 10), clean(mt, 60)), media["schema"]))
        elif "schema" in resp:
            out.append(("response %s" % clean(code, 10), resp["schema"]))
        return out

    def check_request_schema(self, where, base, schema):
        for ptr, sch, pname in self.walk(schema, base, where):
            t = sch.get("type")
            types = t if isinstance(t, list) else [t]
            if "array" in types and "maxItems" not in sch:
                self.add("APL013", "unbounded-array", "low", where,
                         "request array has no maxItems (at %s)" % clean(ptr, 120))
            if "string" in types and "maxLength" not in sch:
                fmt = sch.get("format")
                if "enum" in sch or "const" in sch or fmt in _SAFE_STRING_FORMATS:
                    pass
                else:
                    self.add("APL014", "unbounded-string", "low", where,
                             "request string has no maxLength (at %s)" % clean(ptr, 120))
            if sch.get("additionalProperties") is True:
                self.add("APL015", "additional-properties-true", "low", where,
                         "request object accepts arbitrary extra properties (additionalProperties: true) (at %s)"
                         % clean(ptr, 120))


def lint_spec(spec):
    lt = Linter(spec)
    findings = lt.run()
    return lt.version, findings


# ---------------------------------------------------------------- CLI

def build_parser():
    p = argparse.ArgumentParser(
        prog="apispec-lint",
        description="Security lint of OpenAPI 3.x / Swagger 2.0 specs in JSON. Offline; YAML is not supported.",
        epilog="Exit codes: 0 clean, 1 findings, 2 usage or input error.")
    p.add_argument("files", nargs="+", help="spec files in JSON ('-' for stdin)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--fail-on", choices=SEVERITIES, default="low",
                   help="lowest severity that makes the exit code 1 (default: low, so info alone is clean)")
    p.add_argument("--min-severity", choices=SEVERITIES, default="info",
                   help="hide findings below this severity (default: info)")
    p.add_argument("--max-bytes", type=int, default=MAX_BYTES_DEFAULT, help="refuse files larger than this")
    p.add_argument("--version", action="version", version="apispec-lint " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.max_bytes < 1:
        print("apispec-lint: --max-bytes must be positive", file=sys.stderr)
        return 2
    results = []
    errors = 0
    fail = False
    for f in args.files:
        entry = {"file": clean(f, 300)}
        try:
            data = read_capped(f, args.max_bytes)
            spec = parse_spec(data)
            version, findings = lint_spec(spec)
        except InputError as e:
            entry["error"] = str(e)
            errors += 1
            results.append(entry)
            continue
        findings = [x for x in findings if RANK[x["severity"]] >= RANK[args.min_severity]]
        entry["spec_version"] = version
        entry["findings"] = findings
        counts = {s: 0 for s in SEVERITIES}
        for x in findings:
            counts[x["severity"]] += 1
            if RANK[x["severity"]] >= RANK[args.fail_on]:
                fail = True
        entry["summary"] = counts
        results.append(entry)
    if args.json:
        print(json.dumps({"tool": "apispec-lint", "version": __version__, "results": results}, indent=2))
    else:
        for r in results:
            if "error" in r:
                print("%s: ERROR %s" % (r["file"], r["error"]), file=sys.stderr)
                continue
            print("%s (%s)" % (r["file"], r["spec_version"]))
            if not r["findings"]:
                print("  no findings")
            for x in r["findings"]:
                print("  %-6s %s %-34s %s" % (x["severity"].upper(), x["rule"], x["location"], x["message"]))
            s = r["summary"]
            print("  summary: %d high, %d medium, %d low, %d info" % (s["high"], s["medium"], s["low"], s["info"]))
    if errors:
        return 2
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
