import contextlib
import copy
import io
import json
import os
import tempfile
import unittest

import apispec_lint as al


def base3(**extra):
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://api.example.com"}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": {},
    }
    spec.update(extra)
    return spec


def rules(spec):
    _, findings = al.lint_spec(spec)
    return [f["rule"] for f in findings]


def findings(spec, rule):
    _, f = al.lint_spec(spec)
    return [x for x in f if x["rule"] == rule]


def run_main(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = al.main(args)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class TmpMixin(object):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.dir = self._td.name

    def tearDown(self):
        self._td.cleanup()

    def write(self, name, content, mode="w"):
        p = os.path.join(self.dir, name)
        with open(p, mode) as fh:
            fh.write(content)
        return p


class TransportTests(unittest.TestCase):
    def test_http_server_flagged(self):
        s = base3(servers=[{"url": "http://api.example.com"}])
        self.assertEqual(findings(s, "APL001")[0]["severity"], "medium")

    def test_https_server_clean(self):
        self.assertNotIn("APL001", rules(base3()))

    def test_localhost_http_is_info(self):
        s = base3(servers=[{"url": "http://localhost:8080"}])
        self.assertEqual(findings(s, "APL001")[0]["severity"], "info")

    def test_swagger2_http_scheme(self):
        s = {"swagger": "2.0", "host": "api.example.com", "schemes": ["http"], "paths": {}}
        self.assertIn("APL001", rules(s))

    def test_swagger2_https_only_ok(self):
        s = {"swagger": "2.0", "host": "api.example.com", "schemes": ["https"], "paths": {}}
        self.assertNotIn("APL001", rules(s))

    def test_basic_over_http_high(self):
        s = base3(servers=[{"url": "http://api.example.com"}])
        s["components"]["securitySchemes"] = {"b": {"type": "http", "scheme": "Basic"}}
        s["security"] = [{"b": []}]
        self.assertEqual(findings(s, "APL004")[0]["severity"], "high")

    def test_basic_over_https_info(self):
        s = base3()
        s["components"]["securitySchemes"] = {"b": {"type": "http", "scheme": "basic"}}
        self.assertEqual(findings(s, "APL004")[0]["severity"], "info")

    def test_swagger2_basic(self):
        s = {"swagger": "2.0", "schemes": ["http"], "host": "x.example.com",
             "securityDefinitions": {"b": {"type": "basic"}}, "paths": {}}
        self.assertEqual(findings(s, "APL004")[0]["severity"], "high")


class AuthSchemeTests(unittest.TestCase):
    def test_no_schemes(self):
        s = base3()
        del s["components"]
        del s["security"]
        self.assertIn("APL002", rules(s))

    def test_apikey_in_query(self):
        s = base3()
        s["components"]["securitySchemes"]["k"] = {"type": "apiKey", "in": "query", "name": "key"}
        self.assertIn("APL005", rules(s))

    def test_apikey_in_header_ok(self):
        s = base3()
        s["components"]["securitySchemes"]["k"] = {"type": "apiKey", "in": "header", "name": "X-Key"}
        self.assertNotIn("APL005", rules(s))

    def test_oauth_implicit(self):
        s = base3()
        s["components"]["securitySchemes"]["o"] = {"type": "oauth2", "flows": {
            "implicit": {"authorizationUrl": "https://a.example.com/x", "scopes": {}}}}
        self.assertIn("APL006", rules(s))

    def test_oauth_password(self):
        s = base3()
        s["components"]["securitySchemes"]["o"] = {"type": "oauth2", "flows": {
            "password": {"tokenUrl": "https://a.example.com/t", "scopes": {}}}}
        self.assertIn("APL006", rules(s))

    def test_oauth_code_ok(self):
        s = base3()
        s["components"]["securitySchemes"]["o"] = {"type": "oauth2", "flows": {
            "authorizationCode": {"authorizationUrl": "https://a.example.com/x",
                                  "tokenUrl": "https://a.example.com/t", "scopes": {}}}}
        r = rules(s)
        self.assertNotIn("APL006", r)
        self.assertNotIn("APL007", r)

    def test_oauth_http_token_url(self):
        s = base3()
        s["components"]["securitySchemes"]["o"] = {"type": "oauth2", "flows": {
            "clientCredentials": {"tokenUrl": "http://a.example.com/t", "scopes": {}}}}
        self.assertEqual(findings(s, "APL007")[0]["severity"], "high")

    def test_swagger2_oauth_implicit(self):
        s = {"swagger": "2.0", "securityDefinitions": {
            "o": {"type": "oauth2", "flow": "implicit", "authorizationUrl": "https://a.example.com"}}, "paths": {}}
        self.assertIn("APL006", rules(s))

    def test_undefined_scheme_reference(self):
        s = base3(security=[{"ghost": []}])
        self.assertIn("APL009", rules(s))


class OperationTests(unittest.TestCase):
    def op_spec(self, method, op, **kw):
        s = base3(**kw)
        s["paths"] = {"/things": {method: op}}
        return s

    def test_write_without_auth_high(self):
        s = self.op_spec("post", {"security": [], "responses": {"200": {"description": "x"}}})
        self.assertEqual(findings(s, "APL010")[0]["severity"], "high")

    def test_write_without_any_global_security(self):
        s = self.op_spec("delete", {"responses": {"204": {"description": "x"}}})
        del s["security"]
        self.assertIn("APL010", rules(s))

    def test_all_write_methods(self):
        for m in ("post", "put", "patch", "delete"):
            s = self.op_spec(m, {"security": [], "responses": {}})
            self.assertIn("APL010", rules(s), m)

    def test_read_without_security_low(self):
        s = self.op_spec("get", {"security": [], "responses": {}})
        self.assertEqual(findings(s, "APL003")[0]["severity"], "low")

    def test_optional_auth_counts_as_public(self):
        s = self.op_spec("post", {"security": [{}, {"bearer": []}], "responses": {}})
        self.assertIn("APL010", rules(s))

    def test_op_security_overrides_global(self):
        s = self.op_spec("post", {"security": [{"bearer": []}], "responses": {"401": {"description": "x"}}})
        del s["security"]
        self.assertNotIn("APL010", rules(s))

    def test_missing_401_403(self):
        s = self.op_spec("get", {"responses": {"200": {"description": "x"}}})
        self.assertIn("APL011", rules(s))

    def test_401_present_ok(self):
        s = self.op_spec("get", {"responses": {"200": {"description": "x"}, "401": {"description": "n"}}})
        self.assertNotIn("APL011", rules(s))

    def test_default_response_suppresses(self):
        s = self.op_spec("get", {"responses": {"default": {"description": "x"}}})
        self.assertNotIn("APL011", rules(s))

    def test_unprotected_not_asked_for_401(self):
        s = self.op_spec("get", {"security": [], "responses": {"200": {"description": "x"}}})
        self.assertNotIn("APL011", rules(s))

    def test_id_param_info(self):
        s = base3()
        s["paths"] = {"/u/{userId}": {"get": {"parameters": [{"name": "userId", "in": "path", "required": True}],
                                              "responses": {"200": {"description": "x"}}}}}
        f = findings(s, "APL012")
        self.assertEqual(f[0]["severity"], "info")

    def test_id_param_with_403_quiet(self):
        s = base3()
        s["paths"] = {"/u/{userId}": {"get": {"parameters": [{"name": "userId", "in": "path", "required": True}],
                                              "responses": {"403": {"description": "x"}}}}}
        self.assertNotIn("APL012", rules(s))

    def test_id_param_path_level(self):
        s = base3()
        s["paths"] = {"/u/{id}": {"parameters": [{"name": "id", "in": "path", "required": True}],
                                  "get": {"responses": {}}}}
        self.assertIn("APL012", rules(s))

    def test_non_id_path_param_quiet(self):
        s = base3()
        s["paths"] = {"/u/{slug}": {"get": {"parameters": [{"name": "slug", "in": "path", "required": True}],
                                            "responses": {}}}}
        self.assertNotIn("APL012", rules(s))

    def test_rate_limit_header_silences_info(self):
        s = base3()
        s["paths"] = {"/a": {"get": {"responses": {"200": {"description": "x",
                                                            "headers": {"X-RateLimit-Limit": {"schema": {"type": "integer"}}}}}}}}
        self.assertNotIn("APL017", rules(s))

    def test_429_silences_info(self):
        s = base3()
        s["paths"] = {"/a": {"get": {"responses": {"429": {"description": "slow"}}}}}
        self.assertNotIn("APL017", rules(s))

    def test_no_rate_limit_info(self):
        s = base3()
        s["paths"] = {"/a": {"get": {"responses": {"200": {"description": "x"}}}}}
        self.assertEqual(findings(s, "APL017")[0]["severity"], "info")

    def test_non_dict_path_item_ignored(self):
        s = base3()
        s["paths"] = {"/a": "nonsense", "/b": None, "/c": {"get": "nonsense"}}
        al.lint_spec(s)


class SchemaTests(unittest.TestCase):
    def body_spec(self, schema):
        s = base3()
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {"schema": schema}}},
                                      "responses": {"401": {"description": "n"}}}}}
        return s

    def test_unbounded_array(self):
        self.assertIn("APL013", rules(self.body_spec({"type": "array", "items": {"type": "integer"}})))

    def test_bounded_array_ok(self):
        self.assertNotIn("APL013", rules(self.body_spec({"type": "array", "maxItems": 5, "items": {"type": "integer"}})))

    def test_unbounded_string(self):
        self.assertIn("APL014", rules(self.body_spec({"type": "object", "properties": {"n": {"type": "string"}}})))

    def test_bounded_string_ok(self):
        self.assertNotIn("APL014", rules(self.body_spec(
            {"type": "object", "properties": {"n": {"type": "string", "maxLength": 20}}})))

    def test_enum_and_uuid_string_ok(self):
        sch = {"type": "object", "properties": {"a": {"type": "string", "enum": ["x"]},
                                                "b": {"type": "string", "format": "uuid"}}}
        self.assertNotIn("APL014", rules(self.body_spec(sch)))

    def test_additional_properties_true(self):
        self.assertIn("APL015", rules(self.body_spec({"type": "object", "additionalProperties": True})))

    def test_additional_properties_false_ok(self):
        self.assertNotIn("APL015", rules(self.body_spec({"type": "object", "additionalProperties": False})))

    def test_nested_via_allof(self):
        sch = {"allOf": [{"type": "object", "properties": {"l": {"type": "array", "items": {}}}}]}
        self.assertIn("APL013", rules(self.body_spec(sch)))

    def test_swagger2_body_param(self):
        s = {"swagger": "2.0", "securityDefinitions": {"k": {"type": "apiKey", "in": "header", "name": "K"}},
             "security": [{"k": []}],
             "paths": {"/x": {"post": {"parameters": [{"name": "b", "in": "body", "schema": {
                 "type": "object", "properties": {"t": {"type": "string"}}}}], "responses": {}}}}}
        self.assertIn("APL014", rules(s))

    def test_sensitive_response_field(self):
        s = base3()
        s["paths"] = {"/u": {"get": {"responses": {"200": {"description": "x", "content": {"application/json": {
            "schema": {"type": "object", "properties": {"ssn": {"type": "string"}}}}}}}}}}
        self.assertIn("APL016", rules(s))

    def test_write_only_field_not_flagged_in_response(self):
        s = base3()
        s["paths"] = {"/u": {"get": {"responses": {"200": {"description": "x", "content": {"application/json": {
            "schema": {"type": "object", "properties": {"password": {"type": "string", "writeOnly": True}}}}}}}}}}
        self.assertNotIn("APL016", rules(s))

    def test_password_in_request_body_is_fine(self):
        s = self.body_spec({"type": "object", "properties": {"password": {"type": "string", "maxLength": 10}}})
        self.assertNotIn("APL016", rules(s))

    def test_sensitive_get_query(self):
        s = base3()
        s["paths"] = {"/u": {"get": {"parameters": [{"name": "access_token", "in": "query"}], "responses": {}}}}
        self.assertIn("APL016", rules(s))

    def test_sensitive_query_on_post_not_flagged(self):
        s = base3()
        s["paths"] = {"/u": {"post": {"parameters": [{"name": "password", "in": "query"}], "responses": {}}}}
        self.assertNotIn("APL016", rules(s))

    def test_tokentype_not_sensitive(self):
        self.assertFalse(al.is_sensitive_name("tokenType"))
        self.assertTrue(al.is_sensitive_name("New-Password"))
        self.assertTrue(al.is_sensitive_name("clientSecret"))


class RefTests(unittest.TestCase):
    def test_local_ref_resolved_in_body(self):
        s = base3()
        s["components"]["schemas"] = {"B": {"type": "object", "properties": {"n": {"type": "string"}}}}
        s["paths"] = {"/x": {"post": {"requestBody": {"$ref": "#/components/requestBodies/R"}, "responses": {}}}}
        s["components"]["requestBodies"] = {"R": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/B"}}}}}
        self.assertIn("APL014", rules(s))

    def test_self_cycle_terminates(self):
        s = base3()
        s["components"]["schemas"] = {"N": {"type": "object", "properties": {
            "next": {"$ref": "#/components/schemas/N"}, "v": {"type": "string"}}}}
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/N"}}}}, "responses": {}}}}
        self.assertIn("APL014", rules(s))

    def test_mutual_cycle_terminates(self):
        s = base3()
        s["components"]["schemas"] = {"A": {"properties": {"b": {"$ref": "#/components/schemas/B"}}},
                                      "B": {"properties": {"a": {"$ref": "#/components/schemas/A"}}}}
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/A"}}}}, "responses": {}}}}
        al.lint_spec(s)

    def test_pure_ref_loop_reported(self):
        s = base3()
        s["components"]["schemas"] = {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}}
        s["paths"] = {"/x": {"post": {"parameters": [{"$ref": "#/components/schemas/A"}], "responses": {}}}}
        self.assertIn("APL018", rules(s))

    def test_external_ref_info_not_followed(self):
        s = base3()
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "https://evil.example.com/s.json"}}}}, "responses": {}}}}
        f = findings(s, "APL018")
        self.assertEqual(f[0]["severity"], "info")

    def test_unresolvable_ref_low(self):
        s = base3()
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/nope/nothing"}}}}, "responses": {}}}}
        self.assertEqual(findings(s, "APL018")[0]["severity"], "low")

    def test_pointer_escapes(self):
        lt = al.Linter({"a/b": {"c~d": 1}, "x": [10, 20]})
        self.assertEqual(lt.resolve("#/a~1b/c~0d"), 1)
        self.assertEqual(lt.resolve("#/x/1"), 20)
        self.assertIsNone(lt.resolve("#/x/9"))
        self.assertIsNone(lt.resolve("#/x/abc"))

    def test_non_string_ref_ignored(self):
        s = base3()
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": 5}}}}, "responses": {}}}}
        al.lint_spec(s)

    def test_wide_ref_fanout_bounded(self):
        s = base3()
        s["components"]["schemas"] = {"L0": {"type": "string"}}
        for i in range(1, 25):
            s["components"]["schemas"]["L%d" % i] = {"properties": {
                "a": {"$ref": "#/components/schemas/L%d" % (i - 1)},
                "b": {"$ref": "#/components/schemas/L%d" % (i - 1)}}}
        s["paths"] = {"/x": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/L24"}}}}, "responses": {}}}}
        al.lint_spec(s)  # 2^24 paths without the budget; must return


class HostileInputTests(TmpMixin, unittest.TestCase):
    def test_not_a_spec(self):
        with self.assertRaises(al.InputError):
            al.lint_spec({"hello": "world"})

    def test_yaml_extension_clear_error(self):
        p = self.write("spec.yaml", "openapi: 3.0.0\n")
        rc, out, err = run_main([p])
        self.assertEqual(rc, 2)
        self.assertIn("YAML is not supported", err)
        self.assertIn("JSON", err)

    def test_yml_extension(self):
        p = self.write("spec.YML", "openapi: 3.0.0\n")
        self.assertEqual(run_main([p])[0], 2)

    def test_yaml_content_in_json_file(self):
        p = self.write("spec.json", "openapi: 3.0.0\ninfo: {}\n")
        rc, out, err = run_main([p])
        self.assertEqual(rc, 2)
        self.assertIn("YAML", err)

    def test_invalid_json(self):
        p = self.write("s.json", "{not json")
        self.assertEqual(run_main([p])[0], 2)

    def test_binary_file(self):
        p = self.write("s.json", b"\x00\x01\x02{}", mode="wb")
        self.assertEqual(run_main([p])[0], 2)

    def test_bad_utf8(self):
        p = self.write("s.json", b'{"openapi": "3.0.0", "x": "\xff\xfe"}', mode="wb")
        self.assertEqual(run_main([p])[0], 2)

    def test_deep_nesting(self):
        p = self.write("s.json", "{" + '"a":{' * 200000 + "}" * 200001)
        self.assertEqual(run_main([p])[0], 2)

    def test_size_cap(self):
        p = self.write("s.json", json.dumps(base3()))
        self.assertEqual(run_main([p, "--max-bytes", "10"])[0], 2)

    def test_symlink_refused(self):
        p = self.write("real.json", json.dumps(base3()))
        link = os.path.join(self.dir, "link.json")
        os.symlink(p, link)
        rc, out, err = run_main([link])
        self.assertEqual(rc, 2)
        self.assertIn("symlink", err)

    def test_directory_refused(self):
        self.assertEqual(run_main([self.dir])[0], 2)

    def test_missing_file(self):
        self.assertEqual(run_main([os.path.join(self.dir, "nope.json")])[0], 2)

    def test_control_chars_sanitized(self):
        s = base3(servers=[{"url": "http://a.example.com/\x1b[31mred\x07"}])
        p = self.write("s.json", json.dumps(s))
        rc, out, err = run_main([p])
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertIn("\\x1b", out)

    def test_control_chars_in_path_name(self):
        s = base3()
        s["paths"] = {"/a\x1b[2J": {"post": {"security": [], "responses": {}}}}
        p = self.write("s.json", json.dumps(s))
        rc, out, err = run_main([p])
        self.assertNotIn("\x1b", out)

    def test_wrong_types_everywhere(self):
        s = {"openapi": "3.0.0", "servers": "x", "components": [], "security": 5, "paths": {"/a": {
            "get": {"parameters": "x", "responses": [], "security": "no"},
            "post": {"requestBody": 5, "responses": {"200": 7}, "parameters": [1, None, {"name": 3}]}}}}
        al.lint_spec(s)

    def test_huge_string_values_truncated(self):
        s = base3(servers=[{"url": "http://" + "a" * 100000 + ".example.com"}])
        _, f = al.lint_spec(s)
        self.assertTrue(all(len(x["message"]) < 500 for x in f))


class CliTests(TmpMixin, unittest.TestCase):
    def good(self):
        s = base3()
        s["paths"] = {"/a": {"get": {"responses": {"200": {"description": "x", "headers": {"RateLimit-Limit": {}}},
                                                      "401": {"description": "n"}}}}}
        return self.write("good.json", json.dumps(s))

    def bad(self):
        s = base3(servers=[{"url": "http://api.example.com"}])
        return self.write("bad.json", json.dumps(s))

    def test_clean_exit_0(self):
        rc, out, err = run_main([self.good()])
        self.assertEqual(rc, 0, out)
        self.assertIn("no findings", out)

    def test_findings_exit_1(self):
        self.assertEqual(run_main([self.bad()])[0], 1)

    def test_info_only_is_clean_by_default(self):
        s = base3()
        s["paths"] = {"/a": {"get": {"responses": {"200": {"description": "x"}, "401": {"description": "n"}}}}}
        p = self.write("i.json", json.dumps(s))
        self.assertEqual(run_main([p])[0], 0)
        self.assertEqual(run_main([p, "--fail-on", "info"])[0], 1)

    def test_fail_on_high(self):
        self.assertEqual(run_main([self.bad(), "--fail-on", "high"])[0], 0)

    def test_min_severity_hides(self):
        rc, out, err = run_main([self.bad(), "--min-severity", "high", "--json"])
        data = json.loads(out)
        self.assertEqual(data["results"][0]["findings"], [])

    def test_json_output_shape(self):
        rc, out, err = run_main([self.bad(), "--json"])
        data = json.loads(out)
        self.assertEqual(data["tool"], "apispec-lint")
        r = data["results"][0]
        self.assertEqual(r["spec_version"], "openapi 3.0.3")
        self.assertEqual(r["findings"][0]["rule"], "APL001")
        self.assertIn("summary", r)

    def test_json_error_entry_exit_2(self):
        p = self.write("x.yaml", "a: b")
        rc, out, err = run_main([p, "--json"])
        self.assertEqual(rc, 2)
        self.assertIn("error", json.loads(out)["results"][0])

    def test_usage_error_exit_2(self):
        self.assertEqual(run_main([])[0], 2)

    def test_bad_max_bytes(self):
        self.assertEqual(run_main([self.good(), "--max-bytes", "0"])[0], 2)

    def test_multiple_files_error_dominates(self):
        rc, out, err = run_main([self.bad(), os.path.join(self.dir, "missing.json")])
        self.assertEqual(rc, 2)

    def test_read_only(self):
        p = self.bad()
        before = os.stat(p).st_mtime_ns
        run_main([p])
        self.assertEqual(os.stat(p).st_mtime_ns, before)
        self.assertEqual(sorted(os.listdir(self.dir)), ["bad.json"])

    def test_findings_sorted_high_first(self):
        s = base3(servers=[{"url": "http://api.example.com"}])
        s["paths"] = {"/a": {"post": {"security": [], "responses": {}}}}
        _, f = al.lint_spec(s)
        self.assertEqual(f[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
