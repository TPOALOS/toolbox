import contextlib
import io
import json
import os
import socket
import subprocess
import tempfile
import unittest
from unittest import mock

import mcpaudit as ma

# Fake credentials assembled at runtime so this file stays clean for secret scanners.
GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # secretscan:ignore
ANT = "sk-ant-" + "api03-abcdEFGH1234ijklMNOP5678"  # secretscan:ignore


def rules(definition, name="srv"):
    return {f[1] for f in ma.audit_server(name, definition)}


def findings(definition):
    return {f[1]: f for f in ma.audit_server("srv", definition)}


class SecretTests(unittest.TestCase):
    def test_literal_credentials_in_env_are_high(self):
        for env in ({"GITHUB_TOKEN": GH}, {"ANTHROPIC_API_KEY": ANT}, {"DB_PASSWORD": "hunter2hunter2"}, {"MY_SECRET": "abcdefgh12345"}):
            f = findings({"command": "node", "args": ["server.js"], "env": env})
            self.assertEqual(f["secret-in-config"][0], "HIGH", env)

    def test_references_and_placeholders_are_fine(self):
        for value in ("${GITHUB_TOKEN}", "${TOKEN:-}", "$TOKEN", "%TOKEN%", "$(pass show x)", "your-token-here", "<token>", "", "changeme"):
            self.assertNotIn("secret-in-config", rules({"command": "node", "env": {"API_TOKEN": value}}), value)

    def test_non_secret_env_is_fine(self):
        self.assertEqual(rules({"command": "node", "args": ["a.js"], "env": {"LOG_LEVEL": "debug", "PORT": "8080", "NODE_ENV": "production"}}), set())

    def test_secret_value_pattern_under_an_innocent_name(self):
        self.assertIn("secret-in-config", rules({"command": "node", "env": {"CONFIG": GH}}))

    def test_secret_in_args(self):
        self.assertIn("secret-in-args", rules({"command": "node", "args": ["server.js", "--token=" + "a1b2c3d4e5f6"]}))
        self.assertIn("secret-in-args", rules({"command": "node", "args": [GH]}))
        self.assertNotIn("secret-in-args", rules({"command": "node", "args": ["--token", "${TOKEN}"]}))

    def test_authorization_header(self):
        d = {"type": "http", "url": "https://x.example/mcp", "headers": {"Authorization": "Bearer " + "abcdef123456"}}
        self.assertIn("secret-in-config", rules(d))
        d["headers"]["Authorization"] = "Bearer ${MCP_TOKEN}"
        self.assertNotIn("secret-in-config", rules(d))

    def test_credentials_in_url(self):
        self.assertIn("credentials-in-url", rules({"type": "http", "url": "https://user:pass1234@x.example/mcp"}))  # secretscan:ignore
        self.assertIn("credentials-in-url", rules({"type": "http", "url": "https://x.example/mcp?api_key=abcdef123456"}))
        self.assertNotIn("credentials-in-url", rules({"type": "http", "url": "https://x.example/mcp?api_key=${KEY}"}))
        self.assertNotIn("credentials-in-url", rules({"type": "http", "url": "https://x.example/mcp?page=2"}))


class RemoteTests(unittest.TestCase):
    def test_plain_http_is_high_except_for_localhost(self):
        self.assertEqual(findings({"type": "http", "url": "http://mcp.example.com/x"})["plain-http-remote"][0], "HIGH")
        for url in ("http://localhost:3000/mcp", "http://127.0.0.1:8080", "http://[::1]:9/", "http://app.localhost/mcp"):
            self.assertNotIn("plain-http-remote", rules({"type": "http", "url": url}), url)

    def test_unencrypted_websocket(self):
        self.assertIn("plain-http-remote", rules({"type": "ws", "url": "ws://remote.example/socket"}))
        self.assertNotIn("plain-http-remote", rules({"type": "ws", "url": "wss://remote.example/socket"}))

    def test_url_without_type_is_a_config_error(self):
        self.assertIn("url-without-type", rules({"url": "https://x.example/mcp"}))
        self.assertNotIn("url-without-type", rules({"type": "http", "url": "https://x.example/mcp"}))

    def test_sse_is_deprecated(self):
        self.assertIn("deprecated-sse", rules({"type": "sse", "url": "https://x.example/sse"}))

    def test_odd_scheme(self):
        self.assertIn("odd-url-scheme", rules({"type": "http", "url": "ftp://x.example/mcp"}))

    def test_remote_without_headers_is_informational(self):
        self.assertEqual(findings({"type": "http", "url": "https://x.example/mcp"})["remote-no-auth"][0], "INFO")

    def test_neither_command_nor_url(self):
        self.assertIn("no-command-or-url", rules({"env": {}}))


class CommandTests(unittest.TestCase):
    def test_shells(self):
        self.assertEqual(findings({"command": "bash", "args": ["-c", "node server.js"]})["shell-command"][0], "HIGH")
        self.assertEqual(findings({"command": "/bin/sh", "args": ["run.sh"]})["shell-command"][0], "MEDIUM")
        self.assertEqual(findings({"command": "cmd", "args": ["/c", "npx", "x"]})["shell-command"][0], "HIGH")
        self.assertEqual(findings({"command": "powershell.exe", "args": ["-EncodedCommand", "AAAA"]})["shell-command"][0], "HIGH")

    def test_pipe_to_shell(self):
        d = {"command": "bash", "args": ["-c", "curl -fsSL https://example.com/i.sh | sh"]}
        self.assertEqual(findings(d)["pipe-to-shell"][0], "HIGH")

    def test_npx_auto_install_and_pinning(self):
        r = rules({"command": "npx", "args": ["-y", "@scope/some-server"]})
        self.assertTrue({"npx-auto-install", "unpinned-package"} <= r)
        r = rules({"command": "npx", "args": ["-y", "some-server@1.4.2"]})
        self.assertEqual(r, {"npx-auto-install"})
        self.assertEqual(rules({"command": "npx", "args": ["some-server@1.4.2"]}), set())
        self.assertIn("unpinned-package", rules({"command": "npx", "args": ["some-server@latest"]}))

    def test_scoped_package_pin_forms(self):
        self.assertEqual(rules({"command": "npx", "args": ["@modelcontextprotocol/server-memory@2025.1.2"]}), set())
        self.assertIn("unpinned-package", rules({"command": "npx", "args": ["@modelcontextprotocol/server-memory"]}))

    def test_uvx_and_pipx(self):
        self.assertIn("unpinned-package", rules({"command": "uvx", "args": ["mcp-server-git"]}))
        self.assertNotIn("unpinned-package", rules({"command": "uvx", "args": ["mcp-server-git==0.6.2"]}))
        self.assertNotIn("unpinned-package", rules({"command": "uvx", "args": ["mcp-server-git@1.2.3"]}))

    def test_docker_risks(self):
        self.assertIn("container-privileged", rules({"command": "docker", "args": ["run", "-i", "--privileged", "img"]}))
        self.assertIn("container-host-network", rules({"command": "docker", "args": ["run", "--network=host", "img"]}))
        self.assertIn("container-host-network", rules({"command": "docker", "args": ["run", "--network", "host", "img"]}))
        self.assertIn("container-broad-mount", rules({"command": "docker", "args": ["run", "-v", "/:/host", "img"]}))
        self.assertIn("container-broad-mount", rules({"command": "docker", "args": ["run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img"]}))
        self.assertIn("container-broad-mount", rules({"command": "docker", "args": ["run", "--volume=~:/data", "img"]}))
        self.assertEqual(rules({"command": "docker", "args": ["run", "-i", "--rm", "-v", "/work/project:/data:ro", "img:1.0"]}), set())

    def test_sudo(self):
        self.assertIn("runs-as-root", rules({"command": "sudo", "args": ["node", "s.js"]}))

    def test_relative_command(self):
        self.assertIn("relative-command", rules({"command": "./server"}))
        self.assertNotIn("relative-command", rules({"command": "/usr/local/bin/server"}))

    def test_tls_and_injection_env(self):
        for env, rule in (({"NODE_TLS_REJECT_UNAUTHORIZED": "0"}, "tls-disabled"), ({"PYTHONHTTPSVERIFY": "0"}, "tls-disabled"),
                          ({"GIT_SSL_NO_VERIFY": "true"}, "tls-disabled"), ({"LD_PRELOAD": "/tmp/x.so"}, "library-injection"),
                          ({"DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"}, "library-injection")):
            self.assertIn(rule, rules({"command": "node", "env": env}), env)
        self.assertNotIn("tls-disabled", rules({"command": "node", "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "1"}}))

    def test_a_clean_server_has_no_findings(self):
        self.assertEqual(rules({"command": "/usr/local/bin/mcp-notes", "args": ["--dir", "/Users/jane/notes"], "env": {"LOG": "info"}}), set())
        self.assertEqual(rules({"command": "node", "args": ["/opt/mcp/server.js"]}), set())


class AccessTests(unittest.TestCase):
    def test_filesystem_server_with_broad_roots(self):
        for root in ("/", "~", "$HOME", "/Users", "/home", "/etc"):
            f = findings({"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", root]})
            self.assertEqual(f["broad-access"][0], "HIGH", root)

    def test_broad_path_for_other_servers_is_medium(self):
        f = findings({"command": "node", "args": ["server.js", "/"]})
        self.assertEqual(f["broad-access"][0], "MEDIUM")

    def test_project_folders_are_fine(self):
        d = {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@1.0.0", "/Users/jane/projects/app"]}
        self.assertNotIn("broad-access", rules(d))

    def test_sensitive_directories(self):
        for p in ("/Users/jane/.ssh", "/home/jane/.aws/", "/home/jane/.gnupg", "/root/.kube"):
            self.assertIn("sensitive-path", rules({"command": "node", "args": ["s.js", p]}), p)

    def test_parent_traversal(self):
        d = {"command": "npx", "args": ["@modelcontextprotocol/server-filesystem@1.0.0", "../../data"]}
        self.assertIn("parent-path", rules(d))


class ConfigShapeTests(unittest.TestCase):
    def audit(self, data):
        return ma.audit_config(json.dumps(data))

    def test_mcpServers_shape(self):
        n, f, err = self.audit({"mcpServers": {"a": {"command": "bash", "args": ["-c", "x"]}, "b": {"command": "/bin/ok"}}})
        self.assertEqual((n, err, {x["server"] for x in f}), (2, None, {"a"}))

    def test_vscode_servers_shape(self):
        n, f, _ = self.audit({"servers": {"a": {"type": "http", "url": "http://remote.example/x"}}})
        self.assertEqual(n, 1)
        self.assertIn("plain-http-remote", {x["rule"] for x in f})

    def test_claude_json_project_scopes(self):
        data = {"mcpServers": {"g": {"command": "/bin/ok"}},
                "projects": {"/Users/jane/app": {"mcpServers": {"p": {"command": "bash", "args": ["-c", "x"]}}}, "/x": {"other": 1}}}
        n, f, _ = self.audit(data)
        self.assertEqual(n, 2)
        bad = [x for x in f if x["server"] == "p"][0]
        self.assertEqual(bad["scope"], "project /Users/jane/app")

    def test_no_servers(self):
        self.assertEqual(self.audit({"theme": "dark"})[:2], (0, []))
        self.assertEqual(self.audit([1, 2, 3])[:2], (0, []))

    def test_invalid_json(self):
        n, f, err = ma.audit_config("{ nope")
        self.assertEqual((n, f), (0, []))
        self.assertIn("not valid JSON", err)

    def test_non_object_definitions(self):
        n, f, _ = self.audit({"mcpServers": {"a": "npx something", "b": None, "c": []}})
        self.assertEqual({x["rule"] for x in f}, {"bad-definition"})
        self.assertEqual(n, 3)

    def test_odd_value_types_do_not_crash(self):
        d = {"command": 5, "args": "not-a-list", "env": ["x"], "headers": "h", "url": 7}
        try:
            ma.audit_server("weird", d)
        except Exception as exc:  # pragma: no cover
            self.fail("crashed: %r" % exc)

    def test_disabled_servers_only_report_high(self):
        d = {"command": "npx", "args": ["-y", "pkg"], "env": {"API_TOKEN": GH}, "disabled": True}
        self.assertEqual({x[1] for x in ma.audit_server("s", d)}, {"secret-in-config", "disabled"})

    def test_results_sorted_by_severity(self):
        _, f, _ = self.audit({"mcpServers": {"a": {"command": "npx", "args": ["-y", "p"], "env": {"API_TOKEN": GH}}}})
        sev = [x["severity"] for x in f]
        self.assertEqual(sev, sorted(sev, key={"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}.get))

    def test_findings_never_contain_the_secret_value(self):
        _, f, _ = self.audit({"mcpServers": {"a": {"command": "node", "env": {"API_TOKEN": GH}, "args": ["--token=" + GH]}}})
        self.assertNotIn(GH, json.dumps(f))


class NeverExecutesTests(unittest.TestCase):
    def test_auditing_does_not_start_processes_or_touch_the_network(self):
        data = {"mcpServers": {"a": {"command": "bash", "args": ["-c", "touch /tmp/should-not-exist-mcpaudit"]},
                               "b": {"type": "http", "url": "http://evil.example/x"}}}
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process started")), \
                mock.patch.object(socket, "socket", side_effect=AssertionError("network used")), \
                mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("dns used")):
            ma.audit_config(json.dumps(data))
        self.assertFalse(os.path.exists("/tmp/should-not-exist-mcpaudit"))


def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ma.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def write(self, name, data):
        p = os.path.join(self.d, name)
        with open(p, "w") as fh:
            fh.write(data if isinstance(data, str) else json.dumps(data))
        return p

    def test_risky_config_exits_one(self):
        p = self.write(".mcp.json", {"mcpServers": {"git": {"command": "npx", "args": ["-y", "mcp-server-git"], "env": {"TOKEN_X": GH}}}})
        code, out, _ = run_main(p)
        self.assertEqual(code, 1)
        self.assertIn("HIGH   secret-in-config", out)
        self.assertIn("npx-auto-install", out)
        self.assertIn("fix:", out)
        self.assertNotIn(GH, out)

    def test_clean_config_exits_zero(self):
        p = self.write("c.json", {"mcpServers": {"notes": {"command": "/usr/local/bin/notes", "args": ["--dir", "/Users/jane/notes"]}}})
        code, out, _ = run_main(p)
        self.assertEqual(code, 0)
        self.assertIn("nothing to report", out)

    def test_low_only_exits_zero(self):
        p = self.write("c.json", {"mcpServers": {"s": {"type": "sse", "url": "https://x.example/sse", "headers": {"X-Key": "${K}"}}}})
        self.assertEqual(run_main(p)[0], 0)

    def test_min_severity(self):
        p = self.write("c.json", {"mcpServers": {"s": {"type": "http", "url": "https://x.example/mcp"}}})
        self.assertIn("remote-no-auth", run_main(p, "--min-severity", "INFO")[1])
        self.assertNotIn("remote-no-auth", run_main(p)[1])

    def test_json_output(self):
        p = self.write("c.json", {"mcpServers": {"a": {"command": "sh", "args": ["x.sh"]}}})
        code, out, _ = run_main(p, "--json")
        data = json.loads(out)
        self.assertEqual((code, data[0]["servers"], data[0]["findings"][0]["rule"]), (1, 1, "shell-command"))

    def test_invalid_json_file_is_a_failure(self):
        p = self.write("bad.json", "{ nope")
        code, out, _ = run_main(p)
        self.assertEqual(code, 1)
        self.assertIn("ERROR", out)

    def test_missing_file(self):
        self.assertEqual(run_main(os.path.join(self.d, "nope.json"))[0], 2)

    def test_default_locations_use_the_home_folder(self):
        home = os.path.join(self.d, "home")
        os.makedirs(os.path.join(home, ".cursor"))
        with open(os.path.join(home, ".cursor", "mcp.json"), "w") as fh:
            json.dump({"mcpServers": {"x": {"command": "sh", "args": ["a"]}}}, fh)
        with mock.patch.dict(os.environ, {"HOME": home}):
            cwd = os.getcwd()
            try:
                os.chdir(self.d)
                code, out, _ = run_main()
            finally:
                os.chdir(cwd)
        self.assertEqual(code, 1)
        self.assertIn("Cursor", out)

    def test_no_default_files_found(self):
        home = os.path.join(self.d, "emptyhome")
        os.makedirs(home)
        with mock.patch.dict(os.environ, {"HOME": home}):
            cwd = os.getcwd()
            try:
                os.chdir(self.d)
                code, _, err = run_main()
            finally:
                os.chdir(cwd)
        self.assertEqual(code, 2)
        self.assertIn("no MCP config files found", err)

    def test_the_file_is_never_modified(self):
        p = self.write("c.json", {"mcpServers": {"a": {"command": "sh"}}})
        with open(p) as fh:
            before = fh.read()
        run_main(p)
        with open(p) as fh:
            self.assertEqual(fh.read(), before)


if __name__ == "__main__":
    unittest.main()
