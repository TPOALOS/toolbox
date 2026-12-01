# apispec-lint

**Catch the security mistakes in an API description before the API ships.** An OpenAPI or Swagger file already says which servers are plain
`http://`, which operations need no login, where the API key travels and which request fields have no size limit. Nobody reads it with a
security eye. apispec-lint does, offline, and never calls the API it describes.

**JSON only.** Python has no standard-library YAML parser and this tool has no dependencies, so `.yaml`/`.yml` specs are not supported.
Given one, it stops with exit code 2 and tells you to convert it to JSON first.

Real output on a small synthetic spec (`--min-severity medium`; the full run also lists 8 low and 2 info findings):

```
$ apispec-lint api1.json --min-severity medium
api1.json (openapi 3.0.3)
  HIGH   APL004 securityScheme basic               HTTP Basic authentication is used while a server is plain http://; credentials are sent in clear text
  HIGH   APL007 securityScheme oa                  OAuth2 authorizationUrl is plain http://: http://auth.example.com/a
  HIGH   APL010 DELETE /users/{userId}             DELETE operation has no authentication (no effective 'security' requirement)
  MEDIUM APL001 servers[0]                         server uses cleartext http://api.example.com/v1; credentials and data travel unencrypted
  MEDIUM APL005 securityScheme key                 API key 'api_key' is sent in the query string; it ends up in logs, history and referrers
  MEDIUM APL006 securityScheme oa                  OAuth2 'implicit' flow is deprecated/insecure (use authorization code with PKCE or client credentials)
  MEDIUM APL016 GET /users/{userId}                query parameter 'token' carries sensitive data in the URL (logged, cached, in history)
  MEDIUM APL016 GET /users/{userId}                response 200 schema exposes sensitive-looking field 'password' (at #/components/schemas/User/properties/password)
  summary: 3 high, 5 medium, 0 low, 0 info
$ echo $?
1
$ apispec-lint spec.yaml
spec.yaml: ERROR YAML is not supported (no standard-library YAML parser). Convert the spec to JSON first, for example: python3 -c 'import sys,yaml,json; print(json.dumps(yaml.safe_load(sys.stdin)))' < spec.yaml > spec.json
```

One file, standard library only, Python 3.9+.

## Usage

```
apispec-lint FILE [FILE ...] [--json] [--fail-on SEV] [--min-severity SEV] [--max-bytes N]
```

- `FILE` is a JSON spec, or `-` for stdin. OpenAPI 3.x and Swagger 2.0 are recognized by their `openapi` / `swagger` field.
- `--json` prints machine-readable results (`tool`, `version`, and per file `spec_version`, `summary`, `findings` with `rule`, `name`, `severity`, `location`, `message`).
- `--fail-on` is the lowest severity that makes the exit code 1 (default `low`, so a file with only info findings counts as clean).
- `--min-severity` hides findings below a severity. `--max-bytes` caps the file size read (default 8 MiB).
- Read-only: it never writes or modifies anything. Symlinks, non-regular files, binary data and bad UTF-8 are refused with exit 2.

## Rules

| Rule | Severity | What |
|---|---|---|
| APL001 | medium (info for localhost) | server or Swagger scheme uses `http://` / `ws://` |
| APL002 | medium | no security schemes defined at all |
| APL003 | low | read operation with no effective `security` (only reported when schemes exist) |
| APL004 | high over http, else info | HTTP Basic authentication |
| APL005 | medium | API key sent in the query string |
| APL006 | medium | OAuth2 implicit or password flow |
| APL007 | high | OAuth2 authorization/token/refresh URL on plain http |
| APL009 | low | security requirement names an undefined scheme |
| APL010 | high | POST/PUT/PATCH/DELETE with no effective authentication (global security absent or overridden with `[]`, or optional via `{}`) |
| APL011 | low | protected operation declares neither a 401 nor a 403 (a `default` response suppresses it) |
| APL012 | info | path parameter that looks like an object id (`id`, `userId`, `uuid`...) and no 403 response or authorization wording |
| APL013 | low | request body array without `maxItems` |
| APL014 | low | request body string without `maxLength` (enum, const, uuid, date-time and similar formats are skipped) |
| APL015 | low | request body object with `additionalProperties: true` |
| APL016 | medium | sensitive-looking name (`password`, `token`, `secret`, `ssn`, `apiKey`, `cvv`...) in a GET query parameter or in a response schema (`writeOnly` fields are skipped) |
| APL017 | info | no response anywhere declares rate-limit headers or a 429 (reported once) |
| APL018 | low / info | `$ref` that does not resolve (low); external `$ref` that was not followed (info) |

`$ref` handling: local `#/...` references only, with JSON-pointer escapes, cycle protection and a work budget so a malicious spec with
exponential fan-out cannot hang the tool. External references (files, URLs) are reported and never opened.

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage or input error (including YAML, invalid JSON, oversized or hostile files).

## Limits

- **No YAML.** Convert first.
- It reads what the spec declares, not what the server does. A spec can omit `security` while the gateway enforces auth, or declare it while the code does not.
- APL012 is only a hint: it cannot know whether object-level authorization exists. Name matching for sensitive fields is heuristic and will miss unusual names and flag harmless ones.
- Request-body size checks cover declared schemas only (not query parameters, headers or `format: binary` uploads), and `oneOf`/`anyOf` branches are all treated as reachable.
- Swagger 2.0 and OpenAPI 3.0/3.1 are handled by the same simple walkers; 3.1-only constructs (`webhooks`, `$defs`, `type` arrays beyond basic cases, `$ref` siblings) are covered only partially.
- External `$ref`s are not followed, so findings inside referenced files are missed.
- Does not check CORS, TLS configuration of the real servers, or anything about the running API.
- Tested with synthetic specs only.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [zonelint](https://github.com/TPOALOS/toolbox/tree/main/cloud/zonelint) · [planguard](https://github.com/TPOALOS/toolbox/tree/main/cloud/planguard) · [iamlint](https://github.com/TPOALOS/toolbox/tree/main/cloud/iamlint) · [all tools](https://github.com/TPOALOS/toolbox)
