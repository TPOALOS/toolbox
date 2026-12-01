# Changelog

## 1.1.2

- Secrets under quoted keys, as in JSON and YAML (`"password": "..."`), are now found; before, only unquoted keys matched.
- New rules: Azure storage account keys (`AccountKey=`, `SharedAccessKey=`) and `Authorization: Bearer` tokens.
- Fix: a path that does not exist (a typo, or a folder that was moved) was reported as "0 finding(s)" with exit code 0, so a CI job could pass without scanning anything. It is now an error (exit code 2).

## 1.1.1

- Redaction placeholders such as `[SECRET_1]` or `[REDACTED:SECRET]` (as produced by logscrub) are no longer reported

## 1.1.0

- New detectors: GitLab, npm, PyPI, SendGrid, Anthropic and OpenAI-style keys, Slack and Discord webhooks, JWTs,
  credentials in URLs
- `--baseline` / `--write-baseline` to adopt on existing projects (fingerprints contain no secrets)
- `--exclude GLOB` (repeatable)
- Findings in JSON now carry a `fingerprint`
- Installable (`pip install`, `secretscan` command), CI on Linux and macOS, Python 3.9 to 3.13

## 1.0.0

Initial release.
