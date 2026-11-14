# Changelog

## 1.0.0

First release.

- Lints OpenAPI 3.x and Swagger 2.0 specs in JSON for transport, authentication, authorization-hint, input-bound and data-exposure problems
- Local `$ref` resolution with cycle protection; external references are reported, never followed
- YAML is not supported (no standard-library parser): clear error with a conversion hint
- Text and `--json` output; exit codes 0 clean, 1 findings, 2 usage or input error
