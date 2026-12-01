# Changelog

## 1.0.0

First release.

- Lists listening TCP/UDP sockets via ss or lsof and classifies them local / all interfaces / specific address
- Flags risky services (Redis, databases, Docker API, ...) open to the network
- `--allow`, `--baseline` / `--write-baseline`, `--tcp-only`, `--json`
