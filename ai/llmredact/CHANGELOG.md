# Changelog

## 1.0.0

First release.

- `redact`, `restore` and `check` for e-mail addresses, phone numbers, Turkish ID numbers, IBANs, card numbers, IP addresses,
  URLs with a password, private keys, JWTs, API keys and `password = ...` lines
- Checked numbers (ID, IBAN, card) are only taken when their check digits are right, so ordinary numbers stay
- One value keeps one placeholder; the map file is readable by its owner only
