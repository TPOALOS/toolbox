# llmredact

**Take personal data and secrets out of a text before you paste it into an AI chat, and put them back into the answer.**

Logs, e-mails and customer tickets are full of things that should not leave your machine. llmredact swaps each one for a
placeholder such as `[EMAIL_1]`. The same value always gets the same placeholder, so the model can still tell that two mentions
are one person. Keep the placeholders in a map file, and `restore` puts the real values back into the model's answer.

Nothing is sent anywhere. One file, standard library only.

```
$ llmredact redact ticket.txt --map ticket.map
Ayşe Kaya, TC [ID_1], IBAN [IBAN_1]
mail [EMAIL_1], tel [PHONE_1]
API_KEY=[SECRET_1]
server [IP_1], order 2026-12-03 #48213
llmredact: took out 1 email, 1 iban, 1 id, 1 ip, 1 phone, 1 secret
```

## Install and use

```bash
pip install git+https://github.com/TPOALOS/toolbox#subdirectory=ai/llmredact          # or copy llmredact.py
llmredact redact ticket.txt --map ticket.map > safe.txt      # paste safe.txt into the chat
pbpaste | llmredact restore --map ticket.map                 # the answer, with the real values back
llmredact check notes.md                                     # exit 1 when something would be taken out
llmredact redact --only email,phone log.txt
```

## What it finds

| Kind | |
|---|---|
| `EMAIL` | e-mail addresses |
| `PHONE` | phone numbers with a country or a trunk prefix, or written in groups |
| `ID` | Turkish identity numbers, only when both check digits are right |
| `IBAN` | IBANs, only when the check sum is right |
| `CARD` | card numbers, only when the Luhn check is right |
| `IP` | IPv4 and IPv6 addresses, but not 127.0.0.1 |
| `SECRET` | API keys of well-known services, `password = ...`, `token: ...` and the password in `scheme://user:password@host` |
| `JWT`, `KEY` | JSON web tokens and private key blocks |

Dates, versions, prices and order numbers stay.

## What it does not do

It does **not** find names, street addresses, or anything that is said in plain words ("my neighbour, the doctor on the
third floor"). Read the text before you send it. The map file holds the values that were taken out: it is created readable by you
only; delete it when you no longer need it.

Exit codes: 0 done, 1 `check` found something, 2 usage error.

MIT licensed.
