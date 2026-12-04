# toolbox

[![tests](https://github.com/TPOALOS/toolbox/actions/workflows/tests.yml/badge.svg)](https://github.com/TPOALOS/toolbox/actions/workflows/tests.yml)

Small command-line tools in plain Python. No dependencies. One folder each, with its own README and tests.

```bash
pip install "git+https://github.com/TPOALOS/toolbox#subdirectory=security/jwtlint"
```

Swap in any folder below. `ctfhost`, `pcaplens`, `portlens` and the early experiments have no installer: run them from a clone.

**Bigger tools**\
[ctfhost](apps/ctfhost) · [pcaplens](apps/pcaplens) · [pocketledger](apps/pocketledger) · [portlens](apps/portlens)

**AI assistants and agents**\
[cmdguard](ai/cmdguard) · [ctxpack](ai/ctxpack) · [injectscan](ai/injectscan) · [jsonsalvage](ai/jsonsalvage) · [llmredact](ai/llmredact) · [mcpaudit](ai/mcpaudit) · [quotecheck](ai/quotecheck) · [tokcount](ai/tokcount)

**Things that quietly break**\
[backupcheck](ops/backupcheck) · [certwatch](ops/certwatch) · [cronnext](ops/cronnext) · [diskwatch](ops/diskwatch) · [dupefind](ops/dupefind) · [expirywatch](ops/expirywatch) · [jobwatch](ops/jobwatch)

**Privacy and leaks**\
[envdrift](privacy/envdrift) · [exifstrip](privacy/exifstrip) · [githook-guard](privacy/githook-guard) · [gitidentity-audit](privacy/gitidentity-audit) · [logscrub](privacy/logscrub) · [pwhash-audit](privacy/pwhash-audit) · [pwlint](privacy/pwlint) · [pwned-local](privacy/pwned-local) · [secretscan](privacy/secretscan) · [shellhist-scrub](privacy/shellhist-scrub)

**Security checks**\
[authlog-summary](security/authlog-summary) · [elfcheck](security/elfcheck) · [fimcheck](security/fimcheck) · [headercheck](security/headercheck) · [iocgrep](security/iocgrep) · [jwtlint](security/jwtlint) · [listenwatch](security/listenwatch) · [mailtriage](security/mailtriage) · [pathaudit](security/pathaudit) · [permaudit](security/permaudit) · [sshcfg-audit](security/sshcfg-audit) · [sshkey-audit](security/sshkey-audit) · [sudoers-audit](security/sudoers-audit) · [symlinkcheck](security/symlinkcheck) · [systemd-audit](security/systemd-audit) · [urlcheck](security/urlcheck)

**Cloud, APIs and DNS**\
[apispec-lint](cloud/apispec-lint) · [iamlint](cloud/iamlint) · [planguard](cloud/planguard) · [zonelint](cloud/zonelint)

**Web servers and e-mail**\
[cookiecheck](web/cookiecheck) · [dmarc-report](web/dmarc-report) · [mailauth-lint](web/mailauth-lint) · [nginxcheck](web/nginxcheck)

**Untrusted files**\
[csvguard](files/csvguard) · [trojansrc](files/trojansrc) · [zipcheck](files/zipcheck)

**Developer hygiene**\
[dockerfile-audit](dev/dockerfile-audit) · [gha-audit](dev/gha-audit) · [npmscan](dev/npmscan) · [repolint](dev/repolint) · [reqpin](dev/reqpin) · [signcheck](dev/signcheck)

**Physics and lab work**\
[errprop](physics/errprop) · [fitlab](physics/fitlab) · [unitcalc](physics/unitcalc)

**Finance**\
[costmap](finance/costmap) · [ohlcvlint](finance/ohlcvlint) · [ruinsim](finance/ruinsim) · [slipcheck](finance/slipcheck) · [strategy-graveyard](finance/strategy-graveyard) · [walkforward](finance/walkforward)

**Early experiments**\
[hashguard](archive/hashguard) · [mini-tools](archive/mini-tools)

What each tool does: [tpoalos.github.io](https://tpoalos.github.io)
