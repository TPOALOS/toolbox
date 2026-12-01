# dmarc-report

**Read your DMARC aggregate reports without opening XML.** Mailbox providers send daily `rua` reports as XML, usually zipped or gzipped,
and nobody reads them. dmarc-report parses one or many of them, combines them, and tells you who sends mail as your domain, whether SPF and DKIM
align, what disposition was applied, and which sources fail: spoofing attempts, or a legitimate third-party sender you forgot to configure.
It works offline, parses defensively and never executes anything it reads.

```
$ dmarc-report google.xml other.xml.gz
Reports: 2 from Another Reporter, Example Mail Provider
Domains: example.com
Period:  2026-01-01 00:00 UTC to 2026-01-02 23:59 UTC
Messages: 1891   DMARC pass: 1500 (79.32%)   fail: 391
Aligned SPF: 79.32%   Aligned DKIM: 79.32%
Disposition: none=1840, quarantine=9, reject=42

Top sources by volume:
  source ip                                    msgs      spf     dkim     fail  disposition
  192.0.2.10                                   1500     1500     1500        0  none=1500
  198.51.100.25                                 340        0        0      340  none=340
  203.0.113.66                                   51        0        0       51  quarantine=9,reject=42

Failing sources (2):
  198.51.100.25  340 failing of 340  [misaligned-legit?]
      SPF and DKIM pass for another domain but is not aligned with the From domain: likely a third-party sender to fix
  203.0.113.66  51 failing of 51  [suspicious]
      no SPF or DKIM pass at all: spoofing, forwarding, or an unconfigured sender
# exit code 1

$ dmarc-report bomb.xml
dmarc-report: bomb.xml: DOCTYPE/ENTITY declarations are rejected (entity expansion risk)
# exit code 2
```

(The sample reports are synthetic: `example.com` and documentation-range IP addresses.) One file, standard library only (Python 3.9+).

## Usage

```
dmarc-report report.xml
dmarc-report *.xml *.gz *.zip          # several reports are combined
dmarc-report --top 25 reports/*.xml.gz
dmarc-report --json report.zip         # full machine-readable summary
```

Compression is detected from the content, not the file name. A zip may hold several XML reports.

## What it reports

- Reporting organisations, domains, date range across all reports
- Total messages, DMARC pass count and rate (a message passes when aligned SPF or aligned DKIM passes), aligned SPF and DKIM rates
- Disposition applied (`none`, `quarantine`, `reject`)
- Per source IP: message count, aligned SPF/DKIM passes, failures, dispositions, reporters, From domains
- Failing sources with a hint: `misaligned-legit?` when raw SPF or DKIM passes for some other domain (typical of a third-party service sending on your behalf), `suspicious` when nothing passes

## Safety

- DOCTYPE and ENTITY declarations are rejected before the XML parser runs, so entity expansion ("billion laughs") never starts
- File size cap 25 MB; decompressed XML cap 50 MB (gzip and zip members are read with a limit, not trusted sizes); at most 50 zip members; 500,000 records
- Zip member names are never used as paths; nothing is extracted to disk
- Text taken from reports is stripped of control characters before printing
- No network access, nothing written

## Exit codes

`0` no failing mail, `1` some mail failed DMARC, `2` usage or input error (no report could be read; with several files, unreadable ones are listed as errors and the rest are still summarised).

## Limits

- The verdict hint is a heuristic. A `suspicious` source may be a forwarder or mailing list; a `misaligned-legit?` one may still be abusive.
- It trusts what the reporting organisation wrote; reports can be wrong or forged, and the tool does not verify who sent them.
- `policy_override_reasons`, forensic (`ruf`) reports and TLS-RPT are not parsed.
- No reverse DNS or IP ownership lookups (that would need the network), so sources are shown as bare IP addresses.
- Records with invalid or negative counts are skipped and counted; invalid IP strings are kept with an `invalid:` label.
- Rejecting every DOCTYPE means a rare report that legitimately carries one is refused.

## Tests

```
python3 -m unittest -v
```

Synthetic data only. MIT licence.

---

**More tools by [TPOALOS](https://github.com/TPOALOS):** [nginxcheck](https://github.com/TPOALOS/toolbox/tree/main/web/nginxcheck) · [cookiecheck](https://github.com/TPOALOS/toolbox/tree/main/web/cookiecheck) · [mailauth-lint](https://github.com/TPOALOS/toolbox/tree/main/web/mailauth-lint) · [all tools](https://github.com/TPOALOS/toolbox)
