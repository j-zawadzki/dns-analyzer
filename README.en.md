# dns-analyzer

*Wersja polska: [README.md](README.md)*

Checks the email security of company domains using public DNS records (SPF, DMARC, MTA-STS, CAA) and gives each domain a grade from **A** to **F**.

Anyone can send an email that pretends to come from `@yourcompany.com`. A few DNS records decide whether receiving servers will believe it. This tool checks those records for a list of domains and shows which companies are well protected against email spoofing (phishing) and which are not.

## Example output

Results for 189 popular domains (full report: [`przyklad/raport.md`](przyklad/raport.md)):

| Grade | Domains | Share |
|---|---:|---:|
| A | 51 | 27% |
| B | 83 | 44% |
| C | 21 | 11% |
| D | 24 | 13% |
| F | 9 | 5% |

Best: `facebook.com`, `feedly.com`, `microsoft.com` (100/100), `google.com` (93/100).

### Key findings

- **94%** of domains have no MTA-STS, so encryption of mail between servers is not enforced.
- **14 domains** receive email (they have MX records) but have no DMARC at all, which makes them easy to impersonate.
- Of the domains that use DMARC, **64%** use the strictest policy (`reject`), but **13%** use `none`, which only monitors and blocks nothing.
- **35%** end their SPF record with `~all` (soft fail) instead of the recommended `-all`.
- **Google Workspace** handles mail for 43% of domains with email, Microsoft 365 for 9%.

## How it works

The project runs in three steps. Each step saves a file that the next one reads.

```
domeny.txt ──► domain_parser.py ──► domeny_rozbite.csv
                                          │
                                          ▼
                                   dns_processor.py ──► dns_wyniki.json
                                                              │
                                          ┌───────────────────┤
                                          ▼                   ▼
                                      ocena.py           analiza.py ──► raport.md
                                  (grades A-F)          (full report)
```

1. **`domain_parser.py`** splits each domain into parts using the Public Suffix List, e.g. `support.microsoft.com` → base domain `microsoft.com`. Thanks to this, `bbc.co.uk` is handled correctly (base domain `bbc.co.uk`, not `co.uk`).
2. **`dns_processor.py`** queries DNS for every domain: A, MX, NS, SPF (TXT), DMARC (`_dmarc.`), MTA-STS (`_mta-sts.`) and CAA. It follows SPF `redirect=` and records every query that failed, so a network error is never mistaken for a missing record.
3. **`ocena.py`** calculates a security score (0–100) and a grade for each domain.
4. **`analiza.py`** builds a Markdown report: mail and DNS providers, services listed in SPF, DMARC policies, grade distribution, best and worst domains and the most common problems.

## Scoring

| Check | Points |
|---|---:|
| SPF exists (exactly one record) | 15 |
| SPF ends with `-all` (`~all` = 8) | 15 |
| DMARC exists | 10 |
| DMARC policy: `reject` 30, `quarantine` 20, `none` 0 | 30 |
| MTA-STS | 10 |
| CAA | 10 |
| At least 2 name servers (NS) | 10 |
| **Penalty:** DMARC applies to less than 100% of mail (`pct<100`) | −5 |

Grades: **A** ≥ 85, **B** ≥ 70, **C** ≥ 50, **D** ≥ 30, **F** < 30.

A domain with failed DNS queries gets **"brak danych"** (no data) instead of a grade, because we cannot tell whether a record is missing or just could not be fetched. Such domains are left out of the rankings.

## Installation

Requirements: **Python 3.9+** and internet access.

```bash
git clone https://github.com/j-zawadzki/dns-analyzer.git
cd dns-analyzer
pip install -r requirements.txt
```

Dependencies: [`dnspython`](https://www.dnspython.org/) (DNS queries) and [`tldextract`](https://github.com/john-kurkowski/tldextract) (Public Suffix List). Everything else is the Python standard library.

## Quick start

Run the steps in order:

```bash
python domain_parser.py    # domeny.txt         -> domeny_rozbite.csv
python dns_processor.py    # domeny_rozbite.csv -> dns_wyniki.json  (takes a few minutes)
python ocena.py            # grade summary in the console
python analiza.py          # dns_wyniki.json    -> raport.md
```

Open `raport.md` to see the results.

## Using your own list of domains

Create a text file with **one domain per line**:

```
# my companies (lines starting with # are ignored)
example.com
www.example.org
mail.example.net
```

- Empty lines and comments (`#`) are skipped.
- Upper case, a trailing dot and duplicates are handled automatically.
- Subdomains are fine: DNS records are checked for the base domain (`mail.example.net` → `example.net`).

Then pass the file to the first step:

```bash
python domain_parser.py my_domains.txt
python dns_processor.py
python analiza.py
```

## Options

| Command | What it does |
|---|---|
| `python domain_parser.py [input] [-o output.csv]` | Input file (default `domeny.txt`), output CSV (default `domeny_rozbite.csv`) |
| `python dns_processor.py [input.csv] [-o output.json]` | Input CSV (default `domeny_rozbite.csv`), output JSON (default `dns_wyniki.json`) |
| `python ocena.py [--wszystkie]` | Grade summary; `--wszystkie` also lists every domain with its grade and points |
| `python analiza.py [input.json] [-o report.md]` | Input JSON (default `dns_wyniki.json`), report file (default `raport.md`) |

### DNS servers

Queries go to the public resolvers **1.1.1.1** (Cloudflare) and **8.8.8.8** (Google), not to your router. Home routers often fail to return large TXT responses (big companies have long SPF records), which produced false "no SPF" results during development.

If your network blocks outside DNS servers (some school or company networks do), the failed queries are listed in the `bledy_dns` field and the domain gets "brak danych". You can change the servers at the top of `dns_processor.py`:

```python
resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
```

## Output data

Each domain in `dns_wyniki.json` has these fields:

| Field | Meaning |
|---|---|
| `full_dns`, `base_domain` | Checked address and its base domain |
| `strona_istnieje`, `hosting_ips`, `ip_dla` | Whether the website resolves (A record), its IP addresses and which name they belong to |
| `mx_servers` | Mail servers, sorted by priority |
| `ns_servers` | Name servers (who manages the domain's DNS) |
| `spf_services`, `spf_all`, `spf_count` | Services allowed to send mail (`include:`), SPF ending (`-all`, `~all`, ...) and number of SPF records |
| `dmarc_present`, `dmarc_policy`, `dmarc_sp`, `dmarc_pct` | DMARC record, policy, subdomain policy and percentage |
| `mta_sts`, `caa` | Whether MTA-STS and CAA records exist |
| `bledy_dns` | Queries that failed (empty list = complete result) |

## Project structure

```
dns-analyzer/
├── domain_parser.py    # step 1: split domains into parts
├── dns_processor.py    # step 2: DNS queries
├── ocena.py            # step 3a: security grades A-F
├── analiza.py          # step 3b: Markdown report
├── domeny.txt          # sample list of domains
├── requirements.txt
└── przyklad/           # example results (dns_wyniki.json, raport.md)
```

The code comments and the generated report are in Polish (without diacritics).
