# dns-analyzer

*English version: [README.en.md](README.en.md)*

Sprawdza bezpieczeństwo poczty firmowych domen na podstawie publicznych rekordów DNS (SPF, DMARC, MTA-STS, CAA) i wystawia każdej domenie ocenę od **A** do **F**.

Każdy może wysłać maila, który udaje, że pochodzi z adresu `@twojafirma.pl`. O tym, czy serwer odbiorcy w to uwierzy, decyduje kilka rekordów DNS. To narzędzie sprawdza te rekordy dla listy domen i pokazuje, które firmy są dobrze chronione przed podszywaniem się w mailach (phishingiem), a które nie.

## Przykładowy wynik

Wyniki dla 189 popularnych domen (pełny raport: [`przyklad/raport.md`](przyklad/raport.md)):

| Ocena | Domen | Udział |
|---|---:|---:|
| A | 51 | 27% |
| B | 83 | 44% |
| C | 21 | 11% |
| D | 24 | 13% |
| F | 9 | 5% |

Najlepsze: `facebook.com`, `feedly.com`, `microsoft.com` (100/100), `google.com` (93/100).

### Najważniejsze wnioski

- **94%** domen nie ma MTA-STS, więc szyfrowanie poczty między serwerami nie jest wymuszone.
- **14 domen** odbiera pocztę (mają rekordy MX), ale w ogóle nie ma DMARC, przez co łatwo się pod nie podszyć.
- Spośród domen z DMARC **64%** stosuje najostrzejszą politykę (`reject`), ale **13%** ma `none`, która tylko monitoruje i niczego nie blokuje.
- **35%** kończy rekord SPF na `~all` (łagodne odrzucenie) zamiast zalecanego `-all`.
- **Google Workspace** obsługuje pocztę 43% domen z pocztą, Microsoft 365 – 9%.

## Jak to działa

Projekt działa w trzech krokach. Każdy krok zapisuje plik, który czyta następny.

```
domeny.txt ──► domain_parser.py ──► domeny_rozbite.csv
                                          │
                                          ▼
                                   dns_processor.py ──► dns_wyniki.json
                                                              │
                                          ┌───────────────────┤
                                          ▼                   ▼
                                      ocena.py           analiza.py ──► raport.md
                                   (oceny A-F)          (pełny raport)
```

1. **`domain_parser.py`** rozbija każdą domenę na części przy pomocy Public Suffix List (publicznej listy końcówek domen), np. `support.microsoft.com` → domena bazowa `microsoft.com`. Dzięki temu `bbc.co.uk` jest rozpoznana poprawnie (domena bazowa `bbc.co.uk`, a nie `co.uk`).
2. **`dns_processor.py`** wysyła zapytania DNS dla każdej domeny: A, MX, NS, SPF (TXT), DMARC (`_dmarc.`), MTA-STS (`_mta-sts.`) i CAA. Podąża za `redirect=` w SPF i zapisuje każde nieudane zapytanie, żeby błąd sieci nigdy nie został uznany za brak rekordu.
3. **`ocena.py`** liczy punkty bezpieczeństwa (0–100) i ocenę dla każdej domeny.
4. **`analiza.py`** tworzy raport w Markdown: dostawcy poczty i DNS, usługi w SPF, polityki DMARC, rozkład ocen, najlepsze i najgorsze domeny oraz najczęstsze problemy.

## Punktacja

| Co jest sprawdzane | Punkty |
|---|---:|
| SPF istnieje (dokładnie jeden rekord) | 15 |
| SPF kończy się na `-all` (`~all` = 8) | 15 |
| DMARC istnieje | 10 |
| Polityka DMARC: `reject` 30, `quarantine` 20, `none` 0 | 30 |
| MTA-STS | 10 |
| CAA | 10 |
| Co najmniej 2 serwery nazw (NS) | 10 |
| **Kara:** DMARC obejmuje mniej niż 100% poczty (`pct<100`) | −5 |

Oceny: **A** ≥ 85, **B** ≥ 70, **C** ≥ 50, **D** ≥ 30, **F** < 30.

Co oznaczają rekordy:
- **SPF** – lista serwerów, które mogą wysyłać maile w imieniu domeny.
- **DMARC** – mówi odbiorcy, co zrobić z mailem, który nie przeszedł weryfikacji (odrzucić, wrzucić do spamu albo tylko zgłosić).
- **MTA-STS** – wymusza szyfrowane połączenia między serwerami poczty.
- **CAA** – określa, które firmy mogą wystawiać certyfikaty SSL dla domeny.

Domena, dla której część zapytań DNS się nie udała, dostaje **„brak danych”** zamiast oceny, bo nie wiadomo, czy rekordu nie ma, czy tylko nie udało się go pobrać. Takie domeny są pomijane w rankingach.

## Instalacja

Wymagania: **Python 3.9+** i dostęp do internetu.

```bash
git clone https://github.com/j-zawadzki/dns-analyzer.git
cd dns-analyzer
pip install -r requirements.txt
```

Zależności: [`dnspython`](https://www.dnspython.org/) (zapytania DNS) i [`tldextract`](https://github.com/john-kurkowski/tldextract) (Public Suffix List). Cała reszta to biblioteka standardowa Pythona.

## Szybki start

Uruchom kroki po kolei:

```bash
python domain_parser.py    # domeny.txt         -> domeny_rozbite.csv
python dns_processor.py    # domeny_rozbite.csv -> dns_wyniki.json  (trwa kilka minut)
python ocena.py            # podsumowanie ocen w konsoli
python analiza.py          # dns_wyniki.json    -> raport.md
```

Wyniki znajdziesz w pliku `raport.md`.

## Własna lista domen

Utwórz plik tekstowy z **jedną domeną w każdej linii**:

```
# moje firmy (linie zaczynające się od # są pomijane)
example.com
www.example.org
mail.example.net
```

- Puste linie i komentarze (`#`) są pomijane.
- Wielkie litery, kropka na końcu i duplikaty są obsługiwane automatycznie.
- Subdomeny są w porządku: rekordy poczty są sprawdzane dla domeny bazowej (`mail.example.net` → `example.net`).

Następnie podaj plik w pierwszym kroku:

```bash
python domain_parser.py moje_domeny.txt
python dns_processor.py
python analiza.py
```

## Opcje

| Polecenie | Co robi |
|---|---|
| `python domain_parser.py [wejście] [-o wyjście.csv]` | Plik wejściowy (domyślnie `domeny.txt`), plik CSV (domyślnie `domeny_rozbite.csv`) |
| `python dns_processor.py [wejście.csv] [-o wyjście.json]` | Plik CSV (domyślnie `domeny_rozbite.csv`), plik JSON (domyślnie `dns_wyniki.json`) |
| `python ocena.py [--wszystkie]` | Podsumowanie ocen; `--wszystkie` wypisuje też każdą domenę z oceną i punktami |
| `python analiza.py [wejście.json] [-o raport.md]` | Plik JSON (domyślnie `dns_wyniki.json`), plik raportu (domyślnie `raport.md`) |

### Serwery DNS

Zapytania trafiają do publicznych serwerów DNS **1.1.1.1** (Cloudflare) i **8.8.8.8** (Google), a nie do routera. Domowe routery często nie zwracają dużych odpowiedzi TXT (duże firmy mają długie rekordy SPF), co w trakcie pracy nad projektem dawało fałszywe wyniki „brak SPF”.

Jeśli twoja sieć blokuje zewnętrzne serwery DNS (niektóre sieci szkolne i firmowe tak robią), nieudane zapytania trafią do pola `bledy_dns`, a domena dostanie „brak danych”. Serwery możesz zmienić na początku pliku `dns_processor.py`:

```python
resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
```

## Dane wyjściowe

Każda domena w `dns_wyniki.json` ma takie pola:

| Pole | Znaczenie |
|---|---|
| `full_dns`, `base_domain` | Sprawdzany adres i jego domena bazowa |
| `strona_istnieje`, `hosting_ips`, `ip_dla` | Czy strona odpowiada (rekord A), jej adresy IP i dla której nazwy zostały znalezione |
| `mx_servers` | Serwery poczty, posortowane według priorytetu |
| `ns_servers` | Serwery nazw (kto zarządza DNS-em domeny) |
| `spf_services`, `spf_all`, `spf_count` | Usługi, które mogą wysyłać maile (`include:`), końcówka SPF (`-all`, `~all`, ...) i liczba rekordów SPF |
| `dmarc_present`, `dmarc_policy`, `dmarc_sp`, `dmarc_pct` | Rekord DMARC, polityka, polityka dla subdomen i procent poczty |
| `mta_sts`, `caa` | Czy istnieją rekordy MTA-STS i CAA |
| `bledy_dns` | Nieudane zapytania (pusta lista = pełny wynik) |

## Struktura projektu

```
dns-analyzer/
├── domain_parser.py    # krok 1: rozbicie domen na części
├── dns_processor.py    # krok 2: zapytania DNS
├── ocena.py            # krok 3a: oceny bezpieczeństwa A-F
├── analiza.py          # krok 3b: raport w Markdown
├── domeny.txt          # przykładowa lista domen
├── requirements.txt
└── przyklad/           # przykładowe wyniki (dns_wyniki.json, raport.md)
```