"""
Krok 3: podsumowuje wyniki z dns_processor.py.

Odpowiada na pytania:
- Z jakiej poczty firmowej korzystaja firmy (Google, Microsoft 365, ...)?
- Kto zarzadza ich DNS-em (Cloudflare, AWS, ...)?
- Ile domen chroni sie przed podszywaniem (DMARC)?
- Jakie uslugi najczesciej wysylaja maile w imieniu firm (SPF)?
- Jak bezpieczna jest poczta firm (oceny A-F z ocena.py)?

Wynik: raport w konsoli i w pliku raport.md (Markdown wyglada dobrze na GitHubie).
Nie wymaga zadnych dodatkowych bibliotek.

Uzycie:
    python analiza.py                        # dns_wyniki.json -> raport.md
    python analiza.py wyniki.json -o raport.md
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from ocena import BRAK_DANYCH, OCENY, ocen_domene, unikalne_domeny

# Fragment nazwy serwera -> dostawca.
# Kolejnosc ma znaczenie: pierwsze dopasowanie wygrywa.
DOSTAWCY_POCZTY = [
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"),
    ("outlook.cn", "Microsoft 365"),
    ("mx.microsoft", "Microsoft 365"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("messagelabs.com", "Broadcom (Symantec)"),
    ("iphmx.com", "Cisco Secure Email"),
    ("sophos.com", "Sophos"),
    ("yahoodns.net", "Yahoo"),
    ("aliyun.com", "Alibaba Cloud"),
    ("mail.ovh.net", "OVH"),
    ("cloudflare.net", "Cloudflare"),
]

DOSTAWCY_DNS = [
    ("cloudflare.com", "Cloudflare"),
    ("awsdns", "AWS Route 53"),
    ("azure-dns", "Microsoft Azure DNS"),
    ("nsone.net", "NS1 (IBM)"),
    ("akam.net", "Akamai"),
    ("ultradns", "UltraDNS (Vercara)"),
    ("googledomains.com", "Google Cloud DNS"),
    ("alibabadns.com", "Alibaba Cloud"),
    ("dnsv5.com", "Tencent Cloud"),
    ("dnsv4.com", "Tencent Cloud"),
    ("google.com", "Google"),
]


def rozpoznaj(serwery, slownik, base_domain):
    """Zamienia liste serwerow na zbior nazw dostawcow wedlug slownika."""
    dostawcy = set()
    for serwer in serwery:
        for fragment, nazwa in slownik:
            if fragment in serwer:
                dostawcy.add(nazwa)
                break
        else:  # zadna pozycja ze slownika nie pasowala
            nazwa_firmy = base_domain.split(".")[0]
            # np. ns1.apple.com dla apple.com -> firma ma wlasne serwery
            czlony = re.split(r"[.-]", serwer)
            dostawcy.add("wlasne serwery" if nazwa_firmy in czlony else "inny")
    return dostawcy


def procent(czesc, calosc):
    """Zwraca udzial jako napis, np. "42%", albo "-" gdy calosc = 0."""
    return f"{100 * czesc / calosc:.0f}%" if calosc else "-"


def tabela(licznik, liczba_domen, naglowek, ile=10):
    """Zwraca tabele Markdown z najczestszymi wartosciami licznika.

    ile=None wypisuje wszystkie wartosci, od najczestszej.
    """
    wiersze = [f"| {naglowek} | Domen | Udzial |", "|---|---:|---:|"]
    for nazwa, ile_domen in licznik.most_common(ile):
        wiersze.append(f"| {nazwa} | {ile_domen} | {procent(ile_domen, liczba_domen)} |")
    return "\n".join(wiersze)


def tabela_rankingu(ranking):
    """Zwraca tabele Markdown z listy krotek (punkty, ocena, domena)."""
    wiersze = ["| Punkty | Ocena | Domena |", "|---:|:---:|---|"]
    for punkty, ocena, domena in ranking:
        wiersze.append(f"| {punkty} | {ocena} | {domena} |")
    return "\n".join(wiersze)


def sekcja_ocen(bazowe):
    """Dostaje po jednym wyniku na domene bazowa, zwraca linie sekcji z ocenami."""
    ocenione = []  # krotki (punkty, ocena, domena)
    rozklad = Counter()
    braki = Counter()

    for w in bazowe:
        punkty, ocena, lista_brakow = ocen_domene(w)
        rozklad[ocena] += 1
        if ocena == BRAK_DANYCH:
            continue  # bez rankingu i bez listy brakow
        ocenione.append((punkty, ocena, w["base_domain"]))
        for brak in lista_brakow:
            # Rozne wartosci pct to ten sam rodzaj braku, wiec liczymy je razem
            if brak.startswith("DMARC dziala tylko na"):
                brak = "DMARC dziala na mniej niz 100% maili"
            braki[brak] += 1

    n = len(ocenione)  # procenty tylko z ocenionych, bez "brak danych"

    wiersze_rozkladu = ["| Ocena | Domen | Udzial |", "|---|---:|---:|"]
    for ocena in OCENY:
        wiersze_rozkladu.append(f"| {ocena} | {rozklad[ocena]} | {procent(rozklad[ocena], n)} |")
    wiersze_rozkladu.append(f"| {BRAK_DANYCH} | {rozklad[BRAK_DANYCH]} | - |")

    # Minus przy punktach daje kolejnosc malejaca; przy remisie decyduje alfabet
    najlepsze = sorted(ocenione, key=lambda x: (-x[0], x[2]))[:10]
    najgorsze = sorted(ocenione, key=lambda x: (x[0], x[2]))[:10]

    return [
        "## Ocena bezpieczenstwa poczty",
        "",
        "Punkty 0-100: A od 85, B od 70, C od 50, D od 30, F ponizej 30.",
        "",
        "### Rozklad ocen",
        "",
        "\n".join(wiersze_rozkladu),
        "",
        "### Top 10 najlepszych",
        "",
        tabela_rankingu(najlepsze),
        "",
        "### Top 10 najgorszych",
        "",
        tabela_rankingu(najgorsze),
        "",
        "### Najczestsze braki",
        "",
        tabela(braki, n, "Brak", ile=None),
        "",
        f"Liczba domen pominietych z powodu niepelnych danych: **{rozklad[BRAK_DANYCH]}**.",
        "",
    ]


def zbuduj_raport(wyniki):
    """Dostaje liste wynikow z dns_processor.py, zwraca caly raport jako tekst Markdown."""
    # Kilka adresow moze nalezec do jednej domeny (np. www.microsoft.com).
    # Poczta, DNS, SPF i DMARC dotycza domeny bazowej, wiec liczymy kazda raz.
    bazowe = unikalne_domeny(wyniki)
    n = len(bazowe)

    # Rekord A dotyczy konkretnego adresu, wiec tu liczymy wszystkie wyniki
    istnieje = sum(1 for w in wyniki if w["strona_istnieje"])
    z_poczta = [w for w in bazowe if w["mx_servers"]]
    z_dmarc = [w for w in bazowe if w["dmarc_present"]]

    poczta = Counter()
    for w in z_poczta:
        poczta.update(rozpoznaj(w["mx_servers"], DOSTAWCY_POCZTY, w["base_domain"]))

    dns_dostawcy = Counter()
    for w in bazowe:
        dns_dostawcy.update(rozpoznaj(w["ns_servers"], DOSTAWCY_DNS, w["base_domain"]))

    spf = Counter()
    for w in bazowe:
        spf.update(set(w["spf_services"]))

    polityki = Counter(w.get("dmarc_policy") or "nieznana" for w in z_dmarc)

    czesci = [
        "# Raport DNS",
        "",
        f"- Sprawdzone adresy: **{len(wyniki)}** (domen bazowych: **{n}**)",
        f"- Strona odpowiada (rekord A): **{istnieje}** ({procent(istnieje, len(wyniki))})",
        f"- Domeny z poczta (rekord MX): **{len(z_poczta)}** ({procent(len(z_poczta), n)})",
        f"- Domeny z DMARC: **{len(z_dmarc)}** ({procent(len(z_dmarc), n)})",
        "",
        "## Kto obsluguje poczte firmowa",
        "",
        tabela(poczta, len(z_poczta), "Dostawca"),
        "",
        "## Kto zarzadza DNS-em",
        "",
        tabela(dns_dostawcy, n, "Dostawca"),
        "",
        "## Najczestsze uslugi w SPF (kto wysyla maile w imieniu firmy)",
        "",
        tabela(spf, n, "Usluga"),
        "",
    ]

    # Stary format danych nie ma pola dmarc_policy - wtedy pomijamy te sekcje
    if any("dmarc_policy" in w for w in z_dmarc):
        czesci += [
            "## Polityka DMARC",
            "",
            "`reject` - odrzucaj podrobione maile, `quarantine` - wrzucaj do spamu, `none` - tylko monitoruj.",
            "",
            tabela(polityki, len(z_dmarc), "Polityka"),
            "",
        ]

    bez_dmarc = sorted(w["base_domain"] for w in bazowe if w["mx_servers"] and not w["dmarc_present"])
    if bez_dmarc:
        czesci += [
            "## Domeny z poczta, ale bez DMARC",
            "",
            "Latwiej podszyc sie pod nie w mailach (phishing).",
            "",
            ", ".join(bez_dmarc),
            "",
        ]

    czesci += sekcja_ocen(bazowe)

    return "\n".join(czesci)


def main():
    """Czyta wyniki z JSON, wypisuje raport i zapisuje go do pliku Markdown."""
    parser = argparse.ArgumentParser(description="Podsumowuje wyniki DNS.")
    parser.add_argument("wejscie", nargs="?", default="dns_wyniki.json", help="plik JSON z dns_processor.py")
    parser.add_argument("-o", "--wyjscie", default="raport.md", help="plik z raportem (Markdown)")
    args = parser.parse_args()

    if not Path(args.wejscie).exists():
        print(f"Blad: plik '{args.wejscie}' nie istnieje. Najpierw uruchom dns_processor.py.")
        sys.exit(1)

    with open(args.wejscie, encoding="utf-8") as f:
        wyniki = json.load(f)

    raport = zbuduj_raport(wyniki)
    print(raport)
    with open(args.wyjscie, "w", encoding="utf-8") as f:
        f.write(raport)
    print(f"\nRaport zapisano do {args.wyjscie}")


if __name__ == "__main__":
    main()