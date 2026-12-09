"""
Krok 1: rozbija liste domen na czesci.

Dla kazdej domeny (np. "support.microsoft.com") wylicza:
- CleanDomain - domena bez "www."
- BaseDomain  - domena bazowa, czyli sufiks publiczny + 1 poziom (microsoft.com)
- Suffix      - sufiks publiczny (com, co.uk, lg.jp ...)
- Subdomain   - czesc przed domena bazowa (support, www ...)
- Levels      - liczba poziomow domeny

Wynik trafia do pliku CSV, ktory czyta dns_processor.py.

Uzycie:
    python domain_parser.py                 # domeny.txt -> domeny_rozbite.csv
    python domain_parser.py moja_lista.txt  # inny plik wejsciowy
"""

import argparse
import csv
import sys
from pathlib import Path

import tldextract

KOLUMNY = ["FullDNS", "CleanDomain", "BaseDomain", "Suffix", "Subdomain", "Levels"]

SZEROKOSCI = [40, 35, 25, 12, 20, 6]


def wczytaj_domeny(sciezka):
    """Wczytuje domeny z pliku: pomija puste linie, komentarze (#) i duplikaty.

    Zwraca liste domen malymi literami, w kolejnosci z pliku.
    """
    domeny = []
    widziane = set()
    with open(sciezka, encoding="utf-8") as f:
        for linia in f:
            domena = linia.strip().lower().rstrip(".")
            if not domena or domena.startswith("#"):
                continue
            if domena in widziane:
                continue
            widziane.add(domena)
            domeny.append(domena)
    return domeny


def rozbij_domene(full_dns, extract):
    """Dostaje domene i obiekt TLDExtract, zwraca slownik z kolumnami KOLUMNY."""
    clean_domain = full_dns[4:] if full_dns.startswith("www.") else full_dns

    ext = extract(full_dns)
    # Nowsze wersje tldextract maja top_domain_under_public_suffix,
    # starsze tylko registered_domain - obslugujemy obie.
    base_domain = getattr(ext, "top_domain_under_public_suffix", None) or ext.registered_domain

    # Gdy sama domena jest sufiksem publicznym (np. blogspot.com),
    # tldextract zwraca pusta domene bazowa - wtedy bierzemy cala domene.
    if not base_domain:
        base_domain = clean_domain

    return {
        "FullDNS": full_dns,
        "CleanDomain": clean_domain,
        "BaseDomain": base_domain,
        "Suffix": ext.suffix,
        "Subdomain": ext.subdomain,
        "Levels": len(full_dns.split(".")),
    }


def sformatuj_wiersz(wartosci):
    """Zwraca wiersz tabeli z wyrownanymi kolumnami; za dlugie wartosci przycina."""
    pola = []
    for wartosc, szer in zip(wartosci, SZEROKOSCI):
        tekst = str(wartosc)
        if len(tekst) > szer:
            tekst = tekst[: szer - 1] + "~"
        pola.append(f"{tekst:<{szer}}")
    return " | ".join(pola)


def main():
    """Czyta plik z domenami, zapisuje CSV i wypisuje tabele w konsoli."""
    parser = argparse.ArgumentParser(description="Rozbija liste domen na czesci.")
    parser.add_argument("wejscie", nargs="?", default="domeny.txt", help="plik z domenami (domyslnie domeny.txt)")
    parser.add_argument("-o", "--wyjscie", default="domeny_rozbite.csv", help="plik CSV z wynikiem")
    args = parser.parse_args()

    if not Path(args.wejscie).exists():
        print(f"Blad: plik '{args.wejscie}' nie istnieje.")
        sys.exit(1)

    domeny = wczytaj_domeny(args.wejscie)
    extract = tldextract.TLDExtract(include_psl_private_domains=True)

    naglowek = sformatuj_wiersz(KOLUMNY)
    print(naglowek)
    print("-" * len(naglowek))

    with open(args.wyjscie, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=KOLUMNY)
        writer.writeheader()
        for domena in domeny:
            wiersz = rozbij_domene(domena, extract)
            writer.writerow(wiersz)
            print(sformatuj_wiersz(wiersz.values()))

    print(f"\nGotowe: {len(domeny)} domen zapisano do {args.wyjscie}")


if __name__ == "__main__":
    main()
