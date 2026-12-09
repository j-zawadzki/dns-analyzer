"""
Krok 2: sprawdza rekordy DNS kazdej domeny z pliku CSV (wynik domain_parser.py).

Dla kazdej domeny zapisuje:
- A       - czy strona istnieje i pod jakimi adresami IP jest hostowana
- MX      - serwery poczty (kto obsluguje e-mail firmy)
- NS      - serwery DNS (kto zarzadza domena)
- SPF     - uslugi, ktore moga wysylac maile w imieniu domeny, i koncowka "all"
- DMARC   - czy domena chroni sie przed podszywaniem w mailach i jaka ma polityke
- MTA-STS - czy domena wymusza szyfrowanie poczty miedzy serwerami
- CAA     - czy domena okresla, kto moze wystawiac dla niej certyfikaty SSL
- bledy_dns - zapytania, na ktore nie bylo odpowiedzi (pusta lista = pelny wynik)

Zapytania ida do publicznych serwerow DNS 1.1.1.1 i 8.8.8.8.

Uzycie:
    python dns_processor.py                          # domeny_rozbite.csv -> dns_wyniki.json
    python dns_processor.py inny.csv -o wynik.json
"""

import argparse
import csv
import json
import re
import sys
import time
from pathlib import Path

import dns.exception
import dns.resolver

resolver = dns.resolver.Resolver(configure=False)  # router gubil duze odpowiedzi TXT
resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
resolver.timeout = 3    # ile sekund czekac na jeden serwer DNS
resolver.lifetime = 9   # limit na jedno resolve(); zapytaj ponawia do 3 razy

bledy = []  # zapytania bez odpowiedzi dla aktualnej domeny

# Koncowka SPF: -all, ~all, ?all, +all albo samo "all"; musi byc osobnym slowem
KONCOWKA_ALL = r"(?:^|\s)([-~?+]?)all(?:\s|$)"


def zapytaj(nazwa, typ, proby=3):
    """Zwraca liste rekordow typu typ dla nazwy albo pusta liste, gdy ich nie ma.

    Gdy zapytanie sie nie uda, dopisuje je do bledy, zeby nie udawalo braku rekordu.
    """
    for proba in range(proby):
        try:
            return list(resolver.resolve(nazwa, typ))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []  # rekordu naprawde nie ma
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            if proba < proby - 1:
                time.sleep(1)
        except dns.exception.DNSException:
            break
    bledy.append(f"{typ} {nazwa}")
    return []


def tekst_rekordu(rekord_txt):
    """Rekord TXT moze byc podzielony na kilka kawalkow - zwraca je sklejone w napis."""
    return b"".join(rekord_txt.strings).decode("utf-8", errors="replace")


def bez_duplikatow(lista):
    """Zwraca liste bez powtorzen, zachowujac kolejnosc."""
    return list(dict.fromkeys(lista))


def znajdz_spf(domena):
    """Zwraca liste rekordow SPF domeny (napisy zaczynajace sie od v=spf1)."""
    teksty = [tekst_rekordu(r) for r in zapytaj(domena, "TXT")]
    # Po "v=spf1" musi byc spacja albo koniec, inaczej np. "v=spf10" by pasowalo
    return [t for t in teksty if t.lower() == "v=spf1" or t.lower().startswith("v=spf1 ")]


def sprawdz_spf(base_domain):
    """Zwraca slownik: uslugi z SPF, koncowke 'all' i liczbe rekordow SPF."""
    rekordy_spf = znajdz_spf(base_domain)

    if not rekordy_spf:
        return {"spf_services": [], "spf_all": None, "spf_count": 0}

    tekst = rekordy_spf[0]
    uslugi = re.findall(r"include:(\S+)", tekst) + re.findall(r"redirect=(\S+)", tekst)

    # Gdy rekord nie ma wlasnego "all", o koncowce decyduje cel redirect=
    koncowka = re.search(KONCOWKA_ALL, tekst, re.IGNORECASE)
    odwiedzone = set()  # ochrona przed petla przekierowan
    while not koncowka and len(odwiedzone) < 10:
        cel = re.search(r"(?:^|\s)redirect=(\S+)", tekst, re.IGNORECASE)
        if not cel or cel.group(1).lower() in odwiedzone:
            break
        odwiedzone.add(cel.group(1).lower())
        dalej = znajdz_spf(cel.group(1))
        if len(dalej) != 1:
            break
        tekst = dalej[0]
        koncowka = re.search(KONCOWKA_ALL, tekst, re.IGNORECASE)

    spf_all = (koncowka.group(1) or "+") + "all" if koncowka else None  # samo "all" = "+all"

    return {
        "spf_services": bez_duplikatow(uslugi),
        "spf_all": spf_all.lower() if spf_all else None,
        "spf_count": len(rekordy_spf),  # wiecej niz 1 = blad konfiguracji
    }


def sprawdz_dmarc(base_domain):
    """Zwraca slownik z danymi DMARC: czy jest, polityka, polityka subdomen, procent."""
    for rekord in zapytaj(f"_dmarc.{base_domain}", "TXT"):
        tekst = tekst_rekordu(rekord)
        if tekst.lower().startswith("v=dmarc1"):
            p = re.search(r"\bp=(\w+)", tekst)
            sp = re.search(r"\bsp=(\w+)", tekst)
            pct = re.search(r"\bpct=(\d+)", tekst)
            return {
                "dmarc_present": True,
                "dmarc_policy": p.group(1).lower() if p else None,
                "dmarc_sp": sp.group(1).lower() if sp else None,
                "dmarc_pct": int(pct.group(1)) if pct else 100,  # brak pct = 100%
            }
    return {"dmarc_present": False, "dmarc_policy": None, "dmarc_sp": None, "dmarc_pct": None}


def sprawdz_mta_sts(base_domain):
    """Zwraca True, gdy domena ma MTA-STS (wymusza szyfrowanie poczty miedzy serwerami)."""
    for rekord in zapytaj(f"_mta-sts.{base_domain}", "TXT"):
        if tekst_rekordu(rekord).lower().startswith("v=stsv1"):
            return True
    return False


def sprawdz_caa(base_domain):
    """Zwraca True, gdy domena ma rekord CAA (kto moze wystawiac jej certyfikaty SSL)."""
    return bool(zapytaj(base_domain, "CAA"))


def analizuj_domene(full_dns, base_domain):
    """Sprawdza wszystkie rekordy jednej domeny i zwraca slownik z wynikami."""
    wynik = {"full_dns": full_dns, "base_domain": base_domain}
    bledy.clear()

    # A: najpierw pelna nazwa, potem domena bazowa; ip_dla mowi, skad sa adresy,
    # zeby wynik nie byl mylacy.
    ips = [r.to_text() for r in zapytaj(full_dns, "A")]
    ip_dla = full_dns if ips else None
    if not ips and base_domain != full_dns:
        ips = [r.to_text() for r in zapytaj(base_domain, "A")]
        ip_dla = base_domain if ips else None

    wynik["strona_istnieje"] = bool(ips)
    wynik["hosting_ips"] = ips
    wynik["ip_dla"] = ip_dla

    # MX: sortujemy wg priorytetu (najnizszy = glowny serwer poczty)
    mx = sorted(zapytaj(base_domain, "MX"), key=lambda r: r.preference)
    wynik["mx_servers"] = bez_duplikatow(str(r.exchange).rstrip(".").lower() for r in mx)

    ns = zapytaj(base_domain, "NS")
    wynik["ns_servers"] = sorted(str(r.target).rstrip(".").lower() for r in ns)

    wynik.update(sprawdz_spf(base_domain))
    wynik.update(sprawdz_dmarc(base_domain))
    wynik["mta_sts"] = sprawdz_mta_sts(base_domain)
    wynik["caa"] = sprawdz_caa(base_domain)
    wynik["bledy_dns"] = list(bledy)

    return wynik


def main():
    """Czyta CSV z domenami, sprawdza kazda domene i zapisuje wyniki do JSON."""
    parser = argparse.ArgumentParser(description="Sprawdza rekordy DNS domen.")
    parser.add_argument("wejscie", nargs="?", default="domeny_rozbite.csv", help="plik CSV z domain_parser.py")
    parser.add_argument("-o", "--wyjscie", default="dns_wyniki.json", help="plik JSON z wynikami")
    args = parser.parse_args()

    if not Path(args.wejscie).exists():
        print(f"Blad: plik '{args.wejscie}' nie istnieje. Najpierw uruchom domain_parser.py.")
        sys.exit(1)

    with open(args.wejscie, encoding="utf-8") as f:
        domeny = list(csv.DictReader(f))

    total = len(domeny)
    print(f"Znaleziono {total} domen do sprawdzenia.\n")

    wyniki = []
    start = time.time()
    for i, wiersz in enumerate(domeny, 1):
        full_dns = wiersz["FullDNS"]
        base_domain = wiersz["BaseDomain"] or full_dns
        print(f"[{i}/{total}] {full_dns} (baza: {base_domain})")
        wyniki.append(analizuj_domene(full_dns, base_domain))

    with open(args.wyjscie, "w", encoding="utf-8") as f:
        json.dump(wyniki, f, indent=4, ensure_ascii=False)

    print(f"\nGotowe w {time.time() - start:.0f} s. Wyniki zapisano do {args.wyjscie}")
    z_bledami = sum(1 for w in wyniki if w["bledy_dns"])
    print(f"Domeny z nieudanymi zapytaniami: {z_bledami}")


if __name__ == "__main__":
    main()
