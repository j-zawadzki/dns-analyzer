"""
Krok 3a: liczy ocene bezpieczenstwa poczty (A-F) dla kazdej domeny.

Punkty (maks. 100):
- SPF istnieje (dokladnie 1 rekord)          15
- SPF konczy sie -all (~all = 8)             15
- DMARC istnieje                             10
- Polityka DMARC: reject 30, quarantine 20   30
- MTA-STS                                    10
- CAA                                        10
- 2 lub wiecej serwerow NS                   10
Kara: DMARC dziala na mniej niz 100% maili: -5

Domena z nieudanymi zapytaniami DNS ("bledy_dns") dostaje "brak danych".

Uzycie:
    python ocena.py                # podsumowanie ocen z dns_wyniki.json
    python ocena.py --wszystkie    # najpierw lista wszystkich domen
"""

import argparse
import json
from collections import Counter

OCENY = ["A", "B", "C", "D", "F"]
BRAK_DANYCH = "brak danych"


def ocen_domene(wynik):
    """Zwraca (punkty, ocena, lista_brakow) dla jednej domeny z dns_wyniki.json.

    Gdy sa bledy DNS, zwraca (None, "brak danych", lista_bledow).
    """
    # Nie wiemy, czy rekordow nie ma, czy tylko nie udalo sie ich pobrac
    bledy = wynik.get("bledy_dns")
    if bledy:
        return None, BRAK_DANYCH, list(bledy)

    punkty = 0
    braki = []

    spf_count = wynik.get("spf_count", 0)
    if spf_count == 1:
        punkty += 15
    elif spf_count > 1:
        braki.append("kilka rekordow SPF naraz (blad)")
    else:
        braki.append("brak SPF")

    if spf_count >= 1:
        if wynik.get("spf_all") == "-all":
            punkty += 15
        elif wynik.get("spf_all") == "~all":
            punkty += 8
            braki.append("SPF konczy sie ~all, zalecane -all")
        else:
            braki.append("SPF bez rygorystycznej koncowki (-all)")

    if wynik.get("dmarc_present"):
        punkty += 10

        if wynik.get("dmarc_policy") == "reject":
            punkty += 30
        elif wynik.get("dmarc_policy") == "quarantine":
            punkty += 20
            braki.append("DMARC quarantine, zalecane reject")
        else:
            braki.append("DMARC p=none nie chroni przed podszywaniem")

        # Brak pola dmarc_pct (stary format danych) traktujemy jak 100%
        pct = wynik.get("dmarc_pct")
        if pct is not None and pct < 100:
            punkty -= 5
            braki.append(f"DMARC dziala tylko na {pct}% maili")
    else:
        braki.append("brak DMARC")

    if wynik.get("mta_sts"):
        punkty += 10
    else:
        braki.append("brak MTA-STS")

    if wynik.get("caa"):
        punkty += 10
    else:
        braki.append("brak CAA")

    # NS: 2 lub wiecej serwerow = odpornosc na awarie
    if len(wynik.get("ns_servers", [])) >= 2:
        punkty += 10
    else:
        braki.append("mniej niz 2 serwery DNS")

    ocena = zamien_na_ocene(punkty)
    return punkty, ocena, braki


def zamien_na_ocene(punkty):
    """Zamienia punkty na ocene: 85+ A, 70+ B, 50+ C, 30+ D, reszta F."""
    if punkty >= 85:
        return "A"
    elif punkty >= 70:
        return "B"
    elif punkty >= 50:
        return "C"
    elif punkty >= 30:
        return "D"
    return "F"


def unikalne_domeny(wyniki):
    """Zwraca liste z jednym wynikiem na domene bazowa.

    Jesli pierwszy wynik ma bledy DNS, a kolejny jest pelny, bierzemy pelny.
    """
    domeny = {}
    for w in wyniki:
        baza = w.get("base_domain") or w.get("full_dns")
        if baza not in domeny or domeny[baza].get("bledy_dns"):
            domeny[baza] = w
    return list(domeny.values())


def main():
    """Wypisuje podsumowanie ocen z dns_wyniki.json (z --wszystkie takze kazda domene)."""
    parser = argparse.ArgumentParser(description="Oceny bezpieczenstwa poczty.")
    parser.add_argument("--wszystkie", action="store_true", help="wypisz kazda domene")
    args = parser.parse_args()

    with open("dns_wyniki.json", encoding="utf-8") as f:
        wyniki = json.load(f)

    domeny = unikalne_domeny(wyniki)

    if args.wszystkie:
        for w in sorted(domeny, key=lambda w: w["base_domain"]):
            punkty, ocena, _ = ocen_domene(w)
            if punkty is None:  # brak danych
                punkty = "-"
            print(f"{w['base_domain']:<30} {ocena:<12} {punkty}")
        print()

    liczniki = Counter(ocen_domene(w)[1] for w in domeny)

    print(f"Domen bazowych: {len(domeny)}")
    for ocena in OCENY + [BRAK_DANYCH]:
        print(f"{ocena}: {liczniki[ocena]}")


if __name__ == "__main__":
    main()
