# Raport DNS

- Sprawdzone adresy: **193** (domen bazowych: **189**)
- Strona odpowiada (rekord A): **185** (96%)
- Domeny z poczta (rekord MX): **171** (90%)
- Domeny z DMARC: **163** (86%)

## Kto obsluguje poczte firmowa

| Dostawca | Domen | Udzial |
|---|---:|---:|
| Google Workspace | 73 | 43% |
| wlasne serwery | 40 | 23% |
| inny | 21 | 12% |
| Microsoft 365 | 16 | 9% |
| Proofpoint | 12 | 7% |
| Cisco Secure Email | 3 | 2% |
| Broadcom (Symantec) | 3 | 2% |
| Yahoo | 2 | 1% |
| Alibaba Cloud | 2 | 1% |
| Mimecast | 2 | 1% |

## Kto zarzadza DNS-em

| Dostawca | Domen | Udzial |
|---|---:|---:|
| AWS Route 53 | 42 | 22% |
| wlasne serwery | 41 | 22% |
| inny | 37 | 20% |
| Google | 34 | 18% |
| Cloudflare | 16 | 8% |
| NS1 (IBM) | 13 | 7% |
| Akamai | 10 | 5% |
| Microsoft Azure DNS | 7 | 4% |
| UltraDNS (Vercara) | 5 | 3% |
| Alibaba Cloud | 3 | 2% |

## Najczestsze uslugi w SPF (kto wysyla maile w imieniu firmy)

| Usluga | Domen | Udzial |
|---|---:|---:|
| _spf.google.com | 37 | 20% |
| mail.zendesk.com | 18 | 10% |
| amazonses.com | 17 | 9% |
| spf.protection.outlook.com | 17 | 9% |
| _spf.salesforce.com | 11 | 6% |
| amazon.com | 9 | 5% |
| servers.mcsv.net | 7 | 4% |
| sendgrid.net | 7 | 4% |
| spf1.staff.mail.aliyun.com | 5 | 3% |
| mktomail.com | 5 | 3% |

## Polityka DMARC

`reject` - odrzucaj podrobione maile, `quarantine` - wrzucaj do spamu, `none` - tylko monitoruj.

| Polityka | Domen | Udzial |
|---|---:|---:|
| reject | 104 | 64% |
| quarantine | 37 | 23% |
| none | 22 | 13% |

## Domeny z poczta, ale bez DMARC

Latwiej podszyc sie pod nie w mailach (phishing).

360.com, china.com.cn, cntv.cn, cnzz.com, espncricinfo.com, gfycat.com, gmw.cn, haosou.com, onclickads.net, popads.net, sina.com.cn, soso.com, wittyfeed.com, youth.cn

## Ocena bezpieczenstwa poczty

Punkty 0-100: A od 85, B od 70, C od 50, D od 30, F ponizej 30.

### Rozklad ocen

| Ocena | Domen | Udzial |
|---|---:|---:|
| A | 51 | 27% |
| B | 83 | 44% |
| C | 21 | 11% |
| D | 24 | 13% |
| F | 9 | 5% |
| brak danych | 1 | - |

### Top 10 najlepszych

| Punkty | Ocena | Domena |
|---:|:---:|---|
| 100 | A | facebook.com |
| 100 | A | feedly.com |
| 100 | A | microsoft.com |
| 93 | A | google.com |
| 90 | A | bing.com |
| 90 | A | blogspot.com |
| 90 | A | blogspot.in |
| 90 | A | chase.com |
| 90 | A | craigslist.org |
| 90 | A | forbes.com |

### Top 10 najgorszych

| Punkty | Ocena | Domena |
|---:|:---:|---|
| 0 | F | bp.blogspot.com |
| 10 | F | adnetworkperformance.com |
| 10 | F | liveadexchanger.com |
| 10 | F | pixnet.net |
| 10 | F | tradeadexchange.com |
| 10 | F | wittyfeed.com |
| 10 | F | xinhuanet.com |
| 10 | F | youth.cn |
| 20 | F | directrev.com |
| 33 | D | china.com.cn |

### Najczestsze braki

| Brak | Domen | Udzial |
|---|---:|---:|
| brak MTA-STS | 177 | 94% |
| brak CAA | 96 | 51% |
| SPF konczy sie ~all, zalecane -all | 66 | 35% |
| DMARC quarantine, zalecane reject | 37 | 20% |
| brak DMARC | 25 | 13% |
| DMARC p=none nie chroni przed podszywaniem | 22 | 12% |
| brak SPF | 10 | 5% |
| SPF bez rygorystycznej koncowki (-all) | 3 | 2% |
| kilka rekordow SPF naraz (blad) | 1 | 1% |
| mniej niz 2 serwery DNS | 1 | 1% |

Liczba domen pominietych z powodu niepelnych danych: **1**.
