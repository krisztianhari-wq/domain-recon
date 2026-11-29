# AI Recon – terv (tervezet, 2026-11-29)

Önjáró felderítés a domain-reconban: megadod a célt és a keretet, elindítod, és egy LLM-ügynök magától
dönti el, mit vizsgáljon tovább, amíg talál újat vagy el nem fogy a keret. A meglévő recon („klasszikus”)
változatlan marad; az AI Recon külön menüpont, ugyanarra a motorra épül.

## 1. Döntések (Krisz, 2026-11-29)

| Kérdés | Döntés |
|---|---|
| Önállóság | Teljesen magától fut, a végén riport. Leállítás gomb van. |
| Hatókör | Szabadon bővíthet (új host, domain, ASN), **de CDN- és felhőszolgáltatói IP-t nem portscannel**. |
| Futtatás | Asztali app és sadrobot is; kulcs `ANTHROPIC_API_KEY` env-ből / Keychainből / Docker secretből. |
| Céges célpont | Anonimizált mód: a szervezet domainjét/IP-it helyőrzőre cseréli, mielőtt az LLM-hez küldi. |
| Keret | Alap ~10 USD / 2 óra futásonként, állítható. |
| Nézetek | Élő napló, felderítési gráf, vezetői összefoglaló, diff az előző futáshoz. |
| Név | **AI Recon** |
| Ütemezés | Most csak kézi indítás; ütemezés később. |
| Tárhelyszolgáltatók | OVH, Hetzner, DigitalOcean és társai portscannelhetők; csak a CDN és a nagy felhők tiltottak. |
| Összefoglaló nyelve | Angol. |
| Értesítés | Kritikus találatnál értesítés a futás végén (M3/M4-ben, csatorna később). |

## 2. Alapelvek

- **Az ügynök csak a beépített eszközöket hívhatja.** Nincs shell, nincs szabad HTTP-kérés, nincs kihasználás.
  Minden eszköz ugyanaz a GET-only / TCP-connect ellenőrzés, ami ma a reconban van.
- **A hatókör-szabályt a kód tartja be, nem a prompt.** Az ügynök kérheti, hogy portscanneljen egy CDN-IP-t,
  a `scope.py` akkor is elutasítja, és ezt az ügynök eszköz-hibaként kapja vissza.
- **Minden lépés naplózva:** mit akart, miért, mit futtatott, mit kapott, mennyibe került.
- **Kemény leállás:** USD-keret, időkeret, host-szám (`RECON_MAX_HOSTS`), bővítési mélység (alap: a seedtől
  legfeljebb 3 lépés), és a Stop gomb.

## 3. Felépítés

```
app/airecon/
  agent.py    – az ügynök-ciklus (Messages API + saját tool loop), költségmérő, leállási feltételek
  tools.py    – eszköz-regiszter: JSON-sémák (strict) + a motor per-host függvényeinek hívása
  scope.py    – hatókör: seed, bővítési mélység, CDN/felhő-felismerés (ASN/org a Team Cymru enrichből)
  anon.py     – anonimizálás oda-vissza (domain/IP → D1, ip-17), ha be van kapcsolva
  graph.py    – felderítési gráf: cél → szándék → tény → találat, az ai_events táblából
  report.py   – vezetői összefoglaló + diff az előző futáshoz
```

**Miért nem Managed Agents:** az eszközöknek a mi gépünkről / szerverünkről kell mérniük (portscan, saját
SSRF-védelem, saját DB), és a ciklust is mi futtatjuk az appban és a konténerben. Ezért Messages API +
saját eszköz-ciklus (`anthropic` Python SDK).

### 3.1 Motor-átalakítás (előfeltétel)

Ma minden fázis az egész leltáron fut (`run_active`, `run_cve`, `run_svc` az összes hostot veszi).
Az ügynöknek hostlista szintű hívás kell:

- `run_active(hosts=None, profile=None)`, `run_cve(hosts=None)`, `run_svc(hosts=None)` – `None` = a mai viselkedés.
- `add_hosts(hosts, ips, source, depth)` – új célt vesz fel a leltárba (feloldás + enrich), a `run_subdomains`
  `extra=` mintájára; a host-adatba kerül a `depth` és a `found_by` (melyik lépés hozta).
- A klasszikus felület ugyanígy működik tovább (paraméter nélkül hívja).

### 3.2 Eszközök (amit az ügynök hívhat)

Minden eszköz kötelező mezője: `intent` (egy mondat: miért hívja) és `goal_id`. Ebből épül a gráf.

| Eszköz | Mit csinál | Korlát |
|---|---|---|
| `inventory(filter, page)` | Tömör leltár-nézet (host, IP, ASN/org, élő, portok, találat-szám) | lapozva, max ~200 sor |
| `host_details(host)` | Egy host teljes adata (portok, tech, findingök) | – |
| `passive_enum(domain)` | Új domain passzív felderítése (CT, DNS, posture) | bővítésnek számít |
| `subdomains(domains)` | CT-alapú aldomén-bővítés | – |
| `org_ip_lookup(query)` | Cég/ASN/domain → IP-tartományok | csak keres, nem vesz fel |
| `add_targets(hosts, ips, cidrs)` | Új célok a leltárba | mélység- és host-korlát |
| `port_scan(hosts, profile)` | Aktív fázis: portscan + ujjlenyomat + kitettség + OIDC | **CDN/felhő-IP-t kihagy**, a `full` profil csak ≤ 20 hostra |
| `cve_check(hosts)` | CVE-fázis | – |
| `exposed_tools(hosts)` | AI/low-code/monitoring eszközök | – |
| `add_goal(text, parent)` / `close_goal(id, result)` | Saját célok kezelése | – |
| `record_finding(host, text, severity, evidence_ref)` | Ügynök-szintű következtetés (pl. támadási útvonal) | csak a meglévő tényekre hivatkozhat |
| `finish(reason)` | Lezárja a futást | – |

SEO-fázis nincs az eszközök között (nem biztonsági, és sok kérés).

### 3.3 Az ügynök-ciklus

- **Modellek:** tervező `claude-opus-5-5` (célok, következő lépés, összefoglaló), végrehajtó `claude-sonnet-5-5`
  (egy célon belüli eszközhívások, nagy eszköz-kimenetek tömörítése). Prototípusban összemérjük az egyetlen
  Opus-ciklussal alacsonyabb effortnál: ha az olcsóbb és ugyanolyan jó, az egyszerűbbet tartjuk.
- **Ciklus:** a tervező célt választ → a végrehajtó a célon dolgozik (max ~15 eszközhívás) → tömör tény-listát
  ad vissza → a tervező frissíti a célokat. Amíg van nyitott cél és keret.
- **Gyorsítótár:** a rendszerprompt és az eszközlista fix (prompt caching); a változó állapotot (elköltött összeg,
  hátralévő idő, leltár-statisztika) a beszélgetés végére fűzött rendszerüzenet adja, így nem töri a cache-t.
- **Költségmérő:** minden válasz `usage` mezőjéből (input / output / cache read / cache write) a modell árával
  számol; 80%-nál szól az ügynöknek, hogy zárjon; 100%-nál a harness leállít és megírja az összefoglalót.
- **Elutasítás (refusal):** a biztonsági osztályozó (`cyber` kategória) visszautasíthat felderítési kéréseket.
  Kezelés: `stop_reason == "refusal"` ellenőrzése minden válasznál, szerveroldali `fallbacks: "default"`,
  a rendszerprompt rögzíti, hogy engedélyezett, védelmi célú felderítés. Ismételt elutasításnál a futás
  „részben kész” állapottal leáll, a napló megmutatja, hol. **Ez a legnagyobb nyitott kockázat, a prototípus
  első célja ennek kimérése.**

### 3.4 Hatókör és CDN/felhő-szabály

- A seed (amit megadtál) mélysége 0. Amit az ügynök talál (aldomén, OpenAPI `servers`, source map host,
  org-IP), az eggyel mélyebb. Alap maximum: 3.
- **CDN/felhő:** az IP ASN-je vagy szervezete alapján (Cloudflare, Akamai, Fastly, CloudFront/AWS, Azure,
  Google Cloud, Oracle Cloud stb. – lista a `scope.py`-ban, karbantartandó). Ilyen IP-n csak passzív és
  host-szintű GET (CVE-fejléc, kitettség a hostnévvel) mehet, portscan nem.
- Minden futás elején kötelező jelölőnégyzet: „Engedélyem van a célpont és a hozzá tartozó infrastruktúra
  vizsgálatára.” A szöveg és az időpont a futás rekordjába kerül.

### 3.5 Anonimizált mód

- A seed domain(ek) és a szervezet IP-tartományai helyőrzőt kapnak (`D1`, `D2`, `ip-17`); a hostnév többi része
  megmarad (`api-staging.D1`), mert az ügynök a nevekből következtet.
- A térkép csak helyben van; az eszközök a valódi értékkel futnak, a riport visszafordítva készül.
- Alapból bekapcsolva, ha a seed nem saját (sadrobot) domain – a felületen kikapcsolható.

## 4. Adat és felület

- **DB:** `ai_runs` (id, scan_id, seed, opts, status, budget_usd, spent_usd, tokens, started, finished, summary,
  authorization), `ai_events` (run_id, ts, kind: goal|intent|tool_call|tool_result|fact|finding|refusal|cost,
  parent_id, payload JSON). Az AI Recon egy saját scan-rekordot használ, így a meglévő lista, gráf és export
  is működik rá.
- **Felület (AI Recon menüpont):** indító űrlap (cél, keret, anonimizálás, engedély-jelölő), élő napló (a meglévő
  státusz-lekérdezés mintájára), költségsáv, Stop gomb; a végén vezetői összefoglaló, felderítési gráf (a
  `/graph` mellett új nézet), diff az előző futáshoz ugyanarra a seedre.
- **Riport:** a meglévő HTML/PDF/MD/JSON kap egy „AI Recon” szakaszt: összefoglaló, támadási útvonalak,
  felderítési lépések, költség.

## 5. Mérföldkövek

1. **M1 – motor + eszközréteg (LLM nélkül) – KÉSZ (2026-11-29):** per-host fázisok, `add_hosts`, `tools.py`, `scope.py` CDN/felhő-
   listával, tesztek álkliensekkel. Klasszikus recon változatlan (tesztelve).
2. **M2 – ügynök CLI-ből – kód kész (2026-11-29), éles mérés hátravan:** `python -m app.cli airecon <seed> --budget 10 --minutes 120`, költségmérő,
   leállás, elutasítás-kezelés, napló. Kipróbálás saját célpontokon (sadrobot.eu, labor). Itt mérjük ki az
   elutasítási arányt és a valódi költséget.
3. **M3 – gráf, összefoglaló, diff, anonimizálás – KÉSZ (2026-11-29).** Értesítés: csak a felületen.
4. **M4 – felület** (AI Recon menüpont, modern-dizájn).
5. **M5 – sadrobot – KÉSZ (2026-11-29, v0.14.0, saját kulcs Docker secretként):** kulcs Docker secretként (`read -s`-es setup-szkript), telepítés, ellenőrzés.

## 6. Nyitott kérdések

- (eldöntve 2026-11-29) Értesítés: csak a felületen, külső csatorna nincs.
