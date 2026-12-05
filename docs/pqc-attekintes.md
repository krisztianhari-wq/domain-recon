# Kvantumállóság (PQC) – áttekintés és javaslat

Állapot: 2026-12-05, a `main` ág forrása alapján. A megvalósításról Krisz dönt.

> **Frissítés (2026-12-05):** a **P1 pontok (1–3) elkészültek** (még nincs commitolva/kiadva). Az 1. fejezet a P1 előtti
> állapotot írja le. Ami változott: minden nyitott TLS-port mérése (max. 6/host, `pq.others`), külön `auth` jelzés a
> tanúsítványra (weak = RSA <2048 / MD5 / SHA-1), SLH-DSA OID-ok, az ismeretlen OID `unknown` lett, DNSSEC-algoritmus és
> -kulcsméret (DS + DNSKEY), összesítés a riportokban, XLSX `PQ (TLS)` oszlop, egy bekezdés az AI Recon promptjában,
> `tests/test_pqscan.py`. Közben kiderült egy régi hiba: az **RSA-kulcsméret sosem jelent meg** (a DER-ben a belső
> SEQUENCE nem volt kibontva) – javítva. A P2/P3 pontok változatlanul nyitottak.

> **Frissítés (2026-12-05, PQC II.):** elkészült: böngészőszerű próba (X25519MLKEM768 + x25519, valódi formátumú ML-KEM-768
> kulccsal, a szerver kulcsrészének mérete ellenőrizve), új verdiktek (`pq_supported` = támogatja, de nem ezt választja;
> `classical_negotiated`; `unknown` = nem eldönthető), „nincs PQ” csak kifejezett elutasítás + TLS 1.3 kontroll után,
> kompozit ML-DSA / HashSLH-DSA / HashML-DSA OID-ok, SSH KEXINIT (`app/sshscan.py`), STARTTLS (SMTP 25/587, IMAP 143, POP3 110),
> javítási útmutató leletenként (`pqscan.ADVICE`, KEMtrail FINDINGS-link). Tesztek: `tests/test_pqscan2.py`. Nyitott: PQ DNSSEC,
> DKIM-kulcs (3. fázis), a hibrid-csoportok külön próbája (SecP256r1MLKEM768 stb.), IMAPS/SMTPS mellett a 465/993/995 már TLS-portként megy.

## 1. Mit vizsgál ma a domain-recon?

Egyetlen ponton vizsgál: **a hostonként egy TLS-port kulcscseréjét és tanúsítványát** (`app/pqscan.py`).

| Hol | Mit csinál |
|---|---|
| `app/pqscan.py:22-27` | PQ-csoportok listája: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, a tiszta MLKEM512/768/1024 és a régi Kyber-draftok, valamint a klasszikus csoportok. |
| `app/pqscan.py:39-58`, `71-102` | Kézzel épített TLS 1.3 ClientHello üres `key_share`-rel, csak PQ-csoportokat kínál. Ha a HelloRetryRequest PQ-csoportot választ, a szerver tud PQ kulcscserét. Nem kell hozzá PQC-könyvtár. |
| `app/pqscan.py:207-218` | Ha nincs PQ: böngészőszerű klasszikus ajánlat (x25519 kulccsal), majd tartalék. A kimenet TLS 1.3-csoport, „ECDHE/RSA” (TLS 1.2) vagy ismeretlen. |
| `app/pqscan.py:136-185` | A tanúsítvány DER-jének feldolgozása stdlibbel: kulcstípus (RSA/ECDSA+görbe/Ed25519/Ed448/ML-DSA-44/65/87), RSA-modulus bitben, aláírási algoritmus. |
| `app/pqscan.py:227-234` | Verdikt: `hybrid` / `classical` / `unknown`. **Csak a kulcscseréből** számol, a tanúsítvány nem számít bele. |
| `app/engine.py:547-555` | Az aktív fázis hostonként **egy** TLS-portot mér (a 443-at, ha nyitva van, különben a `TLS_PORTS` első nyitott portját). Az eredmény a `pq` mezőbe kerül (`app/engine.py:93`). |
| `app/ports.py:48` | `TLS_PORTS` (443, 8443, 465, 993, 995, 636, …). A STARTTLS-es portok (25, 587, 143, 110) nincsenek benne. |
| `app/report.py:224-226` | JSON-export: `quantum` {verdict, key_exchange, certificate}. |
| `app/report.py:428-444` | Markdown-riport: „Kvantum-reziliencia (TLS)” sor hostonként. |
| `app/report.py:740-742`, `757-759`, `881-891` | HTML-riport, HU/EN szövegek. |
| `app/report.py:1196-1203` | PDF-riport, hostonként. |
| `app/static/app.js:700-713`, `app/static/i18n.js:64,154,271,291` | Felület: jelvény (`good`/`warn`) és magyarázó tooltip (HNDL). |
| AI Recon: `app/airecon/tools.py:106-113`, `239-250` | A `port_scan` a klasszikus `run_active`-ot hívja, így a `pq` mező kitöltődik, a `host_details` pedig nyersen visszaadja. **Máshol nincs PQ az AI Reconban**: a rendszerprompt és a záró riport szakaszai (`app/airecon/agent.py:141-145`) nem említik, az `app/aipdf.py` nem jeleníti meg. |

**Vannak kapcsolódó adatok, amelyeket ma nem értékel PQ-szempontból:**
- `app/enrich.py:62-65`, `88` – lekéri a DS-rekordot, de csak `dnssec = bool(ds)` lesz belőle. Az algoritmust a `app/netchecks.py:110-112` kiolvassa, aztán eldobja.
- `app/enrich.py:54`, `76-83` – a DKIM-nél csak azt nézi, létezik-e a selector. A kulcstípust (`k=`) és a kulcsméretet (`p=`) nem.
- `app/fingerprint.py:25-43` – az SSH-bannert olvassa (verzió, CVE: `app/cvescan.py:482-526`), a KEXINIT listát nem.
- `app/oidccheck.py:88-98` – az OIDC `id_token_signing_alg_values_supported` listájában csak a `none` és a `HS*` értékekre figyel.
- `app/discovery.py:42` – a `.well-known/jwks.json` csak útvonal-felfedezés, a tartalmát nem elemzi.
- `app/ports.py:28,31` – az IKE (500) és az OpenVPN (1194) csak portnévként szerepel. UDP-t nem szkennel (TCP-connect a döntés).

**Apró eltérések a meglévő ellenőrzésben:**
- A `CLAUDE.md:57` szerint a SPHINCS+ is PQ-ként számít, de a `_KEY_OID`/`_SIG_OID` táblákban (`app/pqscan.py:136-152`) **nincs SLH-DSA OID**. Ráadásul az ismeretlen OID alapértéke `classical`, így egy SLH-DSA-s vagy kompozit (ML-DSA+ECDSA) cert hamisan klasszikusnak látszana.
- ECDSA-nál nincs kulcsméret, csak a görbe neve. Ez elég, de a riport ezt nem mondja ki.
- A tiszta MLKEM (512/513/514) is `hybrid` verdiktet kap. A szöveg („hibrid ML-KEM”) ilyenkor pontatlan, de a biztonsági üzenet helyes.
- A `pqscan`-nek nincs unit tesztje (`tests/` alatt nincs `pqscan`/`classify_cert` hivatkozás).
- A riportokban nincs összesítés (pl. „12/40 TLS-host kínál PQ kulcscserét”), és az XLSX-ben sincs PQ-oszlop.

## 2. Hol volna még értelme? (prioritással)

A „passzív” itt azt jelenti: csak nyilvános DNS vagy egy szabványos, hitelesítés nélküli kézfogás, amilyet minden kliens végez. „Aktív” = új kapcsolat a célponthoz (a meglévő TLS-próbához hasonló terhelés).

### P1 – kis munka, jól magyarázható

**1. TLS: több port és a tanúsítvány a verdiktben**
- A mostani `assess()` futtatása **minden** nyitott `TLS_PORTS` portra, ne csak egyre (pl. a 443 PQ, de a 993/IMAPS vagy a 8443-as admin-felület nem).
- A tanúsítvány kerüljön bele egy második jelzésbe: „titkosság: PQ/klasszikus” és „hitelesítés: klasszikus (RSA <3072 → gyenge már ma is)”. Az RSA-1024/2048 és az SHA-1 aláírás ma is jelezhető, kvantum nélkül.
- A hiányzó SLH-DSA OID-ok felvétele (2.16.840.1.101.3.4.3.20–31), és az ismeretlen OID kerüljön `unknown`-ba, ne `classical`-ba.
- Mérés: a meglévő ClientHello/HRR-technika és a cert-lekérés. Aktív, de 1–3 rövid kapcsolat portonként. Nem kell hozzá új könyvtár.

**2. DNSSEC-algoritmus (DS + DNSKEY)**
- A DS algoritmusa már a kezünkben van (`app/netchecks.py:110-112`). Ki kell írni: 8/RSASHA256, 13/ECDSAP256, 15/Ed25519 = klasszikus; 5/7 (RSASHA1) és 1/3/6 = elavult, ezt már ma is érdemes jelezni. PQ DNSSEC-algoritmus még nincs szabványosítva: ezt a riport mondja ki, ne pontozza hiánynak.
- A DNSKEY (typ 48) lekérésével kulcsméret is mérhető (RSA-modulus a ZSK/KSK-ban).
- Mérés: **teljesen passzív**, a rekurzív feloldón keresztül (`netchecks.dns_query`, új QTYPE: DNSKEY=48).

**3. Riportszövegek és összesítés**
- A klasszikus riportban apex-szintű összesítés: PQ-arány a TLS-hostok között, a cert-kulcsok eloszlása, DNSSEC-algoritmus. Plusz XLSX-oszlop.
- AI Recon: a rendszerprompt egy mondatban nevezze meg a `pq` mezőt, a záró riport „Recommended actions” részében pedig legyen PQ-migrációs pont, ha a mért adat indokolja. Kitalált adat nélkül: csak a mért `pq` mezőből.
- Mérés: nincs új mérés, csak a meglévő adat feldolgozása.

### P2 – közepes munka, gyakori célpont

**4. SSH kulcscsere (sntrup761 / mlkem768)**
- Az SSH-szerver a saját bannere után KEXINIT-et küld, miután megkapta a kliens bannerét. Ebben benne van a `kex_algorithms` lista: `sntrup761x25519-sha512(@openssh.com)`, `mlkem768x25519-sha256`. Ugyanígy a `server_host_key_algorithms` (ssh-ed25519, rsa-sha2-*, ecdsa-*) is kiolvasható.
- Mérés: TCP-kapcsolat a 22-es (vagy a felismert SSH-) portra → saját `SSH-2.0-…` banner küldése → a szerver KEXINIT csomagjának (nem titkosított, 20-as üzenettípus) beolvasása → bontás. Hitelesítés és kulcscsere nincs. **Aktív, de egy szabványos kliens első két lépése**, kb. annyi, mint a mostani bannerolvasás. Nem kell könyvtár (a csomag formátuma egyszerű: hossz, padding, name-list-ek).
- Jól beköthető a `fingerprint.grab_banner` mellé, és az OpenSSH-verzió (`cvescan`) mellé is kontextust ad (≥9.0: sntrup761 alapból, ≥9.9: mlkem768).

**5. STARTTLS-es levelezőportok (25/587/143/110)**
- A levél-MX-ek forgalmát ugyanúgy lehallgathatják (HNDL), és itt gyakran régebbi a TLS-stack.
- Mérés: SMTP `EHLO` + `STARTTLS`, IMAP `a STARTTLS`, POP3 `STLS`, utána ugyanaz a nyers ClientHello. Aktív, protokollonként pár sor. Csak akkor fusson, ha a port nyitott, és a profil engedi.

**6. DKIM-kulcsok**
- A megtalált selectoroknál a `k=` (rsa / ed25519) és a `p=` hossza (RSA-modulus bitben: 1024 vs 2048) kiolvasható. Az 1024 bites RSA-DKIM ma is gyenge. A DKIM-nél nincs PQ-algoritmus, ezért itt a „kriptó-agilitás” a mérhető dolog: van-e Ed25519-es második selector.
- Mérés: **passzív**, a már lekért TXT-rekordból (`app/enrich.py:76-83`). A nem triviális selectorneveket nem találjuk meg, ezt a riportnak ki kell mondania.

### P3 – szűk haszon vagy nehéz mérés

**7. JWT/JWKS**
- Ha az OIDC-metaadat (`app/oidccheck.py`) megvan, a `jwks_uri` letöltésével a kulcsok `kty`/`alg`/`crv` és RSA-méret kiolvasható. Az `ML-DSA` JOSE-azonosítók még tervezetek, ezért a jelzés: klasszikus kulcs, RSA <2048, és az `alg_values_supported` lista.
- Mérés: egy nyilvános GET a `jwks_uri`-ra (amit a metaadat maga hirdet). Passzív jellegű (nyilvános, hitelesítés nélkül), egy HTTP-kérés. SSRF-védelem: ugyanaz a host vagy az issuer domainje legyen, mint a meglévő ellenőrzéseknél.

**8. VPN/IKE (IKEv2, RFC 9370 – ML-KEM pótlólagos kulcscsere)**
- Az IKEv2 UDP/500-on fut, a projekt viszont tudatosan csak TCP-connectet használ (`CLAUDE.md` – Döntések). Méréshez IKE_SA_INIT kellene a „Additional Key Exchange” transzformokkal. A válasz megmutatja, elfogadja-e a szerver. Ez aktív, UDP, és sok tűzfal/IDS támadásnak veszi.
- Javaslat: most ne. Ha mégis kell, külön, alapból kikapcsolt opció legyen, és első lépésként csak az legyen kimondva, hogy „VPN-végpont (500/4500/1194/443-SSLVPN) látszik, PQ-állapota nem mérhető passzívan”. Az SSL-VPN-ek (443-on) már ma is átmennek a TLS-próbán.

**9. S/MIME**
- A domainből nem mérhető (a tanúsítványok a levelekben vagy címtárban vannak). Legfeljebb SMIMEA DNS-rekord (typ 53) a `_smimecert` alatt, ami ritka. Most nem javaslom.

## 3. Összefoglaló táblázat

| # | Terület | Prioritás | Passzív? | Új kapcsolat / lekérdezés |
|---|---|---|---|---|
| 1 | TLS több porton + cert a verdiktben + SLH-DSA OID | P1 | nem (de már ma is fut) | meglévő ClientHello/HRR, portonként |
| 2 | DNSSEC-algoritmus | P1 | **igen** | DS (megvan) + DNSKEY |
| 3 | Riport-összesítés, XLSX, AI Recon-prompt | P1 | **igen** | nincs |
| 4 | SSH KEXINIT (sntrup761 / mlkem768) | P2 | nem (könnyű aktív) | banner + saját banner → KEXINIT |
| 5 | STARTTLS (SMTP/IMAP/POP3) | P2 | nem | STARTTLS + ClientHello |
| 6 | DKIM-kulcstípus és -méret | P2 | **igen** | meglévő TXT |
| 7 | JWKS-kulcsok | P3 | igen (nyilvános GET) | `jwks_uri` letöltése |
| 8 | IKEv2 (RFC 9370) | P3 | nem (UDP, aktív) | IKE_SA_INIT – most ne |
| 9 | S/MIME | – | – | domainből nem mérhető |

Javasolt sorrend, ha Krisz jóváhagyja: előbb **1 + 2 + 3** (meglévő adat és technika, gyors eredmény), utána a **4** (SSH: a leggyakoribb nem-webes port, és jól magyarázható). Mindegyikhez kell egy hálózat nélküli unit teszt hamis válaszokkal, ahogy a `tests/test_netchecks.py` csinálja.
