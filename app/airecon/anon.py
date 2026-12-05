"""AI Recon anonimizálás: az LLM-hez menő szövegben a szervezet azonosítói helyőrzőt kapnak.

- A seed domainek (és aldomainjeik) → `orgN.anon` (pl. api.example.com → api.org1.anon); a hostnév többi része
  megmarad, mert az ügynök a nevekből következtet (staging, admin, …).
- A márkanév (a seed domain első címkéje, ha legalább 4 betű) bárhol a szövegben → `ORGN` (pl. ASN-szervezetnévben).
- Nyilvános IPv4-címek → `198.18.x.y` (RFC 2544 tesztcím-tartomány, valódi célpont nem lehet). IPv6 változatlan.
- Visszafelé: az ügynök eszköz-bemeneteiben és a szövegeiben (jegyzet, találat, összefoglaló) a helyőrzők a valódi
  értékre cserélődnek. A napló és a riport mindig a valódi értéket tárolja; a térkép csak a memóriában él.
"""
from __future__ import annotations

import ipaddress
import re

from app.airecon.scope import normalize_target
from app.psl import registrable

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_FAKE_NET = ipaddress.ip_network("198.18.0.0/15")


_ORG_DOM = re.compile(r"\b[\w.-]*org\d+\.anon\b", re.I)


def _unmapped(ip: str) -> str:
    try:
        return "[unmapped IP]" if ipaddress.ip_address(ip) in _FAKE_NET else ip
    except ValueError:
        return ip


def base_domain(host: str) -> str:
    """Regisztrálható domain (Public Suffix-alapon): example.co.uk, nem `co.uk` (2026-12-05)."""
    return registrable(host)


class Anonymizer:
    def __init__(self, seeds: list[str], enabled: bool = True):
        self.enabled = enabled
        self._dom: list[tuple[str, str]] = []      # (valódi, helyőrző), hosszabb elöl
        self._brand: list[tuple[str, str]] = []
        self._ip: dict[str, str] = {}
        self._ip_rev: dict[str, str] = {}
        doms = sorted({base_domain(n[1]) for n in (normalize_target(s) for s in seeds) if n and n[0] == "host"})
        for i, d in enumerate(doms, 1):
            self._dom.append((d, f"org{i}.anon"))
            label = d.split(".")[0]
            if len(label) >= 4 and label.isalpha():
                self._brand.append((label, f"ORG{i}"))
        self._dom.sort(key=lambda x: -len(x[0]))

    # ------------------------------ kifelé ------------------------------
    def _fake_ip(self, ip: str) -> str:
        if ip not in self._ip:
            n = len(self._ip) + 1
            fake = str(_FAKE_NET.network_address + n)
            self._ip[ip], self._ip_rev[fake] = fake, ip
        return self._ip[ip]

    def _ip_sub(self, m: re.Match) -> str:
        s = m.group(0)
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            return s
        if not a.is_global or a in _FAKE_NET:
            return s
        return self._fake_ip(s)

    def out(self, text: str) -> str:
        """Valódi → helyőrző (az LLM-hez menő szövegre)."""
        if not self.enabled or not text:
            return text
        for real, ph in self._dom:
            text = re.sub(re.escape(real), ph, text, flags=re.I)
        # A márkanév csak önálló szóként cserélődik (betű/szám nem állhat mellette; kötőjel, aláhúzás, pont igen, így
        # az `examplecorp-prod` vödörnév maszkolódik, a `databank` közepe viszont nem lesz `dataORG1` – 2026-12-05).
        for real, ph in self._brand:
            text = re.sub(r"(?<![a-z0-9])" + re.escape(real) + r"(?![a-z0-9])", ph, text, flags=re.I)
        return _IPV4.sub(self._ip_sub, text)

    # ------------------------------ befelé ------------------------------
    def back(self, text: str) -> str:
        """Helyőrző → valódi (az LLM-től jövő szövegre)."""
        if not self.enabled or not text:
            return text
        for real, ph in self._dom:
            text = re.sub(re.escape(ph), real, text, flags=re.I)
        # A márka-helyőrzőt kis-/nagybetűtől függetlenül fordítjuk vissza: a felhő-tároló / kód / kapcsolódó-domain
        # eredmény kötőjeles, kisbetűs alakokat ad (org1-prod, org1-public), amit a nagybetűs str.replace nem talált
        # (2026-12-01). A `(?!\d)` miatt ORG1 nem eszi meg az ORG10… tokenek elejét.
        for real, ph in self._brand:
            text = re.sub(re.escape(ph) + r"(?!\d)", real, text, flags=re.I)
        # a modell néha nem létező helyőrzőt ír (2026-11-30: 198.18.0.11 egy riportban) → jelölve, nem ál-IP-ként
        text = _IPV4.sub(lambda m: self._ip_rev.get(m.group(0), _unmapped(m.group(0))), text)
        return _ORG_DOM.sub("[unmapped domain]", text)

    def back_obj(self, obj):
        """Eszköz-bemenet (dict/list/str) visszafejtése rekurzívan."""
        if isinstance(obj, str):
            return self.back(obj)
        if isinstance(obj, list):
            return [self.back_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.back_obj(v) for k, v in obj.items()}
        return obj
