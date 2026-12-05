"""Minimális beépített Public Suffix lista: a regisztrálható domain (eTLD+1) megállapításához.

Nem a teljes publicsuffix.org lista (az külön függőség és frissítés volna), csak a gyakori kétszintű ICANN-utótagok,
amelyeknél az „utolsó két címke” szabály rossz (example.co.uk → `co.uk` lenne). Ami nincs a listán, arra az utolsó két
címke marad a szabály. Bővíthető: egy sor = egy utótag.
"""
from __future__ import annotations

_MULTI = """
co.uk org.uk ac.uk gov.uk ltd.uk plc.uk me.uk net.uk sch.uk nhs.uk police.uk
com.au net.au org.au edu.au gov.au asn.au id.au
co.nz org.nz net.nz govt.nz ac.nz
co.jp ne.jp or.jp ac.jp go.jp ad.jp ed.jp gr.jp lg.jp
co.kr or.kr ne.kr go.kr ac.kr re.kr
com.cn net.cn org.cn gov.cn edu.cn ac.cn
com.hk net.hk org.hk gov.hk edu.hk
com.tw net.tw org.tw gov.tw edu.tw
com.sg net.sg org.sg gov.sg edu.sg
com.my net.my org.my gov.my edu.my
co.in net.in org.in gov.in ac.in firm.in gen.in ind.in
co.id or.id ac.id go.id web.id
co.th or.th ac.th go.th in.th
com.vn net.vn org.vn gov.vn edu.vn
com.ph net.ph org.ph gov.ph edu.ph
com.pk net.pk org.pk gov.pk edu.pk
co.il org.il net.il ac.il gov.il muni.il
com.tr net.tr org.tr gov.tr edu.tr gen.tr biz.tr av.tr bel.tr
co.za org.za net.za gov.za ac.za web.za
com.ng org.ng gov.ng edu.ng
co.ke or.ke go.ke ac.ke
com.eg org.eg gov.eg edu.eg
com.sa net.sa org.sa gov.sa edu.sa
com.br net.br org.br gov.br edu.br art.br eco.br
com.ar net.ar org.ar gob.ar gov.ar edu.ar
com.mx net.mx org.mx gob.mx edu.mx
com.co net.co org.co gov.co edu.co
com.pe net.pe org.pe gob.pe edu.pe
com.ve net.ve org.ve gob.ve
co.ve com.uy org.uy gub.uy edu.uy com.ec gob.ec com.bo com.py
com.ua net.ua org.ua gov.ua edu.ua in.ua kiev.ua
com.ru net.ru org.ru msk.ru spb.ru
com.pl net.pl org.pl gov.pl edu.pl waw.pl
co.hu org.hu info.hu priv.hu tm.hu sport.hu agrar.hu film.hu bolt.hu
com.ro org.ro info.ro nt.ro
com.gr net.gr org.gr gov.gr edu.gr
com.cy net.cy org.cy gov.cy ac.cy
com.mt net.mt org.mt gov.mt edu.mt
co.at or.at gv.at ac.at
com.es nom.es org.es gob.es edu.es
com.pt org.pt gov.pt edu.pt
co.it gov.it edu.it
gouv.fr asso.fr com.fr nom.fr
co.no priv.no
co.ae net.ae org.ae gov.ae ac.ae
com.qa org.qa gov.qa edu.qa
com.kw org.kw gov.kw edu.kw
com.lb org.lb gov.lb edu.lb
com.jo org.jo gov.jo edu.jo
""".split()

MULTI_SUFFIXES = frozenset(_MULTI)


def registrable(host: str) -> str:
    """A regisztrálható domain: example.co.uk → example.co.uk, api.example.com → example.com.

    Ha a host maga egy utótag (co.uk), azt adja vissza változatlanul."""
    parts = (host or "").lower().strip().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
