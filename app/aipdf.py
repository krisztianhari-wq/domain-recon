"""AI Recon PDF (`focus=ai`): az /ai felület stílusában – Chakra Petch + IBM Plex Mono + Inter, cián/lila kiemelés,
sötét címlapsáv, gyűrűs mérők, súlyosság-sávos leletkártyák, valódi táblázatok az összefoglalóból.

Világos lapalap (nyomtatható). A betűk a `static/fonts/pdf/` TTF-jei (a woff2-kből, latin + latin-ext összefésülve).
"""
from __future__ import annotations

import html
import io
import os
import re
import time

from reportlab.graphics.shapes import Circle, Drawing, String, Wedge
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as _canvas
from reportlab.platypus import (Flowable, KeepTogether, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from app import ipgroup
from app.airecon import tools as rtools

E = html.escape
C = colors.HexColor
INK, INK2, MUTED = C("#0b1726"), C("#3d5170"), C("#6b7f9e")
ACCENT, ACCENT2 = C("#0891b2"), C("#6d28d9")
LINE, PANEL, HEAD = C("#d5e3ee"), C("#f4f8fc"), C("#e8f1f8")
NAVY, NAVY2, CYAN, VIOLET = C("#05080f"), C("#0c1425"), C("#38e8ff"), C("#a78bfa")
SEV = {"critical": C("#e11d63"), "high": C("#ea580c"), "medium": C("#c58a00"), "low": C("#0891b2"), "info": C("#64748b")}
SEV_TXT = {**SEV, "medium": C("#9a6a00"), "high": C("#c2410c")}   # szövegnek sötétebb árnyalat (kontraszt)
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
OK, BAD = C("#059669"), C("#e11d63")

PAGE_W, PAGE_H = A4
M = 16 * mm
W = PAGE_W - 2 * M
BAND_H = 64 * mm

_FONT_DIR = os.path.join(os.path.dirname(__file__), "static", "fonts", "pdf")
_FONTS = {"D": "ChakraPetch-700", "D6": "ChakraPetch-600", "T": "Inter-400", "TB": "Inter-600",
          "Mo": "IBMPlexMono-400", "MoB": "IBMPlexMono-500"}
_CMAP: set[int] = set()

L10N = {
    "hu": {"sub": "Külső támadási felület – AI-elemzés", "hosts": "Hostok", "find": "AI-leletek", "budget": "Keret",
           "time": "Idő", "alive": "él", "scanned": "szkennelve", "of": "/", "min": "perc",
           "s_find": "Fő megállapítások", "s_scan": "Szkenner-leletek (kritikus és magas)",
           "s_scan_note": "Verzió- és banner-alapú egyezés, nem kihasználás; az ügynök értékelése a megállapításoknál.",
           "s_sum": "Elemzés", "s_sum_note": "Az AI-ügynök összefoglalója (angol).",
           "s_cov": "Lefedettség", "s_cov_note": "Host × ellenőrzés: kész / hiba / kihagyva szabály vagy keret miatt / nem értelmezett.",
           "s_diff": "Változás az előző futáshoz", "s_inv": "Leltár", "s_run": "Futás adatai",
           "new": "új host", "gone": "eltűnt", "changed": "változott", "notres": "nem szkennelve újra",
           "nochange": "Nincs változás az előző futáshoz képest.", "prev": "Előző futás",
           "c_host": "Host", "c_ip": "IP", "c_net": "Hálózat", "c_ports": "Portok", "c_f": "Lelet",
           "c_sev": "Súly", "c_find": "Lelet", "c_cve": "CVE", "c_intel": "KEV / EPSS",
           "dead": "Nem élő hostok", "cdn": "CDN/felhő", "cdn_note": "CDN/felhő = a hatókör-szabály miatt nincs portscan", "sc_review": "ellenőrizendő: nincs tulajdon-bizonyíték", "sc_passive": "csak passzív (lookalike)", "sc_from": "eredet", "noscan": "nem szkennelt",
           "k_model": "Modell", "k_effort": "Erőfeszítés", "k_depth": "Max. mélység", "k_anon": "Anonimizálás",
           "k_tok": "Tokenek (be / ki / cache olvasás / írás)", "k_agents": "Ügynökök", "k_calls": "Eszközhívások",
           "k_status": "Állapot", "k_run": "Futás", "k_period": "Időszak", "yes": "be", "no": "ki",
           "page": "oldal", "foot": "sadrobot · domain-recon · csak engedélyezett célpontra",
           "none": "Az ügynök nem rögzített külön megállapítást.", "silent": "nem válaszol"},
    "en": {"sub": "External attack surface – AI assessment", "hosts": "Hosts", "find": "AI findings", "budget": "Budget",
           "time": "Time", "alive": "alive", "scanned": "scanned", "of": "/", "min": "min",
           "s_find": "Key findings", "s_scan": "Scanner findings (critical and high)",
           "s_scan_note": "Version- and banner-based matches, not exploitation; the agent's rating is in the key findings.",
           "s_sum": "Assessment", "s_sum_note": "Summary written by the AI agent.",
           "s_cov": "Coverage", "s_cov_note": "Host x check: done / error / skipped by rule or budget / not applicable.",
           "s_diff": "Changes since the previous run", "s_inv": "Inventory", "s_run": "Run details",
           "new": "new hosts", "gone": "gone", "changed": "changed", "notres": "not rescanned",
           "nochange": "No changes since the previous run.", "prev": "Previous run",
           "c_host": "Host", "c_ip": "IP", "c_net": "Network", "c_ports": "Ports", "c_f": "Find.",
           "c_sev": "Sev.", "c_find": "Finding", "c_cve": "CVE", "c_intel": "KEV / EPSS",
           "dead": "Hosts not alive", "cdn": "CDN/cloud", "cdn_note": "CDN/cloud = no port scan by scope rule", "sc_review": "review: no ownership evidence", "sc_passive": "passive only (lookalike)", "sc_from": "provenance", "noscan": "not scanned",
           "k_model": "Model", "k_effort": "Effort", "k_depth": "Max depth", "k_anon": "Anonymisation",
           "k_tok": "Tokens (in / out / cache read / write)", "k_agents": "Agents", "k_calls": "Tool calls",
           "k_status": "Status", "k_run": "Run", "k_period": "Period", "yes": "on", "no": "off",
           "page": "page", "foot": "sadrobot · domain-recon · authorised targets only",
           "none": "The agent recorded no separate findings.", "silent": "silent"},
}

_REPL = {"→": "->", "←": "<-", "≥": ">=", "≤": "<=", "✓": "OK", "✔": "OK", "✗": "x", "⚠": "!", "≈": "~", "↔": "<->"}


def _fonts() -> None:
    if _CMAP:
        return
    for key, name in _FONTS.items():
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, os.path.join(_FONT_DIR, name + ".ttf")))
    from reportlab.lib.fonts import addMapping
    addMapping("Inter-400", 0, 0, "Inter-400"); addMapping("Inter-400", 1, 0, "Inter-600")
    addMapping("Inter-400", 0, 1, "Inter-400"); addMapping("Inter-400", 1, 1, "Inter-600")
    _CMAP.update(pdfmetrics.getFont("Inter-400").face.charToGlyph.keys())


def _t(s) -> str:
    """Szöveg → a betűkészletben meglévő karakterek (a hiányzót ASCII-megfelelőre cseréli vagy elhagyja)."""
    s = "" if s is None else str(s)
    for a, b in _REPL.items():
        s = s.replace(a, b)
    return "".join(ch if ord(ch) in _CMAP or ch in "\n\t" else "" for ch in s)


def _inline(s: str) -> str:
    """Escape + **félkövér** + `kód` → reportlab-markup."""
    s = E(_t(s))
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    return re.sub(r"`([^`]+)`", r'<font name="IBMPlexMono-400" color="#0e5f78">\1</font>', s)


def _st(name, font="Inter-400", size=9, lead=None, color=INK, **kw):
    return ParagraphStyle(name, fontName=font, fontSize=size, leading=lead or size * 1.38, textColor=color, **kw)


def _styles():
    return {
        "n": _st("n", size=9.2, lead=13.4, spaceAfter=4, allowWidows=0),
        "sm": _st("sm", size=8, lead=11, color=MUTED),
        "ev": _st("ev", size=8.1, lead=11.4, color=INK2),
        "ft": _st("ft", "Inter-600", 9.6, 12.8),
        "h2": _st("h2", "ChakraPetch-700", 12.5, 15, spaceBefore=8, spaceAfter=4),
        "h3": _st("h3", "ChakraPetch-600", 10.5, 13, color=INK2, spaceBefore=6, spaceAfter=3),
        "mono": _st("mono", "IBMPlexMono-400", 7.4, 9.4, color=INK2),
        "monob": _st("monob", "IBMPlexMono-500", 7.6, 9.6, color=INK),
        "th": _st("th", "ChakraPetch-600", 7, 9, color=MUTED),
        "td": _st("td", size=7.9, lead=10.4),
        "tdb": _st("tdb", "Inter-600", 7.9, 10.4),
        "li": _st("li", size=9.2, lead=13.2),
        "chip": _st("chip", "ChakraPetch-700", 7, 8.4),
    }


# ---------------------------------------------------------------- oldalkeret
class _Canvas(_canvas.Canvas):
    """Oldalszám „x / y” formában: az oldalakat a mentésig gyűjti."""

    def __init__(self, *a, **kw):
        self._meta = kw.pop("meta")
        super().__init__(*a, **kw)
        self._pages = []

    def showPage(self):
        self._pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        n = len(self._pages)
        for st in self._pages:
            self.__dict__.update(st)
            self._chrome(n)
            super().showPage()
        super().save()

    def _chrome(self, total: int):
        m = self._meta
        pg = self._pageNumber
        if pg == 1:
            _cover(self, m)
        else:
            self.setFillColor(ACCENT); self.rect(M, PAGE_H - 11 * mm, 2.2 * mm, 2.2 * mm, stroke=0, fill=1)
            self.setFont("ChakraPetch-600", 7.6); self.setFillColor(INK)
            self.drawString(M + 4 * mm, PAGE_H - 10.6 * mm, _t(f"AI RECON  //  {m['title']}"))
            self.setFont("IBMPlexMono-400", 7); self.setFillColor(MUTED)
            self.drawRightString(PAGE_W - M, PAGE_H - 10.6 * mm, _t(m["run_id"]))
            self.setStrokeColor(LINE); self.setLineWidth(0.5)
            self.line(M, PAGE_H - 13 * mm, PAGE_W - M, PAGE_H - 13 * mm)
        self.setStrokeColor(LINE); self.setLineWidth(0.5)
        self.line(M, 12 * mm, PAGE_W - M, 12 * mm)
        self.setFont("Inter-400", 7); self.setFillColor(MUTED)
        self.drawString(M, 8 * mm, _t(m["foot"]))
        self.setFont("IBMPlexMono-400", 7)
        self.drawRightString(PAGE_W - M, 8 * mm, f"{m['page']} {pg:02d} / {total:02d}")


def _cover(c, m):
    top = PAGE_H - BAND_H
    c.setFillColor(NAVY); c.rect(0, top, PAGE_W, BAND_H, stroke=0, fill=1)
    # rács
    c.setStrokeColor(CYAN); c.setStrokeAlpha(0.07); c.setLineWidth(0.4)
    step = 7 * mm
    x = 0
    while x < PAGE_W:
        c.line(x, top, x, PAGE_H); x += step
    y = top
    while y < PAGE_H:
        c.line(0, y, PAGE_W, y); y += step
    # radar-ívek jobbra
    cx, cy = PAGE_W - 30 * mm, top + BAND_H * 0.48
    c.setLineWidth(0.8)
    for i, r in enumerate((10, 18, 26, 34, 42)):
        c.setStrokeAlpha(0.10 + 0.05 * (5 - i)); c.circle(cx, cy, r * mm, stroke=1, fill=0)
    c.setStrokeAlpha(0.18); c.line(cx - 44 * mm, cy, cx + 44 * mm, cy); c.line(cx, cy - 44 * mm, cx, cy + 44 * mm)
    c.setStrokeAlpha(0.55); c.setLineWidth(1.2)
    c.line(cx, cy, cx + 30 * mm, cy + 30 * mm)
    c.setStrokeAlpha(1)
    for dx, dy, col in m["blips"]:
        c.setFillColor(col); c.setFillAlpha(0.9); c.circle(cx + dx * mm, cy + dy * mm, 1.3 * mm, stroke=0, fill=1)
        c.setFillAlpha(0.25); c.circle(cx + dx * mm, cy + dy * mm, 2.8 * mm, stroke=0, fill=1)
    c.setFillAlpha(1)
    # kiemelő sáv alul
    c.setFillColor(CYAN); c.rect(0, top, PAGE_W * 0.62, 0.9 * mm, stroke=0, fill=1)
    c.setFillColor(VIOLET); c.rect(PAGE_W * 0.62, top, PAGE_W * 0.38, 0.9 * mm, stroke=0, fill=1)
    # szöveg
    c.setFillColor(CYAN); c.setFont("IBMPlexMono-500", 7.6)
    c.drawString(M, PAGE_H - 14 * mm, "SADROBOT  //  AI RECON")
    c.setFillColor(colors.white)
    size = 26 if len(m["title"]) <= 26 else max(15, 26 - (len(m["title"]) - 26) * 0.6)
    c.setFont("ChakraPetch-700", size); c.drawString(M, PAGE_H - 29 * mm, _t(m["title"]))
    c.setFillColor(C("#a9bbd6")); c.setFont("ChakraPetch-600", 11.5)
    c.drawString(M, PAGE_H - 37 * mm, _t(m["sub"]))
    c.setFont("IBMPlexMono-400", 8); c.setFillColor(C("#c3d2e6"))
    c.drawString(M, PAGE_H - 46 * mm, _t(m["line1"]))
    c.drawString(M, PAGE_H - 50.5 * mm, _t(m["line2"]))
    # státusz-chip
    st, col = m["status"]
    c.setFont("ChakraPetch-700", 7.5)
    w = c.stringWidth(st, "ChakraPetch-700", 7.5) + 6 * mm
    c.setFillColor(col); c.setFillAlpha(0.16); c.roundRect(M, PAGE_H - 59 * mm, w, 5.2 * mm, 1.2 * mm, stroke=0, fill=1)
    c.setFillAlpha(1); c.setStrokeColor(col); c.setLineWidth(0.7)
    c.roundRect(M, PAGE_H - 59 * mm, w, 5.2 * mm, 1.2 * mm, stroke=1, fill=0)
    c.setFillColor(col); c.drawString(M + 3 * mm, PAGE_H - 57.2 * mm, st)


# ---------------------------------------------------------------- építőelemek
class _Section(Flowable):
    """Szakaszcím: cián blokk + sorszám (mono) + cím (Chakra) + vékony vonal."""

    def __init__(self, num: int, title: str, note: str = "", keep: bool = True):
        super().__init__()
        self.num, self.title, self.note = num, title, note
        self.height = (15 if note else 11) * mm
        # a cím ne maradjon árván a lap alján; nagy, tördelhető táblánál ne (különben az egész új lapra ugrik)
        self.keepWithNext = keep

    def wrap(self, aw, ah):
        self.width = aw
        return aw, self.height

    def draw(self):
        c = self.canv
        y = self.height - 7 * mm
        c.setFillColor(ACCENT); c.rect(0, y - 0.6 * mm, 1.4 * mm, 6 * mm, stroke=0, fill=1)
        c.setFont("IBMPlexMono-500", 8); c.setFillColor(ACCENT)
        c.drawString(4 * mm, y + 0.9 * mm, f"{self.num:02d}")
        c.setFont("ChakraPetch-700", 14); c.setFillColor(INK)
        c.drawString(11 * mm, y + 0.6 * mm, _t(self.title).upper())
        c.setStrokeColor(LINE); c.setLineWidth(0.6)
        c.line(0, y - 2.4 * mm, self.width, y - 2.4 * mm)
        c.setStrokeColor(ACCENT); c.setLineWidth(1.2)
        c.line(0, y - 2.4 * mm, 24 * mm, y - 2.4 * mm)
        if self.note:
            c.setFont("Inter-400", 7.8); c.setFillColor(MUTED)
            c.drawString(0, y - 7 * mm, _t(self.note))


def _ring(value_frac: float, big: str, label: str, sub: str, col, segments=None) -> Drawing:
    w, h = W / 4, 44 * mm
    d = Drawing(w, h)
    cx, cy, r, th = w / 2, h - 19 * mm, 13.5 * mm, 2.6 * mm
    d.add(Circle(cx, cy, r - th / 2, strokeColor=HEAD, strokeWidth=th, fillColor=None))
    if segments:
        tot = sum(n for n, _ in segments) or 1
        start = 90.0
        for n, scol in segments:
            if n <= 0:
                continue
            ang = 360.0 * n / tot
            d.add(Wedge(cx, cy, r, start - ang + 0.8, start, radius1=r - th, fillColor=scol, strokeColor=None))
            start -= ang
    elif value_frac > 0:
        f = min(max(value_frac, 0.0), 1.0)
        d.add(Wedge(cx, cy, r, 90 - 360 * f + (0.01 if f >= 1 else 0), 90, radius1=r - th, fillColor=col, strokeColor=None))
    d.add(String(cx, cy - 2.6 * mm, big, fontName="ChakraPetch-700", fontSize=17 if len(big) <= 5 else 13,
                 fillColor=INK, textAnchor="middle"))
    d.add(String(cx, 7.6 * mm, label.upper(), fontName="ChakraPetch-600", fontSize=7.6, fillColor=ACCENT,
                 textAnchor="middle"))
    d.add(String(cx, 3.4 * mm, sub, fontName="IBMPlexMono-500", fontSize=7.4, fillColor=INK2, textAnchor="middle"))
    return d


def _chip(sev: str, S) -> Paragraph:
    col = SEV_TXT.get(sev, SEV["info"])
    return Paragraph(f'<font color="{col.hexval().replace("0x", "#")}">{E((sev or "info").upper())}</font>', S["chip"])


def _hex(col) -> str:
    return col.hexval().replace("0x", "#")


def _names(f: dict, S, lang: str) -> Paragraph:
    """Összevont sor host-cellája: egy névnél a név, többnél „1 IP · 150 név” + IP és néhány minta-név."""
    if len(f.get("names") or []) <= 1:
        return Paragraph(E(_t(f.get("host") or "")), S["mono"])
    ips = ", ".join(f["ips"][:2]) + (f" +{len(f['ips']) - 2}" if len(f["ips"]) > 2 else "")
    return Paragraph(f'<font name="IBMPlexMono-500">{E(ipgroup.label(f, lang))}</font><br/>'
                     f'<font size="6.8" color="#6b7f9e">{E(_t(ips))}<br/>{E(_t(ipgroup.sample(f, 2)))}</font>', S["mono"])


def _card(f: dict, S, lang: str = "hu") -> KeepTogether:
    sev = f.get("severity") or "info"
    col = SEV.get(sev, SEV["info"])
    multi = len(f.get("names") or []) > 1
    who = (f'{ipgroup.label(f, lang)} · {", ".join(f["ips"][:3])}' if multi else f.get("host") or "")
    head = Paragraph(f'<font name="ChakraPetch-700" color="{_hex(SEV_TXT.get(sev, col))}">{E(sev.upper())}</font>'
                     f'&nbsp;&nbsp;&nbsp;<font name="IBMPlexMono-500" size="8.4" color="#0b1726">{E(_t(who))}</font>',
                     _st("ch", "ChakraPetch-700", 8.6, 11))
    body = [head, Spacer(1, 1.2 * mm), Paragraph(_inline(f.get("title") or ""), S["ft"])]
    if multi:
        body += [Spacer(1, 0.6 * mm), Paragraph(E(_t(ipgroup.sample(f, 6))), S["ev"])]
    if f.get("evidence"):
        body += [Spacer(1, 1 * mm), Paragraph(_inline(f["evidence"]), S["ev"])]
    if f.get("evidence_ids"):        # az AI-lelet kötelező hivatkozása a futás eszköz-eredményeire (E1, E2, …)
        body += [Spacer(1, 0.6 * mm), Paragraph(E("ref: " + ", ".join(map(str, f["evidence_ids"][:8]))), S["ev"])]
    t = Table([["", body]], colWidths=[1.6 * mm, W - 1.6 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), col), ("BACKGROUND", (1, 0), (1, 0), PANEL),
                           ("LEFTPADDING", (0, 0), (0, 0), 0), ("RIGHTPADDING", (0, 0), (0, 0), 0),
                           ("LEFTPADDING", (1, 0), (1, 0), 4 * mm), ("RIGHTPADDING", (1, 0), (1, 0), 4 * mm),
                           ("TOPPADDING", (0, 0), (-1, -1), 2.8 * mm), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.8 * mm),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return KeepTogether([t, Spacer(1, 2.4 * mm)])


def _grid(rows, widths, head=True, zebra=True) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
    st = [("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("TOPPADDING", (0, 0), (-1, -1), 1.6 * mm), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.6 * mm),
          ("LEFTPADDING", (0, 0), (-1, -1), 2 * mm), ("RIGHTPADDING", (0, 0), (-1, -1), 2 * mm),
          ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]
    if head:
        st += [("BACKGROUND", (0, 0), (-1, 0), HEAD), ("LINEBELOW", (0, 0), (-1, 0), 0.9, ACCENT)]
    if zebra:
        for i in range(1 if head else 0, len(rows)):
            if (i % 2 == 0) == head:
                st.append(("BACKGROUND", (0, i), (-1, i), PANEL))
    t.setStyle(TableStyle(st))
    return t


def _md_table(lines: list[str], S) -> Table | None:
    rows = [[c.strip() for c in ln.strip().strip("|").split("|")] for ln in lines
            if not set(ln.strip()) <= set("|-: ")]
    if not rows:
        return None
    n = max(len(r) for r in rows)
    rows = [r + [""] * (n - len(r)) for r in rows]
    # oszlopszélesség: átlagos szöveghossz alapján, szűk oszlopnak minimum
    avg = [max(3, sum(len(r[i]) for r in rows) / len(rows)) for i in range(n)]
    avg = [min(a, 90) for a in avg]
    tot = sum(avg)
    longest = [max((len(w_) for r in rows for w_ in r[i].replace("**", "").split()), default=3) for i in range(n)]
    minw = [min(62 * mm, max(9 * mm, lw * 4.6 + 4 * mm)) for lw in longest]
    if sum(minw) >= W:
        widths = [w_ * W / sum(minw) for w_ in minw]
    else:                                   # a minimumok felett maradó hely a szöveghossz arányában
        widths = [minw[i] + (W - sum(minw)) * avg[i] / tot for i in range(n)]
    out = [[Paragraph(E(_t(c)).upper(), S["th"]) for c in rows[0]]]
    out += [[Paragraph(_inline(c), S["td"]) for c in r] for r in rows[1:]]
    return _grid(out, widths)


def _summary(md: str, S) -> list:
    """Az ügynök Markdownja → flowable-ök (címek, felsorolás, bekezdés, táblázat). Az első H1-et kihagyja (a címlap adja)."""
    out, bullets, table = [], [], []
    first_h1 = True

    def flush():
        nonlocal bullets, table
        if bullets:
            for lvl, b in bullets:              # beágyazott felsorolás: szintenként beljebb, más jellel
                st = _st(f"li{lvl}", size=9.2 - lvl * 0.5, lead=13.2 - lvl * 0.6, color=INK if not lvl else INK2,
                         leftIndent=(5 + 5 * lvl) * mm, bulletIndent=(1 + 5 * lvl) * mm, spaceAfter=1.6, allowWidows=0,
                         bulletFontName="Inter-600", bulletColor=ACCENT if not lvl else MUTED)
                out.append(Paragraph(_inline(b), st, bulletText="•" if not lvl else "–"))
            out.append(Spacer(1, 2 * mm))
            bullets = []
        if table:
            t = _md_table(table, S)
            if t is not None:
                out.extend([Spacer(1, 1 * mm), t, Spacer(1, 3 * mm)])
            table = []

    for raw in (md or "").splitlines():
        line = raw.strip()
        if line.startswith("|"):
            if bullets:
                flush()
            table.append(line)
            continue
        if table:
            flush()
        if not line:
            flush()
            continue
        if line.startswith("#"):
            flush()
            lvl = len(line) - len(line.lstrip("#"))
            text = line.lstrip("#").strip()
            if lvl == 1 and first_h1:
                first_h1 = False
                continue
            out.append(Paragraph(_inline(text), S["h2"] if lvl <= 2 else S["h3"]))
        elif line[:2] in ("- ", "* ") or re.match(r"^\d+[.)] ", line):
            lvl = min(2, (len(raw) - len(raw.lstrip(" "))) // 2)
            bullets.append((lvl, line[2:].strip() if line[:2] in ("- ", "* ") else re.sub(r"^\d+[.)] ", "", line)))
        else:
            flush()
            out.append(Paragraph(_inline(line), S["n"]))
    flush()
    return out


def _hostgrid(names: list[str], S, cols: int = 3) -> Table:
    """Hostnevek rácsban (oszloponként felülről lefelé), egy sorra vágva."""
    cw = W / cols
    per = -(-len(names) // cols)
    data = []
    for i in range(per):
        row = []
        for c in range(cols):
            k = c * per + i
            row.append(Paragraph(E(_fit(names[k], "IBMPlexMono-400", 7.4, cw - 4 * mm)) if k < len(names) else "", S["mono"]))
        data.append(row)
    t = Table(data, colWidths=[cw] * cols)
    t.setStyle(TableStyle([("TOPPADDING", (0, 0), (-1, -1), 0.6 * mm), ("BOTTOMPADDING", (0, 0), (-1, -1), 0.6 * mm),
                           ("LEFTPADDING", (0, 0), (-1, -1), 0), ("LINEBELOW", (0, 0), (-1, -1), 0.3, LINE)]))
    return t


def _kv(rows, S) -> Table:
    data = [[Paragraph(E(_t(k)).upper(), S["th"]), Paragraph(_inline(v), S["td"])] for k, v in rows]
    return _grid(data, [64 * mm, W - 64 * mm], head=False, zebra=True)


def _fit(s: str, font: str, size: float, width: float) -> str:
    """Egy sorra vágja (…-lel), ha nem fér ki."""
    s = _t(s)
    if pdfmetrics.stringWidth(s, font, size) <= width:
        return s
    while s and pdfmetrics.stringWidth(s + "…", font, size) > width:
        s = s[:-1]
    return s.rstrip() + "…"


def _dur(sec) -> str:
    try:
        return f"{float(sec) / 60:.1f}"
    except (TypeError, ValueError):
        return "—"


def _dt(ep) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(int(ep)))
    except (TypeError, ValueError):
        return "—"


# ---------------------------------------------------------------- riport
def scope_note(r: dict, L: dict) -> tuple[str, str]:
    """Hatókör-eredet a leltár-sorhoz (app/airecon/scope.py): (jelölés, teljes sor). A bizonyíték nélküli és a
    lookalike host jelölést kap; az eredet-lista minden hostnál látszik."""
    sc = r.get("scope")
    tag = L["sc_review"] if sc == "manual_approval_required" else L["sc_passive"] if sc == "passive_only" else ""
    prov = ", ".join(r.get("provenance") or [])
    return tag, " · ".join(x for x in (tag, f'{L["sc_from"]}: {prov}' if prov else "") if x)


def build(scan: dict, hosts: list[dict], lang: str = "hu") -> bytes:
    _fonts()
    L = L10N.get(lang, L10N["hu"])
    S = _styles()
    ai = scan.get("ai") or {}
    seeds = ai.get("seeds") or [scan.get("domain") or ""]
    title = ", ".join(seeds)
    run_id = ai.get("id") or scan.get("id") or ""
    started, finished = ai.get("started") or scan.get("created"), ai.get("finished")
    dur = (finished - started) if (started and finished) else None
    minutes = (ai.get("opts") or {}).get("minutes")
    budget, spent = float(ai.get("budget_usd") or 0), float(ai.get("spent_usd") or 0)
    status = ai.get("status") or "?"
    st_col = {"done": OK, "partial": SEV["medium"], "canceled": SEV["medium"], "error": BAD}.get(status, ACCENT)

    alive = [h for h in hosts if h.get("alive")]
    scanned = [h for h in alive if h.get("scanned")]
    # IP-szintű összevonás: egy IP sok hostnevén ugyanaz a lelet egy kártya / egy sor
    concl = ipgroup.rollup(ai.get("conclusions") or [], hosts, per_ip=True)
    sevn = {s: sum(1 for f in concl if f.get("severity") == s) for s in SEV}
    scanner = ipgroup.rollup(ipgroup.scanner_items(hosts, rtools._findings, ("critical", "high")), hosts)

    # radar-pontok a címlapra: a leletek súlyossága szerint, determinisztikus elrendezés
    blips = []
    for i, f in enumerate(concl[:9]):
        ang = (i * 137.5) % 360
        rr = 12 + (i * 7) % 28
        import math
        blips.append((rr * math.cos(math.radians(ang)), rr * math.sin(math.radians(ang)) * 0.9,
                      SEV.get(f.get("severity"), CYAN)))
    meta = {"title": title, "run_id": run_id, "sub": L["sub"], "page": L["page"], "foot": L["foot"],
            "status": (status.upper(), st_col), "blips": blips,
            "line1": f"{run_id}  ·  {ai.get('model') or ''}  ·  {_dt(started)}" + (f" – {_dt(finished)[11:]}" if finished else ""),
            "line2": f"{len(hosts)} hosts  ·  {len(alive)} {L['alive']}  ·  {len(scanned)} {L['scanned']}  ·  "
                     f"USD {spent:.2f}" + (f"  ·  {_dur(dur)} {L['min']}" if dur else "")}

    story: list = [Spacer(1, BAND_H - 16 * mm + 4 * mm)]
    rings = Table([[
        _ring(len(scanned) / len(alive) if alive else 0, str(len(alive)), L["hosts"],
              f"{len(scanned)}/{len(alive)} {L['scanned']}", ACCENT),
        _ring(0, str(len(concl)), L["find"],
              f"C{sevn['critical']} H{sevn['high']} M{sevn['medium']} L{sevn['low'] + sevn['info']}", ACCENT,
              segments=[(sevn[s], SEV[s]) for s in SEV] if concl else None),
        _ring(spent / budget if budget else 0, f"${spent:.2f}", L["budget"], f"{L['of']} ${budget:.2f}" if budget else "—",
              ACCENT2),
        _ring((dur / 60) / minutes if (dur and minutes) else 0, _dur(dur) if dur else "—", L["time"],
              f"{L['of']} {minutes:.0f} {L['min']}" if minutes else L["min"], ACCENT2),
    ]], colWidths=[W / 4] * 4)
    rings.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.6, LINE),
                               ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                               ("TOPPADDING", (0, 0), (-1, -1), 2 * mm), ("BOTTOMPADDING", (0, 0), (-1, -1), 1 * mm),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0)]))
    story += [rings, Spacer(1, 6 * mm)]

    n = 0
    n += 1
    story.append(_Section(n, L["s_find"]))
    story += [_card(f, S, lang) for f in concl] or [Paragraph(E(L["none"]), S["sm"])]

    if scanner:
        n += 1
        story += [Spacer(1, 7 * mm), _Section(n, L["s_scan"], L["s_scan_note"])]
        rows = [[Paragraph(E(x).upper(), S["th"]) for x in (L["c_sev"], L["c_host"], L["c_find"], L["c_cve"], L["c_intel"])]]
        for f in scanner:
            intel = " · ".join(x for x in ("KEV" if f.get("kev") else "",
                                           f"{float(f['epss']):.2f}" if f.get("epss") is not None else "") if x)
            rows.append([_chip(f["severity"], S), _names(f, S, lang),
                         Paragraph(_inline(f.get("title") or f.get("id") or ""), S["td"]),
                         Paragraph(E(_t(f.get("cve") or "—")), S["mono"]),
                         Paragraph(f'<font color="{_hex(BAD)}">{E(intel)}</font>' if f.get("kev") else E(intel or "—"),
                                   S["monob"])])
        story.append(_grid(rows, [17 * mm, 62 * mm, W - 17 * mm - 62 * mm - 29 * mm - 21 * mm, 29 * mm, 21 * mm]))

    if ai.get("summary"):
        n += 1
        story += [Spacer(1, 7 * mm), _Section(n, L["s_sum"], L["s_sum_note"])]
        story += _summary(ai["summary"], S)

    cm = ai.get("coverage")
    if cm and cm.get("rows"):
        from app.airecon import coverage as C
        n += 1
        story += [Spacer(1, 7 * mm), _Section(n, L["s_cov"], f'{cm.get("n_hosts", len(cm["rows"]))} hosts · {L["s_cov_note"]}', keep=False)]
        trows = [[Paragraph(E(x).upper(), S["th"]) for x in C.TABLE_HEAD]]
        trows += [[Paragraph(E(_t(str(v))), S["mono"] if i == 0 else S["td"]) for i, v in enumerate(r)] for r in C.table_rows(cm)]
        story.append(_grid(trows, [34 * mm] + [(W - 34 * mm) / 6] * 6))
        gr = C.gap_rows(cm)
        if gr:
            story.append(Spacer(1, 3 * mm))
            rows = [[Paragraph(E(L["c_host"]).upper(), S["th"]), Paragraph("GAPS", S["th"])]]
            rows += [[Paragraph(E(_t(h)), S["mono"]), Paragraph(E(_t(t)), S["td"])] for h, t in gr]
            story.append(_grid(rows, [60 * mm, W - 60 * mm]))

    diff = ai.get("diff")
    if diff is not None and ai.get("prev_run"):
        n += 1
        story += [Spacer(1, 7 * mm), _Section(n, L["s_diff"], f'{L["prev"]}: {ai["prev_run"]}')]
        if diff.get("empty") and not diff.get("not_rescanned"):
            story.append(Paragraph(E(L["nochange"]), S["sm"]))
        else:
            ch = diff.get("changed") or {}
            stats = [(L["new"], len(diff.get("new_hosts") or []), OK), (L["gone"], len(diff.get("gone_hosts") or []), BAD),
                     (L["changed"], len(ch), SEV["medium"]), (L["notres"], len(diff.get("not_rescanned") or []), MUTED)]
            cells = [Paragraph(f'<font name="ChakraPetch-700" size="16" color="{_hex(c)}">{v}</font><br/>'
                               f'<font name="ChakraPetch-600" size="7" color="#6b7f9e">{E(k.upper())}</font>',
                               _st("dk", size=8, lead=17)) for k, v, c in stats]
            dt = Table([cells], colWidths=[W / 4] * 4)
            dt.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, LINE), ("INNERGRID", (0, 0), (-1, -1), 0.6, LINE),
                                    ("TOPPADDING", (0, 0), (-1, -1), 2.4 * mm), ("BOTTOMPADDING", (0, 0), (-1, -1), 2 * mm),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 3.5 * mm)]))
            story += [dt, Spacer(1, 3 * mm)]
            for key, lab in (("new_hosts", L["new"]), ("gone_hosts", L["gone"])):
                if diff.get(key):
                    story.append(Paragraph(E(lab.upper()) + f" ({len(diff[key])})", S["th"]))
                    story.append(_hostgrid(diff[key], S))
                    story.append(Spacer(1, 3 * mm))
            if ch:
                rows = [[Paragraph(E(L["c_host"]).upper(), S["th"]), Paragraph(E(L["changed"]).upper(), S["th"])]]
                for h, c in sorted(ch.items()):
                    parts = []
                    for k, v in c.items():
                        parts.append(f"{k.replace('_', ' ')}: " + (", ".join(map(str, v)) if isinstance(v, list) else str(v)))
                    rows.append([Paragraph(E(_t(h)), S["mono"]), Paragraph(E(_t("  ·  ".join(parts))), S["td"])])
                story.append(_grid(rows, [60 * mm, W - 60 * mm]))

    # leltár: élő hostok, a leletesek elöl
    n += 1
    story += [Spacer(1, 7 * mm), _Section(n, L["s_inv"], f"{len(alive)} {L['alive']} · {len(scanned)} {L['scanned']} · {L['cdn_note']}", keep=False)]
    rows = [[Paragraph(E(x).upper(), S["th"]) for x in (L["c_host"], L["c_ip"], L["c_net"], L["c_ports"], L["c_f"])]]
    inv = sorted(alive, key=lambda h: (-len(rtools._findings(h)), h["host"]))
    for h in inv:
        r = rtools._row(h)
        fs = rtools._findings(h)
        worst = min((SEV_ORDER.get(f.get("severity"), 5) for f in fs), default=9)
        wcol = [s for s, o in SEV_ORDER.items() if o == worst]
        ports = ", ".join(map(str, r["ports"]))
        if r["silent_ports"]:
            ports += (" · " if ports else "") + f'({", ".join(map(str, r["silent_ports"]))} {L["silent"]})'
        if not r["scanned"]:
            ports = ports or (L["cdn"] if r.get("cdn_cloud") else L["noscan"])
        org = (r.get("org") or "").split(" - ", 1)[-1].strip()      # „AS-NÉV - Szervezet, CC” → a szervezet
        net = " ".join(x for x in (f"AS{r['asn']}" if r.get("asn") else "", org) if x)
        fcell = (f'<font name="ChakraPetch-700" color="{_hex(SEV[wcol[0]])}">{len(fs)}</font>' if fs and wcol
                 else '<font color="#b5c3d3">—</font>')
        ips = sorted(h.get("ips") or [], key=lambda x: ":" in x)
        ipcell = (ips[0] + (f" +{len(ips) - 1}" if len(ips) > 1 else "")) if ips else "—"
        if ":" in ipcell:
            ipcell = _fit(ipcell, "IBMPlexMono-400", 7.4, 29 * mm)
        tag, sub = scope_note(r, L)
        hcell = E(_t(r["host"])) + (f'<br/><font size="6.4" color="{"#8a5a00" if tag else "#7a8797"}">{E(_t(sub))}</font>'
                                     if sub else "")
        rows.append([Paragraph(hcell, S["monob"] if fs else S["mono"]),
                     Paragraph(E(_t(ipcell)), S["mono"]),
                     Paragraph(E(_fit(net, "Inter-400", 7.9, 34 * mm)), S["td"]),
                     Paragraph(E(_t(ports)), S["mono"]),
                     Paragraph(fcell, _st("fc", size=8, alignment=1))])
    story.append(_grid(rows, [57 * mm, 31 * mm, 38 * mm, W - 57 * mm - 31 * mm - 38 * mm - 14 * mm, 14 * mm]))
    dead = sorted(h["host"] for h in hosts if not h.get("alive"))
    if dead:
        story += [Spacer(1, 3 * mm),
                  Paragraph(f'<font name="ChakraPetch-600" color="#3d5170">{E(L["dead"].upper())} ({len(dead)})</font>'
                            f'&nbsp;&nbsp;' + E(_t("  ·  ".join(dead))), S["mono"])]

    n += 1
    tok = ai.get("tokens") or {}
    opts = ai.get("opts") or {}
    kv = [(L["k_run"], f"`{run_id}`"), (L["k_status"], status), (L["k_model"], ai.get("model") or "—"),
          (L["k_period"], f"{_dt(started)} – {_dt(finished)}" + (f" ({_dur(dur)} {L['min']})" if dur else "")),
          (L["budget"], f"USD {spent:.2f} / {budget:.2f}")]
    if opts:
        kv += [(L["k_effort"], str(opts.get("effort") or "—")), (L["k_depth"], str(opts.get("max_depth") or "—")),
               (L["k_anon"], L["yes"] if opts.get("anon") else L["no"])]
        if opts.get("clean"):
            kv.append(("Clean run" if L["yes"] == "on" else "Tiszta futás", L["yes"]))
    if ai.get("agents"):
        kv.append((L["k_agents"], str(ai["agents"])))
    if ai.get("tool_calls") is not None:
        kv.append((L["k_calls"], str(ai["tool_calls"])))
    if tok:
        kv.append((L["k_tok"], " / ".join(f"{int(tok.get(k) or 0):,}".replace(",", " ")
                                        for k in ("input", "output", "cache_read", "cache_write"))))
    story += [Spacer(1, 7 * mm), KeepTogether([_Section(n, L["s_run"]), _kv(kv, S)])]

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=18 * mm, bottomMargin=17 * mm, leftMargin=M, rightMargin=M,
                            title=f"AI Recon — {title}", author="sadrobot · domain-recon")
    doc.build(story, canvasmaker=lambda *a, **kw: _Canvas(*a, meta=meta, **kw))
    return buf.getvalue()
