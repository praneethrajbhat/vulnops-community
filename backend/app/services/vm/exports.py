"""
Client-ready files (spec section 9): Excel lists, CSVs, ZIPs and PowerPoint decks.

Builders here are pure: they take rows already scoped and calculated by the
API layer (the same functions the pages use) and return bytes. Every text cell
written to Excel or CSV goes through `safe()`, so values from scans or users
can never be read as spreadsheet formulas (CSV / formula injection).
"""
import csv
import io
import zipfile
from collections import defaultdict
from datetime import date, datetime
from typing import Iterable, Optional

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from app.services.vm import scoring

XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"
ZIP = "application/zip"
CSV = "text/csv; charset=utf-8"

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n", "＝", "＋", "－", "＠")


def safe(v):
    """Neutralise spreadsheet formulas in text (OWASP CSV injection guidance):
    a text value starting with = + - @ tab or CR gets a leading apostrophe."""
    if isinstance(v, str) and v.startswith(_FORMULA_START):
        return "'" + v
    return v


def _cell(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, datetime):
        return v.replace(tzinfo=None)
    if isinstance(v, date):
        return v
    if isinstance(v, (list, tuple, set)):
        return safe(", ".join(str(x) for x in v))
    if isinstance(v, dict):
        return safe(", ".join(f"{k}: {x}" for k, x in v.items()))
    return safe(str(v))[:32000]


_HEAD_FILL = PatternFill("solid", fgColor="1F3A5F")
_HEAD_FONT = Font(bold=True, color="FFFFFF")


def add_sheet(wb: Workbook, title: str, headers: list, rows: Iterable[list], widths: Optional[dict] = None,
              wrap: Iterable[int] = ()):
    title = "".join(ch for ch in title if ch not in '[]:*?/\\')[:31] or "Sheet"
    if len(wb.worksheets) == 1 and wb.worksheets[0].title == "Sheet" and not wb.worksheets[0]._cells:
        ws = wb.worksheets[0]
        ws.title = title
    else:
        ws = wb.create_sheet(title)
    ws.append([_cell(h) for h in headers])
    for c in ws[1]:
        c.fill, c.font = _HEAD_FILL, _HEAD_FONT
        c.alignment = Alignment(vertical="center")
    wrap = set(wrap)
    n = 1
    for r in rows:
        ws.append([_cell(v) for v in r])
        n += 1
        for i in wrap:
            ws.cell(row=n, column=i + 1).alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "A2"
    if n > 1:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{n}"
    for i, h in enumerate(headers):
        w = (widths or {}).get(h) or min(60, max(10, len(str(h)) + 2))
        ws.column_dimensions[get_column_letter(i + 1)].width = w
    for i in range(len(headers)):
        for row in ws.iter_rows(min_row=2, min_col=i + 1, max_col=i + 1):
            for c in row:
                if isinstance(c.value, date):
                    c.number_format = "yyyy-mm-dd"
    return ws


def to_bytes(wb: Workbook) -> bytes:
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def zip_files(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def to_csv(headers: list, rows: Iterable[list]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([safe(h) for h in headers])
    for r in rows:
        w.writerow(["" if v is None else _cell(v) if not isinstance(v, (date, datetime)) else v.isoformat()
                    for v in r])
    return ("﻿" + buf.getvalue()).encode("utf-8")


def file_name(org: str, what: str, codes: list, host_type: Optional[str], ext: str, day: Optional[date] = None) -> str:
    """e.g. example-vulnerability-history-cloud-ops-server.csv."""
    parts = [org, what] + [c.lower() for c in codes]
    type_name = {"S": "server", "D": "desktop", "O": "others"}.get(host_type)
    if type_name:
        parts.append(type_name)
    if day:
        parts.append(day.isoformat())
    clean = "-".join("".join(ch if ch.isalnum() else "-" for ch in p.lower()).strip("-") for p in parts if p)
    while "--" in clean:
        clean = clean.replace("--", "-")
    return f"{clean}.{ext}"


# ── Excel of vulnerabilities (spec 9: one row per asset) ──────────────────
ASSET_HEADERS = ["Asset", "IP Address", "# Vulns", "Vulnerabilities to Remediate", "Estate", "Host type",
                 "High priority", "Critical", "High", "Who fixes"]
FINDING_HEADERS = ["Estate", "Asset", "IP Address", "FQDN", "OS", "Host type", "Plugin ID", "Plugin name",
                   "Severity", "CVSS", "VPR", "EPSS", "CISA KEV", "Exploit available", "CVEs", "Port", "State",
                   "Status", "Reason", "First seen", "Last seen", "Last fixed", "Age starts", "Age (days)",
                   "High priority", "Priority", "Who fixes"]


def _plugin_line(r: dict) -> str:
    tags = [t for t, on in (("high priority", r.get("high_priority")), ("exploitable", r.get("exploit") or r.get("kev")))
            if on]
    return f"{r['plugin_id']} {r.get('plugin_name') or ''}" + (f" ({', '.join(tags)})" if tags else "")


def asset_rows(rows: list) -> list:
    """Group open findings per asset; high-priority and exploitable plugins first."""
    by = defaultdict(list)
    for r in rows:
        by[(r["estate_id"], r["asset_id"])].append(r)
    out = []
    for (_, _), rs in by.items():
        rs.sort(key=lambda r: (not r.get("high_priority"), not (r.get("exploit") or r.get("kev")),
                               scoring.CLASSES.index(r["severity"]) if r["severity"] in scoring.CLASSES else 9,
                               r["plugin_id"]))
        f = rs[0]
        out.append([f["host"], f.get("ipv4"), len(rs), "\n".join(_plugin_line(r) for r in rs),
                    f.get("estate_code"), {"S": "Server", "D": "Desktop", "O": "Other"}.get(f["host_type"], "Other"),
                    sum(1 for r in rs if r.get("high_priority")), sum(1 for r in rs if r["severity"] == "Critical"),
                    sum(1 for r in rs if r["severity"] == "High"), f.get("fixer")])
    out.sort(key=lambda a: (-a[6], -a[7], -a[8], -a[2], str(a[0])))
    return out


def finding_rows(rows: list) -> list:
    return [[r.get("estate_code"), r["host"], r.get("ipv4"), r.get("fqdn"), r.get("os"),
             {"S": "Server", "D": "Desktop", "O": "Other"}.get(r["host_type"], "Other"), r["plugin_id"], r.get("plugin_name"), r["severity"],
             r.get("cvss"), r.get("vpr"), r.get("epss"), bool(r.get("kev")), bool(r.get("exploit")), r.get("cves"),
             r.get("port"), r.get("state"), r.get("status"), r.get("reason"), r.get("first_seen"), r.get("last_seen"),
             r.get("last_fixed"), r.get("sla_start"), r.get("age"), bool(r.get("high_priority")), r.get("priority"), r.get("fixer")] for r in rows]


def vulnerability_workbook(groups: dict, title: str = "Vulnerabilities") -> bytes:
    """groups: sheet label -> rows. Each label gets an asset sheet (spec layout)
    and a one-row-per-finding sheet."""
    wb = Workbook()
    for label, rows in groups.items():
        add_sheet(wb, f"{label} assets" if len(groups) > 1 else title, ASSET_HEADERS, asset_rows(rows),
                  widths={"Asset": 24, "Vulnerabilities to Remediate": 90, "IP Address": 16}, wrap=[3])
        add_sheet(wb, f"{label} findings" if len(groups) > 1 else "Findings", FINDING_HEADERS, finding_rows(rows),
                  widths={"Plugin name": 50, "Asset": 24, "Reason": 30, "CVEs": 30})
    if not groups:
        add_sheet(wb, title, ASSET_HEADERS, [])
    return to_bytes(wb)


# ── PowerPoint decks (spec 8.2 Client meeting decks) ──────────────────────
def _pptx():
    from pptx import Presentation
    from pptx.chart.data import CategoryChartData
    from pptx.dml.color import RGBColor
    from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
    from pptx.util import Emu, Inches, Pt
    return Presentation, CategoryChartData, RGBColor, XL_CHART_TYPE, XL_LEGEND_POSITION, Emu, Inches, Pt


class Deck:
    """Small wrapper over python-pptx with the VulnOps look (16:9)."""

    NAVY, GREY, RED, AMBER, GREEN = "1F3A5F", "5B6575", "C0392B", "D68910", "1E8449"

    def __init__(self):
        (self.Presentation, self.ChartData, self.RGB, self.CT, self.LEG, self.Emu, self.In,
         self.Pt) = _pptx()
        self.prs = self.Presentation()
        self.prs.slide_width, self.prs.slide_height = self.In(13.333), self.In(7.5)
        self.blank = self.prs.slide_layouts[6]

    def _text(self, slide, x, y, w, h, text, size=14, bold=False, color=None, align=None):
        tb = slide.shapes.add_textbox(self.In(x), self.In(y), self.In(w), self.In(h))
        tf = tb.text_frame
        tf.word_wrap = True
        lines = text if isinstance(text, list) else [text]
        for i, line in enumerate(lines):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.text = str(line)
            p.font.size, p.font.bold = self.Pt(size), bold
            p.font.color.rgb = self.RGB.from_string(color or "222222")
            if align:
                p.alignment = align
        return tb

    def slide(self, title: str, subtitle: Optional[str] = None):
        s = self.prs.slides.add_slide(self.blank)
        bar = s.shapes.add_shape(1, 0, 0, self.prs.slide_width, self.In(0.9))
        bar.fill.solid()
        bar.fill.fore_color.rgb = self.RGB.from_string(self.NAVY)
        bar.line.fill.background()
        self._text(s, 0.4, 0.15, 12, 0.6, title, 24, True, "FFFFFF")
        if subtitle:
            self._text(s, 0.4, 0.95, 12.5, 0.4, subtitle, 12, False, self.GREY)
        return s

    def title_slide(self, title: str, lines: list):
        s = self.prs.slides.add_slide(self.blank)
        bg = s.shapes.add_shape(1, 0, 0, self.prs.slide_width, self.prs.slide_height)
        bg.fill.solid()
        bg.fill.fore_color.rgb = self.RGB.from_string(self.NAVY)
        bg.line.fill.background()
        self._text(s, 0.8, 2.4, 11.5, 1.2, title, 40, True, "FFFFFF")
        self._text(s, 0.8, 3.7, 11.5, 2, lines, 18, False, "DDE6F0")
        return s

    def kpis(self, s, items: list, y: float = 1.45):
        w = 12.4 / max(1, len(items))
        for i, (label, value, tone) in enumerate(items):
            x = 0.45 + i * w
            box = s.shapes.add_shape(1, self.In(x), self.In(y), self.In(w - 0.15), self.In(1.15))
            box.fill.solid()
            box.fill.fore_color.rgb = self.RGB.from_string("F4F6F9")
            box.line.color.rgb = self.RGB.from_string("D5DBE3")
            color = {"danger": self.RED, "warning": self.AMBER, "good": self.GREEN}.get(tone, self.NAVY)
            self._text(s, x + 0.1, y + 0.05, w - 0.35, 0.6, "-" if value is None else f"{value:,}" if isinstance(value, int) else str(value), 26, True, color)
            self._text(s, x + 0.1, y + 0.68, w - 0.35, 0.4, label, 11, False, self.GREY)

    def table(self, s, headers: list, rows: list, x=0.45, y=2.8, w=12.4, row_h=0.32, font=11):
        rows = rows or [["No data"] + [""] * (len(headers) - 1)]
        shape = s.shapes.add_table(len(rows) + 1, len(headers), self.In(x), self.In(y), self.In(w),
                                   self.In(row_h * (len(rows) + 1)))
        t = shape.table
        for j, h in enumerate(headers):
            c = t.cell(0, j)
            c.text = str(h)
            c.text_frame.paragraphs[0].font.size, c.text_frame.paragraphs[0].font.bold = self.Pt(font), True
        for i, r in enumerate(rows, start=1):
            for j, v in enumerate(r):
                c = t.cell(i, j)
                c.text = "" if v is None else str(v)
                c.text_frame.paragraphs[0].font.size = self.Pt(font)
        return t

    def bars(self, s, categories: list, series: dict, x, y, w, h, title: Optional[str] = None, stacked=False,
             line=False):
        cd = self.ChartData()
        cd.categories = [str(c) for c in categories] or ["-"]
        for name, vals in series.items():
            cd.add_series(name, [v or 0 for v in vals] or [0])
        kind = self.CT.LINE_MARKERS if line else (self.CT.COLUMN_STACKED if stacked else self.CT.COLUMN_CLUSTERED)
        ch = s.shapes.add_chart(kind, self.In(x), self.In(y), self.In(w), self.In(h), cd).chart
        ch.has_legend = len(series) > 1
        if ch.has_legend:
            ch.legend.position, ch.legend.include_in_layout = self.LEG.BOTTOM, False
        if title:
            ch.has_title = True
            ch.chart_title.text_frame.text = title
            ch.chart_title.text_frame.paragraphs[0].font.size = self.Pt(12)
        ch.font.size = self.Pt(10)
        return ch

    def bullets(self, s, x, y, w, h, heading: str, lines: list):
        self._text(s, x, y, w, 0.4, heading, 14, True, self.NAVY)
        self._text(s, x, y + 0.42, w, h - 0.42, lines or ["Nothing recorded for this period."], 12)

    def save(self) -> bytes:
        buf = io.BytesIO()
        self.prs.save(buf)
        return buf.getvalue()
