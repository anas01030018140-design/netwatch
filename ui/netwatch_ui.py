#!/usr/bin/env python3
"""NetWatch - desktop UI (PySide6 / Qt6), modern dashboard layout. Reads the collector's SQLite database."""
from __future__ import annotations

import csv
import faulthandler
import functools
import json
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
sys.path.insert(0, str(HERE))

from PySide6.QtCore import QObject, QPoint, QPointF, QRectF, Qt, QTimer, Signal, qInstallMessageHandler
from PySide6.QtGui import (QBrush, QColor, QFont, QFontDatabase, QFontMetrics, QIcon, QLinearGradient, QPainter,
                           QPainterPath, QPen)
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QFileDialog, QGridLayout, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QMainWindow, QMenu, QMessageBox,
                               QPushButton, QSizePolicy, QStackedWidget, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

import netlogic as nl
from database import SEC_QUERY_MAX_SPAN, SEC_RETENTION, Database

# ============================================================================== themes
class Theme:
    def __init__(self, name, dark, **kw):
        self.name, self.dark = name, dark
        self.__dict__.update(kw)


THEMES = {t.name: t for t in (
    Theme("Pearl Light", False, bg="#f5f7fa", header="#fbfcfe", bottom="#ffffff", surface="#ffffff",
          border="#dfe4ec", sep="#e3e7ee", text="#2b303b", muted="#8b919d", nav_text="#5d6676",
          accent="#2f6fe4", accent_bg="#dce8fb", seg_sel="#6aa5f7", down="#f6cf0b", up="#f2a3cf",
          base="#ff8c42", tl_bg="#e6f6f7", tl_dim="#8fa3ad", track="#e4e8f0", track_sel="#c7d3ef",
          handle="#ffffff"),
    Theme("OLED Black", True, bg="#000000", header="#050507", bottom="#050507", surface="#0f0f12",
          border="#1e1e24", sep="#1a1a1f", text="#ececf1", muted="#85858f", nav_text="#9a9aa6",
          accent="#ff2d4a", accent_bg="#1d060b", seg_sel="#ff2d4a", down="#ff2d4a", up="#ffc233",
          base="#ff6b35", tl_bg="#0b0b0e", tl_dim="#000000", track="#1a1a1f", track_sel="#4a1620",
          handle="#f0f0f5"),
    Theme("Midnight Blue", True, bg="#0b1020", header="#0d1429", bottom="#0d1429", surface="#151d38",
          border="#222d50", sep="#1b2542", text="#dfe6ff", muted="#7c88ad", nav_text="#93a0c8",
          accent="#6a95ff", accent_bg="#172450", seg_sel="#4d7cff", down="#4cc9f0", up="#f72585",
          base="#7209b7", tl_bg="#0f1731", tl_dim="#050810", track="#1b2542", track_sel="#2c4388",
          handle="#e6ecff"),
    Theme("Mystic Dusk", True, bg="#14101f", header="#181327", bottom="#181327", surface="#201a33",
          border="#2e2547", sep="#261e3c", text="#e7e1f6", muted="#9086b0", nav_text="#a99fc9",
          accent="#b79bff", accent_bg="#2b2050", seg_sel="#8f6bff", down="#ffb454", up="#ff7aa8",
          base="#7c4dff", tl_bg="#1b152c", tl_dim="#0a0712", track="#261e3c", track_sel="#46358a",
          handle="#eee9fb"),
    Theme("Abyss Teal", True, bg="#0a1517", header="#0c1a1d", bottom="#0c1a1d", surface="#12262a",
          border="#1c3a3f", sep="#16302f", text="#d8eded", muted="#6f9598", nav_text="#88b0b3",
          accent="#3ddbc0", accent_bg="#0f332f", seg_sel="#1fb9a1", down="#5eead4", up="#fb7185",
          base="#0e7490", tl_bg="#0e1e21", tl_dim="#04090a", track="#16302f", track_sel="#1d6b64",
          handle="#e2f6f4"),
    Theme("Slate Fog", True, bg="#1c1f26", header="#20242c", bottom="#20242c", surface="#282d37",
          border="#363c48", sep="#2e343f", text="#d0d6e1", muted="#8b94a5", nav_text="#a0a9ba",
          accent="#8ab4f8", accent_bg="#2d394d", seg_sel="#6f9be0", down="#e6c07b", up="#c792ea",
          base="#7aa2d6", tl_bg="#242933", tl_dim="#14161b", track="#2e343f", track_sel="#46567a",
          handle="#e6eaf2"),
)}
T = THEMES["Pearl Light"]

SETTINGS_PATH = Path.home() / ".config" / "netwatch" / "ui.json"
LOG_PATH = Path.home() / ".cache" / "netwatch" / "ui.log"
_log_file = None


def setup_crash_log():
    """Python tracebacks, Qt warnings and native crashes (faulthandler) go to ~/.cache/netwatch/ui.log."""
    global _log_file
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        if LOG_PATH.exists() and LOG_PATH.stat().st_size > 1_000_000:
            LOG_PATH.write_text("")
        _log_file = open(LOG_PATH, "a", buffering=1)
        import PySide6
        _log_file.write(f"\n=== NetWatch UI {time.strftime('%F %T')}  python {sys.version.split()[0]}  "
                        f"PySide6 {PySide6.__version__} ===\n")
        faulthandler.enable(file=_log_file, all_threads=True)

        def hook(etype, value, tb):
            traceback.print_exception(etype, value, tb, file=_log_file)
            sys.__excepthook__(etype, value, tb)

        sys.excepthook = hook
        qInstallMessageHandler(lambda mode, ctx, msg: _log_file.write(f"[qt] {msg}\n"))
    except OSError:
        pass


def load_settings() -> dict:
    try:
        return json.loads(SETTINGS_PATH.read_text())
    except (OSError, ValueError):
        return {}


def save_settings(d: dict) -> None:
    try:
        SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_PATH.write_text(json.dumps(d))
    except OSError:
        pass


_seen_paint_errors: set = set()


def painted(fn):
    """paintEvent wrapper: always ends the QPainter and never lets an exception escape.
    An exception that escapes a paintEvent keeps the QPainter alive (sys.last_exc holds the frame), and Qt's
    Wayland backing store then crashes at the next flush - that was the SEGV in QWaylandShmBackingStore."""
    @functools.wraps(fn)
    def wrapper(self, ev):
        p = QPainter(self)
        try:
            p.setRenderHint(QPainter.Antialiasing)
            fn(self, p)
        except Exception:  # noqa: BLE001
            key = (type(self).__name__, traceback.format_exc().splitlines()[-3:][0])
            if key not in _seen_paint_errors:
                _seen_paint_errors.add(key)
                traceback.print_exc(file=_log_file or sys.stderr)
        finally:
            p.end()
    return wrapper


def build_style(t: Theme) -> str:
    return f"""
QWidget {{ background: {t.bg}; color: {t.text}; font-size: 10pt; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: 15pt; font-weight: 600; }}
QLabel#muted {{ color: {t.muted}; }}
QPushButton {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 15px; padding: 7px 16px; }}
QPushButton:hover {{ border-color: {t.accent}; }}
QPushButton:disabled {{ color: {t.muted}; }}
QPushButton#danger {{ color: #e5484d; border-color: #e5484d; }}
QMenu {{ background: {t.surface}; border: 1px solid {t.border}; padding: 6px; }}
QMenu::item {{ padding: 7px 22px; border-radius: 6px; }}
QMenu::item:selected {{ background: {t.accent_bg}; color: {t.accent}; }}
QMenu::separator {{ height: 1px; background: {t.border}; margin: 5px 8px; }}
QTableWidget {{ background: {t.bg}; gridline-color: {t.border}; border: 1px solid {t.border}; border-radius: 8px;
               selection-background-color: {t.accent_bg}; selection-color: {t.text}; }}
QHeaderView::section {{ background: {t.surface}; color: {t.muted}; border: none;
                       border-bottom: 1px solid {t.border}; padding: 8px; }}
QScrollBar:vertical {{ background: transparent; width: 10px; }}
QScrollBar::handle:vertical {{ background: {t.border}; border-radius: 5px; min-height: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QDialog, QMessageBox, QInputDialog {{ background: {t.surface}; }}
QLineEdit, QSpinBox {{ background: {t.bg}; border: 1px solid {t.border}; border-radius: 6px; padding: 4px; }}
"""


# ============================================================================== helpers
def col(hexstr: str, alpha: int | None = None) -> QColor:
    c = QColor(hexstr)
    if alpha is not None:
        c.setAlpha(alpha)
    return c


def qfont(size: float, bold: bool = False) -> QFont:
    f = QFont(QApplication.font())
    f.setPointSizeF(size)
    f.setBold(bold)
    return f


def draw_text(p: QPainter, rect, text: str, align=Qt.AlignLeft | Qt.AlignVCenter, color=None, font=None):
    if font is not None:
        p.setFont(font)
    p.setPen(col(color or T.text))
    flags = int(getattr(align, "value", align)) | 0x0100  # Qt.TextSingleLine
    p.drawText(QRectF(rect), flags, text)


def eff_bucket(since: int, until: int) -> int:
    span = until - since
    b = max(1, span // 200)
    if span > SEC_QUERY_MAX_SPAN or since < time.time() - SEC_RETENTION:
        b = max(b, 60)
    return int(b)


def soft_shadow(p: QPainter, rect: QRectF, radius: float):
    if T.dark:
        return
    p.setPen(Qt.NoPen)
    for grow, alpha in ((3, 7), (2, 11), (1, 16)):
        p.setBrush(QColor(40, 55, 90, alpha))
        p.drawRoundedRect(rect.adjusted(-grow, -grow + 1.5, grow, grow + 1.5), radius + grow, radius + grow)


def country_name(code: str) -> str:
    if code in nl.COUNTRY_FALLBACK:
        return nl.COUNTRY_FALLBACK[code]
    try:
        from PySide6.QtCore import QLocale
        loc = QLocale(f"en_{code}")
        if loc.name() == f"en_{code}":
            try:
                return QLocale.territoryToString(loc.territory())
            except AttributeError:
                return QLocale.countryToString(loc.country())
    except Exception:  # noqa: BLE001
        pass
    return code


TYPE_NAMES = {
    "HTTP": "Hypertext Transfer Protocol", "HTTPS": "HTTPS (secure web)", "DNS": "Domain Name System (DNS)",
    "mDNS": "Multicast DNS (mDNS)", "NetBIOS": "NetBIOS Name Service", "SSDP": "SSDP (UPnP discovery)",
    "QUIC": "QUIC (HTTP/3)", "DHCPv6": "DHCPv6", "DHCP": "DHCP", "LLMNR": "Link-Local Name Resolution",
    "SMB": "SMB file sharing", "NTP": "Network Time Protocol", "SSH": "Secure Shell (SSH)",
    "ICMP": "ICMP (ping)", "DNS over TLS": "DNS over TLS", "BitTorrent": "BitTorrent",
    "WireGuard": "WireGuard VPN", "OpenVPN": "OpenVPN",
}

# ============================================================================== icons
def draw_icon(p: QPainter, kind: str, rect: QRectF, color, lw: float = 1.8):
    p.save()
    p.setRenderHint(QPainter.Antialiasing)
    p.translate(rect.x(), rect.y())
    p.scale(rect.width() / 24.0, rect.height() / 24.0)
    c = col(color) if isinstance(color, str) else QColor(color)
    pen = QPen(c, lw)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)

    def poly(*pts, close=False):
        path = QPainterPath(QPointF(*pts[0]))
        for pt in pts[1:]:
            path.lineTo(QPointF(*pt))
        if close:
            path.closeSubpath()
        return path

    if kind == "traffic":
        p.setBrush(c)
        p.drawPath(poly((2.5, 21), (9, 4.5), (13, 13.5), (16, 8.5), (21.5, 21), close=True))
    elif kind == "usage":
        p.drawEllipse(QPointF(12, 12), 8.5, 8.5)
        p.drawLine(QPointF(12, 12), QPointF(12, 3.5))
        p.drawLine(QPointF(12, 12), QPointF(19.5, 16.3))
    elif kind == "scanner":
        for cx, cy in ((5.5, 12), (17.5, 6), (17.5, 18)):
            p.drawEllipse(QPointF(cx, cy), 2.6, 2.6)
        p.drawLine(QPointF(8, 10.8), QPointF(15.2, 7.2))
        p.drawLine(QPointF(8, 13.2), QPointF(15.2, 16.8))
    elif kind == "firewall":
        path = QPainterPath(QPointF(12, 2.5))
        path.lineTo(20, 5.5)
        path.lineTo(20, 12)
        path.cubicTo(20, 17, 16.5, 20.5, 12, 22)
        path.cubicTo(7.5, 20.5, 4, 17, 4, 12)
        path.lineTo(4, 5.5)
        path.closeSubpath()
        p.setBrush(c)
        p.drawPath(path)
        p.setPen(QPen(col(T.bottom if kind else T.bg), 2.0, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(poly((8, 12), (11, 15), (16, 9)))
    elif kind in ("alerts", "bell_plus"):
        path = QPainterPath(QPointF(12, 3))
        path.cubicTo(8.7, 3, 6, 5.7, 6, 9)
        path.lineTo(6, 13)
        path.lineTo(4, 16)
        path.lineTo(20, 16)
        path.lineTo(18, 13)
        path.lineTo(18, 9)
        path.cubicTo(18, 5.7, 15.3, 3, 12, 3)
        p.drawPath(path)
        p.drawEllipse(QPointF(12, 19.3), 1.7, 1.2)
        if kind == "bell_plus":
            p.drawLine(QPointF(19.5, 3), QPointF(19.5, 8))
            p.drawLine(QPointF(17, 5.5), QPointF(22, 5.5))
    elif kind == "filter":
        p.drawLine(QPointF(3, 6.5), QPointF(21, 6.5))
        p.drawLine(QPointF(6.5, 12), QPointF(17.5, 12))
        p.drawLine(QPointF(10, 17.5), QPointF(14, 17.5))
    elif kind == "pulse":
        p.drawPath(poly((2, 13), (6.5, 13), (9.5, 5.5), (13, 19), (15.8, 10.5), (17.3, 13), (22, 13)))
    elif kind == "columns":
        p.drawRoundedRect(QRectF(2.5, 5, 19, 14), 3.5, 3.5)
        p.drawLine(QPointF(9, 5), QPointF(9, 19))
        p.drawLine(QPointF(15, 5), QPointF(15, 19))
    elif kind == "globe":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.drawEllipse(QPointF(12, 12), 4, 9)
        p.drawLine(QPointF(3, 12), QPointF(21, 12))
    elif kind == "export":
        p.drawPath(poly((10, 5), (5, 5), (5, 19), (19, 19), (19, 14)))
        p.drawLine(QPointF(11, 13), QPointF(20, 4))
        p.drawPath(poly((14.5, 4), (20, 4), (20, 9.5)))
    elif kind == "chevron":
        p.drawPath(poly((6, 9.5), (12, 15.5), (18, 9.5)))
    elif kind == "palette":
        p.drawEllipse(QPointF(12, 12), 9, 9)
        p.setPen(Qt.NoPen)
        p.setBrush(c)
        for x, y in ((8, 10), (12, 7.3), (16, 10), (8.7, 15.3)):
            p.drawEllipse(QPointF(x, y), 1.5, 1.5)
    elif kind == "arrow_down":
        p.drawLine(QPointF(12, 4), QPointF(12, 19))
        p.drawPath(poly((6, 13), (12, 19), (18, 13)))
    elif kind == "arrow_up":
        p.drawLine(QPointF(12, 20), QPointF(12, 5))
        p.drawPath(poly((6, 11), (12, 5), (18, 11)))
    elif kind == "lan":
        p.setPen(Qt.NoPen)
        for i, (y, a) in enumerate(((5, 255), (10.5, 200), (16, 150))):
            p.setBrush(QColor(120, 175, 230, a))
            p.drawRoundedRect(QRectF(2, y, 20, 3.6), 1.4, 1.4)
    elif kind == "grid":
        p.setPen(Qt.NoPen)
        for i, (x, y) in enumerate(((3, 3), (13, 3), (3, 13), (13, 13))):
            p.setBrush(QColor(120, 175, 230, 255 if i != 1 else 170))
            p.drawRoundedRect(QRectF(x, y, 8, 8), 1.5, 1.5)
    p.restore()


_icon_cache: dict = {}
APP_ALIASES = {"chrome": "google-chrome", "google-chrome-stable": "google-chrome", "code": "visual-studio-code",
               "telegram-desktop": "telegram", "Telegram": "telegram", "brave": "brave-browser",
               "firefox-bin": "firefox", "Discord": "discord", "obs": "com.obsproject.Studio"}


def app_icon(name: str):
    if name in _icon_cache:
        return _icon_cache[name]
    icon = None
    for cand in (APP_ALIASES.get(name), name, name.lower(), name.lower().replace("_", "-")):
        if cand and QIcon.hasThemeIcon(cand):
            icon = QIcon.fromTheme(cand)
            break
    _icon_cache[name] = icon
    return icon


_emoji_ok = None


def emoji_ok() -> bool:
    global _emoji_ok
    if _emoji_ok is None:
        _emoji_ok = "Noto Color Emoji" in QFontDatabase.families()
    return _emoji_ok


def draw_flag(p: QPainter, rect: QRectF, code: str):
    code = (code or "--").upper()
    if code == "LAN":
        draw_icon(p, "lan", rect, T.muted)
    elif len(code) == 2 and code.isalpha() and emoji_ok():
        f = QFont("Noto Color Emoji")
        f.setPixelSize(int(rect.height() * 0.8))
        draw_text(p, rect, "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code), Qt.AlignCenter, T.text, f)
    elif len(code) == 2 and code.isalpha():
        p.setPen(Qt.NoPen)
        p.setBrush(col(T.border))
        r = QRectF(rect.x(), rect.y() + rect.height() * 0.2, rect.width(), rect.height() * 0.6)
        p.drawRoundedRect(r, 3, 3)
        draw_text(p, r, code, Qt.AlignCenter, T.text, qfont(7.5, True))
    else:
        p.setPen(QPen(col(T.muted), 1.2))
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(rect.adjusted(3, 3, -3, -3))
        draw_text(p, rect, "?", Qt.AlignCenter, T.muted, qfont(9, True))


def draw_app(p: QPainter, rect: QRectF, name: str):
    icon = app_icon(name) if name else None
    if icon is not None:
        icon.paint(p, rect.toRect())
        return
    p.setPen(Qt.NoPen)
    p.setBrush(QColor.fromHsv(nl.app_hue(name or "?"), 150, 205 if not T.dark else 190))
    p.drawEllipse(rect.adjusted(1, 1, -1, -1))
    draw_text(p, rect, (name or "?")[:1].upper(), Qt.AlignCenter, "#ffffff", qfont(9.5, True))


def draw_entity(p: QPainter, ent, rect: QRectF):
    if not ent:
        return
    kind, value = ent
    if kind == "app":
        if value:
            draw_app(p, rect, value)
    elif kind == "flag":
        draw_flag(p, rect, value)
    elif kind == "grid":
        draw_icon(p, "grid", rect, T.muted)


# ============================================================================== header widgets
class Clickable(QWidget):
    clicked = Signal()

    def __init__(self, w=None, h=None):
        super().__init__()
        if w and h:
            self.setFixedSize(w, h)
        self.hover = False
        self.setCursor(Qt.PointingHandCursor)
        self.setMouseTracking(True)

    def enterEvent(self, _):
        self.hover = True
        self.update()

    def leaveEvent(self, _):
        self.hover = False
        self.update()

    def mouseReleaseEvent(self, ev):
        if self.rect().contains(ev.position().toPoint()):
            self.clicked.emit()


def draw_logo(p: QPainter, rect: QRectF):
    """NetWatch logo: an 'N' drawn as a traffic line (same geometry as assets/netwatch.svg)."""
    p.save()
    p.setRenderHint(QPainter.Antialiasing)
    p.translate(rect.x(), rect.y())
    p.scale(rect.width() / 128.0, rect.height() / 128.0)
    bg = QLinearGradient(0, 0, 128, 128)
    bg.setColorAt(0, QColor("#1c2552"))
    bg.setColorAt(1, QColor("#090d1d"))
    p.setPen(Qt.NoPen)
    p.setBrush(bg)
    p.drawRoundedRect(QRectF(4, 4, 120, 120), 28, 28)
    path = QPainterPath(QPointF(40, 92))
    path.lineTo(40, 36)
    path.lineTo(88, 92)
    path.lineTo(88, 36)
    g = QLinearGradient(40, 36, 88, 92)
    g.setColorAt(0, QColor("#4cc9f0"))
    g.setColorAt(1, QColor("#f72585"))
    pen = QPen(QBrush(g), 13)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.NoBrush)
    p.drawPath(path)
    p.restore()


class Brand(Clickable):
    def __init__(self):
        super().__init__(210, 52)

    @painted
    def paintEvent(self, p):
        draw_logo(p, QRectF(0, 8, 36, 36))
        draw_text(p, QRectF(46, 4, 110, 26), "NetWatch", Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(13.5))
        fm = QFontMetrics(qfont(13.5))
        draw_icon(p, "chevron", QRectF(46 + fm.horizontalAdvance("NetWatch") + 6, 11, 12, 12), T.muted, 2.2)
        draw_text(p, QRectF(46, 28, 120, 16), "LINUX", Qt.AlignLeft | Qt.AlignVCenter, "#e5484d", qfont(8.5, True))


class NavTab(Clickable):
    def __init__(self, icon: str, label: str):
        lines = label.split(" ", 1) if " " in label else [label]
        fm = QFontMetrics(qfont(10.5))
        tw = max(fm.horizontalAdvance(s) for s in lines)
        super().__init__(54 + tw + 20, 54)
        self.icon, self.active, self.lines = icon, False, lines

    @painted
    def paintEvent(self, p):
        w, h = self.width(), self.height()
        if self.active:
            p.setPen(Qt.NoPen)
            p.setBrush(col(T.accent_bg))
            p.drawRoundedRect(QRectF(0, 2, w, h - 4), 12, 12)
        elif self.hover:
            p.setPen(Qt.NoPen)
            p.setBrush(col(T.accent_bg, 90))
            p.drawRoundedRect(QRectF(0, 2, w, h - 4), 12, 12)
        color = T.accent if self.active else T.nav_text
        draw_icon(p, self.icon, QRectF(17, (h - 24) / 2, 24, 24), color, 1.9)
        f = qfont(10.5)
        if len(self.lines) == 2:
            draw_text(p, QRectF(52, h / 2 - 17, w - 52, 17), self.lines[0], Qt.AlignLeft | Qt.AlignVCenter, color, f)
            draw_text(p, QRectF(52, h / 2, w - 52, 17), self.lines[1], Qt.AlignLeft | Qt.AlignVCenter, color, f)
        else:
            draw_text(p, QRectF(52, 0, w - 52, h), self.lines[0], Qt.AlignLeft | Qt.AlignVCenter, color, f)


class NavBar(QWidget):
    currentChanged = Signal(int)

    def __init__(self, items):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        self.tabs = []
        for i, (icon, label) in enumerate(items):
            t = NavTab(icon, label)
            t.clicked.connect(lambda i=i: self.select(i))
            lay.addWidget(t)
            self.tabs.append(t)
        self.select(0, emit=False)

    def select(self, i, emit=True):
        for k, t in enumerate(self.tabs):
            t.active = k == i
            t.update()
        if emit:
            self.currentChanged.emit(i)


class Header(QWidget):
    @painted
    def paintEvent(self, p):
        p.fillRect(self.rect(), col(T.header))
        p.setPen(QPen(col(T.border), 1))
        p.drawLine(0, self.height() - 1, self.width(), self.height() - 1)


class FilterPill(Clickable):
    def __init__(self):
        super().__init__(128, 38)
        self.label = "Filter"

    def set_label(self, text):
        self.label = text or "Filter"
        self.update()

    @painted
    def paintEvent(self, p):
        r = QRectF(3, 2, self.width() - 6, self.height() - 6)
        soft_shadow(p, r, r.height() / 2)
        p.setPen(QPen(col(T.border), 1))
        p.setBrush(col(T.surface))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        draw_icon(p, "filter", QRectF(18, 9, 18, 18), T.muted, 2)
        fm = QFontMetrics(qfont(11))
        draw_text(p, QRectF(46, 2, r.width() - 50, r.height()), fm.elidedText(self.label, Qt.ElideRight, int(r.width() - 56)),
                  Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(11))


class Segmented(Clickable):
    changed = Signal(int)
    KINDS = ("pulse", "columns", "globe")

    def __init__(self):
        super().__init__(156, 38)
        self.index = 1

    def mouseReleaseEvent(self, ev):
        i = int(ev.position().x() // (self.width() / 3))
        self.changed.emit(min(max(i, 0), 2))

    @painted
    def paintEvent(self, p):
        r = QRectF(3, 2, self.width() - 6, self.height() - 6)
        soft_shadow(p, r, r.height() / 2)
        path = QPainterPath()
        path.addRoundedRect(r, r.height() / 2, r.height() / 2)
        p.setPen(Qt.NoPen)
        p.setBrush(col(T.surface))
        p.drawPath(path)
        cw = r.width() / 3
        p.save()
        p.setClipPath(path)
        p.setBrush(col(T.seg_sel))
        p.drawRect(QRectF(r.x() + cw * self.index, r.y(), cw, r.height()))
        p.restore()
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(col(T.border), 1))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        for i, kind in enumerate(self.KINDS):
            c = "#ffffff" if i == self.index else T.muted
            draw_icon(p, kind, QRectF(r.x() + cw * i + cw / 2 - 11, r.y() + (r.height() - 22) / 2, 22, 22), c, 1.9)


class RoundButton(Clickable):
    def __init__(self, icon: str, size=38):
        super().__init__(size, size)
        self.icon = icon

    @painted
    def paintEvent(self, p):
        r = QRectF(3, 2, self.width() - 6, self.height() - 6)
        soft_shadow(p, r, r.width() / 2)
        p.setPen(QPen(col(T.accent if self.hover else T.border), 1))
        p.setBrush(col(T.surface))
        p.drawEllipse(r)
        draw_icon(p, self.icon, QRectF(r.center().x() - 9, r.center().y() - 9, 18, 18), T.muted, 1.9)


class RangePill(Clickable):
    changed = Signal(int)
    OPTIONS = (("5 Minute", 300), ("1 Hour", 3600), ("24 Hours", 86400), ("1 Week", 604800), ("1 Month", 2592000))

    def __init__(self, default_secs=300):
        super().__init__(132, 38)
        self.secs = default_secs
        self.clicked.connect(self._menu)

    @property
    def label(self):
        return next(l for l, s in self.OPTIONS if s == self.secs)

    def _menu(self):
        m = QMenu(self)
        for label, secs in self.OPTIONS:
            m.addAction(("✓  " if secs == self.secs else "     ") + label).triggered.connect(
                lambda _=False, s=secs: self._pick(s))
        m.exec(self.mapToGlobal(QPoint(0, self.height())))

    def _pick(self, secs):
        self.secs = secs
        self.update()
        self.changed.emit(secs)

    @painted
    def paintEvent(self, p):
        r = QRectF(3, 2, self.width() - 6, self.height() - 6)
        soft_shadow(p, r, r.height() / 2)
        p.setPen(QPen(col(T.border), 1))
        p.setBrush(col(T.surface))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        draw_text(p, QRectF(20, 2, r.width() - 44, r.height()), self.label, Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(11))
        draw_icon(p, "chevron", QRectF(r.right() - 26, r.center().y() - 7, 14, 14), T.muted, 2.2)


# ============================================================================== data widgets
class BarList(QWidget):
    """One column of the breakdown: Apps / Hosts / Traffic Type / Countries (rows with icon, size and in/out bar)."""
    rowClicked = Signal(str)
    ROW_H, TOP = 36, 46

    def __init__(self, title: str, sep: bool = True, clickable: bool = False):
        super().__init__()
        self.title, self.sep, self.clickable = title, sep, clickable
        self.rows, self.selected = [], None
        self.setMinimumWidth(220)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)

    def set_rows(self, rows, selected=None):
        self.rows, self.selected = rows, selected
        self.update()

    @painted
    def paintEvent(self, p):
        w, h = self.width(), self.height()
        left, right = 14.0, w - 22.0
        draw_text(p, QRectF(left, 4, right - left, 28), self.title, Qt.AlignLeft | Qt.AlignVCenter, T.muted, qfont(12))
        if self.sep:
            p.setPen(QPen(col(T.sep), 1))
            p.drawLine(QPointF(w - 1, 8), QPointF(w - 1, h - 4))
        if not self.rows:
            draw_text(p, QRectF(left, self.TOP, right - left, 26), "No data yet", Qt.AlignLeft | Qt.AlignVCenter, T.muted, qfont(10.5))
            return
        peak = max(r["total"] for r in self.rows) or 1
        f = qfont(11)
        fm = QFontMetrics(f)
        y = self.TOP
        for r in self.rows:
            if y + self.ROW_H > h:
                break
            if self.clickable and r.get("key") is not None and r.get("key") == self.selected:
                p.setPen(Qt.NoPen)
                p.setBrush(col(T.accent_bg))
                p.drawRoundedRect(QRectF(left - 7, y - 3, right - left + 14, self.ROW_H - 2), 8, 8)
            lent, rent = r.get("left"), r.get("right")
            tx = left + (34 if lent else 0)
            rw = 32 if rent else 0
            if lent:
                draw_entity(p, lent, QRectF(left, y + 1, 24, 24))
            if rent:
                draw_entity(p, rent, QRectF(right - 24, y + 1, 24, 24))
            size_w = 76
            size_right = right - rw
            draw_text(p, QRectF(size_right - size_w, y, size_w, 26), nl.fmt_bytes(r["total"]), Qt.AlignRight | Qt.AlignVCenter, T.text, f)
            name_w = size_right - size_w - 8 - tx
            draw_text(p, QRectF(tx, y, name_w, 26), fm.elidedText(r["label"], Qt.ElideMiddle, int(name_w)),
                      Qt.AlignLeft | Qt.AlignVCenter, T.text, f)
            full = size_right - tx
            bw = max(full * r["total"] / peak, 2.0)
            dw = bw * (r["down"] / r["total"]) if r["total"] else 0
            p.setPen(Qt.NoPen)
            p.setBrush(col(T.down))
            p.drawRoundedRect(QRectF(tx, y + 26, max(dw, 0), 2.6), 1.3, 1.3)
            p.setBrush(col(T.up))
            p.drawRoundedRect(QRectF(tx + dw, y + 26, max(bw - dw, 0), 2.6), 1.3, 1.3)
            y += self.ROW_H

    def mousePressEvent(self, ev):
        y = ev.position().y()
        idx = int((y - self.TOP) // self.ROW_H)
        if self.clickable and y >= self.TOP and 0 <= idx < len(self.rows) and self.rows[idx].get("key") is not None:
            self.rowClicked.emit(self.rows[idx]["key"])


class GraphWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.pts, self.bucket, self.t0, self.t1, self.mode = [], 1, 0, 1, "line"
        self.hover = None
        self.setMouseTracking(True)
        self.setMinimumHeight(240)

    def set_data(self, pts, bucket, t0, t1, mode):
        self.pts, self.bucket, self.t0, self.t1, self.mode = pts, max(1, bucket), t0, max(t1, t0 + 1), mode
        self.update()

    def _slots(self):
        b = self.bucket
        start = (int(self.t0) // b) * b
        n = int((self.t1 - start) // b) + 1
        data = {ts: (d, u) for ts, d, u in self.pts}
        return start, [(start + i * b, *(x / b for x in data.get(start + i * b, (0, 0)))) for i in range(n)]

    def mouseMoveEvent(self, ev):
        self.hover = ev.position().x()
        self.update()

    def leaveEvent(self, _):
        self.hover = None
        self.update()

    @painted
    def paintEvent(self, p):
        w, h = self.width(), self.height()
        L, R, T_, B = 84, 24, 14, 32
        plot = QRectF(L, T_, w - L - R, h - T_ - B)
        start, slots = self._slots()
        peak = max([max(d, u) for _, d, u in slots] + [1024])
        ymax = nl.nice_ceil(peak * 1.1)
        span = max(self.t1 - start, 1)
        for i in range(5):
            y = plot.bottom() - plot.height() * i / 4
            p.setPen(QPen(col(T.sep), 1))
            p.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            draw_text(p, QRectF(0, y - 10, L - 10, 20), nl.fmt_rate(ymax * i / 4), Qt.AlignRight | Qt.AlignVCenter, T.muted, qfont(9))

        def X(ts):
            return plot.left() + (ts - start) / span * plot.width()

        def Y(v):
            return plot.bottom() - min(v / ymax, 1.0) * plot.height()

        if len(slots) > 1:
            if self.mode == "line":
                for idx, color in ((2, T.up), (1, T.down)):
                    path = QPainterPath(QPointF(X(slots[0][0]), plot.bottom()))
                    for s in slots:
                        path.lineTo(X(s[0]), Y(s[idx]))
                    line = QPainterPath(path)
                    path.lineTo(X(slots[-1][0]), plot.bottom())
                    path.closeSubpath()
                    g = QLinearGradient(0, plot.top(), 0, plot.bottom())
                    g.setColorAt(0, col(color, 150))
                    g.setColorAt(1, col(color, 12))
                    p.setPen(Qt.NoPen)
                    p.setBrush(g)
                    p.drawPath(path)
                    p.setBrush(Qt.NoBrush)
                    p.setPen(QPen(col(color), 1.7))
                    line.lineTo(X(slots[-1][0]), Y(slots[-1][idx]))
                    p.drawPath(line)
            else:
                bw = max(plot.width() / len(slots) / 2 - 0.5, 1)
                p.setPen(Qt.NoPen)
                for ts, d, u in slots:
                    x = X(ts)
                    p.setBrush(col(T.down))
                    p.drawRect(QRectF(x, Y(d), bw, plot.bottom() - Y(d)))
                    p.setBrush(col(T.up))
                    p.drawRect(QRectF(x + bw, Y(u), bw, plot.bottom() - Y(u)))
        fmt = "%H:%M:%S" if span <= 3600 else "%H:%M" if span <= 86400 else "%d %b %H:%M"
        for i in range(5):
            ts = start + span * i / 4
            x = plot.left() + plot.width() * i / 4
            al = Qt.AlignLeft if i == 0 else Qt.AlignRight if i == 4 else Qt.AlignHCenter
            rx = x if i == 0 else x - 120 if i == 4 else x - 60
            draw_text(p, QRectF(rx, h - B + 8, 120, 18), time.strftime(fmt, time.localtime(ts)), al | Qt.AlignVCenter, T.muted, qfont(9))
        if self.hover is not None and plot.left() <= self.hover <= plot.right() and len(slots) > 1:
            ts = start + (self.hover - plot.left()) / plot.width() * span
            i = min(max(int((ts - start) // self.bucket), 0), len(slots) - 1)
            sts, d, u = slots[i]
            p.setPen(QPen(col(T.muted), 1, Qt.DashLine))
            p.drawLine(QPointF(self.hover, plot.top()), QPointF(self.hover, plot.bottom()))
            box = QRectF(min(self.hover + 12, w - 196), plot.top() + 6, 184, 66)
            soft_shadow(p, box, 8)
            p.setPen(QPen(col(T.border), 1))
            p.setBrush(col(T.surface))
            p.drawRoundedRect(box, 8, 8)
            draw_text(p, QRectF(box.x() + 12, box.y() + 5, 160, 18), time.strftime("%H:%M:%S", time.localtime(sts)), Qt.AlignLeft | Qt.AlignVCenter, T.muted, qfont(9))
            draw_text(p, QRectF(box.x() + 12, box.y() + 23, 160, 18), "↓ " + nl.fmt_rate(d), Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(10, True))
            draw_text(p, QRectF(box.x() + 12, box.y() + 42, 160, 18), "↑ " + nl.fmt_rate(u), Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(10, True))
            p.setPen(Qt.NoPen)
            p.setBrush(col(T.down))
            p.drawEllipse(QPointF(box.right() - 14, box.y() + 32), 4, 4)
            p.setBrush(col(T.up))
            p.drawEllipse(QPointF(box.right() - 14, box.y() + 51), 4, 4)


class ArcGauge(QWidget):
    """Ring split into incoming / outgoing. sweep=200 -> bottom-open arc with bell (bell opens the data-limit dialog), 360 -> donut."""
    clicked = Signal()

    def __init__(self, sweep: int = 200, w: int = 150, h: int = 100, bell: bool = True):
        super().__init__()
        self.sweep, self.bell, self.down, self.up = sweep, bell, 0, 0
        self.setFixedSize(w, h)
        if bell:
            self.setCursor(Qt.PointingHandCursor)
            self.setToolTip("Click to set a daily data limit alert")

    def set_values(self, down, up):
        self.down, self.up = down, up
        self.update()

    def mouseReleaseEvent(self, ev):
        if self.bell and self.rect().contains(ev.position().toPoint()):
            self.clicked.emit()

    @painted
    def paintEvent(self, p):
        w, h = self.width(), self.height()
        pw = 12
        side = min(w, h * (1.0 if self.sweep >= 360 else 1.45)) - 2 * pw
        rect = QRectF((w - side) / 2, pw / 2 + 2, side, side)
        start = int((90 + (self.sweep / 2 if self.sweep < 360 else 0)) * 16)
        total = self.down + self.up
        pen = QPen(col(T.track), pw)
        pen.setCapStyle(Qt.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, start, int(-self.sweep * 16))
        if total > 0:
            fd = self.down / total
            pen.setColor(col(T.down))
            p.setPen(pen)
            p.drawArc(rect, start, int(-self.sweep * fd * 16))
            if fd < 0.999:
                pen.setColor(col(T.up))
                p.setPen(pen)
                p.drawArc(rect, int(start - self.sweep * fd * 16), int(-self.sweep * (1 - fd) * 16))
        cx, cy = rect.center().x(), rect.center().y()
        if self.bell:
            draw_icon(p, "bell_plus", QRectF(cx - 10, cy - 26, 20, 20), T.muted, 1.6)
            draw_text(p, QRectF(0, cy - 4, w, 30), nl.fmt_bytes(total), Qt.AlignCenter, T.text, qfont(13.5, True))
        else:
            draw_text(p, QRectF(0, cy - 18, w, 34), nl.fmt_bytes(total), Qt.AlignCenter, T.text, qfont(15, True))
            draw_text(p, QRectF(0, cy + 12, w, 20), "total", Qt.AlignCenter, T.muted, qfont(9.5))


class SummaryBar(QWidget):
    limitRequested = Signal()

    def __init__(self):
        super().__init__()
        self.setFixedHeight(104)
        self.t, self.dr, self.ur = {}, 0.0, 0.0
        self.gauge = ArcGauge()
        self.gauge.setParent(self)
        self.gauge.show()
        self.gauge.clicked.connect(self.limitRequested)

    X0 = 62

    def resizeEvent(self, _):
        self.gauge.move(self.X0 + 150, 2)

    def set_data(self, totals, down_rate, up_rate):
        self.t, self.dr, self.ur = totals, down_rate, up_rate
        self.gauge.set_values(totals.get("down", 0), totals.get("up", 0))
        self.update()

    @painted
    def paintEvent(self, p):
        W, x0, t = self.width(), self.X0, self.t or {}
        draw_text(p, QRectF(x0, 22, 104, 30), nl.fmt_bytes(t.get("down", 0)), Qt.AlignRight | Qt.AlignVCenter, T.text, qfont(14))
        draw_text(p, QRectF(x0, 52, 104, 22), nl.fmt_rate(self.dr), Qt.AlignRight | Qt.AlignVCenter, T.muted, qfont(11))
        draw_icon(p, "arrow_down", QRectF(x0 + 124, 32, 18, 18), T.down, 2.2)
        ux = x0 + 150 + 150 + 12
        draw_icon(p, "arrow_up", QRectF(ux, 40, 18, 18), T.up, 2.2)
        draw_text(p, QRectF(ux + 36, 22, 110, 30), nl.fmt_bytes(t.get("up", 0)), Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(14))
        draw_text(p, QRectF(ux + 36, 52, 110, 22), nl.fmt_rate(self.ur), Qt.AlignLeft | Qt.AlignVCenter, T.muted, qfont(11))
        sx = x0 + 500
        p.setPen(QPen(col(T.sep), 1))
        p.drawLine(QPointF(sx, 18), QPointF(sx, 86))
        bx = sx + 150
        bwid = max(W - bx - 32, 60)
        peak = max(t.get("wan", 0), t.get("lan", 0), 1)
        for i, (label, tot, dn) in enumerate((("WAN", t.get("wan", 0), t.get("wan_down", 0)),
                                              ("LAN", t.get("lan", 0), t.get("lan_down", 0)))):
            y = 30 + i * 30
            draw_text(p, QRectF(sx + 36, y - 12, 50, 24), label, Qt.AlignLeft | Qt.AlignVCenter, T.muted, qfont(10.5))
            draw_text(p, QRectF(sx + 86, y - 12, 100, 24), nl.fmt_bytes(tot), Qt.AlignLeft | Qt.AlignVCenter, T.text, qfont(11.5, True))
            ln = max(bwid * tot / peak, 3.0)
            dw = ln * (dn / tot) if tot else 0
            p.setPen(Qt.NoPen)
            p.setBrush(col(T.down))
            p.drawRoundedRect(QRectF(bx + 40, y - 2, dw, 3.4), 1.7, 1.7)
            p.setBrush(col(T.up))
            p.drawRoundedRect(QRectF(bx + 40 + dw, y - 2, max(ln - dw, 0), 3.4), 1.7, 1.7)


class Timeline(QWidget):
    """Overview chart with a two-handle slider underneath - narrows every panel to the selected period."""
    selectionChanged = Signal(float, float)

    def __init__(self):
        super().__init__()
        self.setFixedHeight(114)
        self.pts, self.bucket, self.t0, self.t1 = [], 1, 0, 1
        self.a, self.b = 0.0, 1.0
        self.drag, self.off = None, 0.0
        self.setMouseTracking(True)

    @property
    def is_full(self):
        return self.a <= 0.001 and self.b >= 0.999

    def reset(self):
        self.a, self.b = 0.0, 1.0
        self.update()
        self.selectionChanged.emit(self.a, self.b)

    def set_series(self, pts, bucket, t0, t1):
        self.pts, self.bucket, self.t0, self.t1 = pts, max(1, bucket), t0, max(t1, t0 + 1)
        self.update()

    def _chart(self):
        return QRectF(32, 2, self.width() - 64, 50)

    TRACK_Y = 94

    @painted
    def paintEvent(self, p):
        r = self._chart()
        span = self.t1 - self.t0
        p.setPen(Qt.NoPen)
        p.setBrush(col(T.tl_bg))
        p.drawRoundedRect(r, 3, 3)
        if self.pts:
            peak = max([max(d, u) for _, d, u in self.pts] + [1])
            for idx, color in ((2, T.up), (1, T.down)):
                path = QPainterPath(QPointF(r.left(), r.bottom()))
                last_x = r.left()
                for ts, d, u in self.pts:
                    v = d if idx == 1 else u
                    x = r.left() + (ts - self.t0) / span * r.width()
                    path.lineTo(x, r.bottom() - 5 - v / peak * (r.height() - 9))
                    last_x = x
                path.lineTo(last_x, r.bottom())
                path.closeSubpath()
                p.setBrush(col(color, 215))
                p.drawPath(path)
        p.setBrush(col(T.base, 230))
        p.drawRoundedRect(QRectF(r.left(), r.bottom() - 5, r.width(), 5), 2, 2)
        ax, bx = r.left() + self.a * r.width(), r.left() + self.b * r.width()
        p.setBrush(col(T.tl_dim, 110))
        p.drawRect(QRectF(r.left(), r.top(), ax - r.left(), r.height()))
        p.drawRect(QRectF(bx, r.top(), r.right() - bx, r.height()))
        fmt = "%H:%M:%S" if span <= 3600 else "%H:%M" if span <= 86400 else "%d %b %H:%M"
        for i in range(3):
            ts = self.t0 + span * i / 2
            x = r.left() + r.width() * i / 2
            al = Qt.AlignLeft if i == 0 else Qt.AlignRight if i == 2 else Qt.AlignHCenter
            rx = x if i == 0 else x - 120 if i == 2 else x - 60
            draw_text(p, QRectF(rx, r.bottom() + 8, 120, 18), time.strftime(fmt, time.localtime(ts)), al | Qt.AlignVCenter, T.muted, qfont(9.5))
        ty = self.TRACK_Y
        p.setPen(Qt.NoPen)
        p.setBrush(col(T.track))
        p.drawRoundedRect(QRectF(r.left(), ty - 3, r.width(), 6), 3, 3)
        p.setBrush(col(T.track_sel))
        p.drawRoundedRect(QRectF(ax, ty - 3, bx - ax, 6), 3, 3)
        for x in (ax, bx):
            c = QPointF(x, ty)
            if not T.dark:
                p.setBrush(QColor(40, 55, 90, 28))
                p.drawEllipse(QPointF(x, ty + 1.5), 12, 12)
            p.setPen(QPen(col(T.border), 1))
            p.setBrush(col(T.handle))
            p.drawEllipse(c, 10, 10)
            p.setPen(Qt.NoPen)
        if not self.is_full:
            draw_text(p, QRectF(r.left(), r.bottom() + 8, r.width(), 18), "double-click to return to live view",
                      Qt.AlignCenter, T.muted, qfont(8.5))

    def _frac(self, x):
        r = self._chart()
        return min(max((x - r.left()) / r.width(), 0.0), 1.0)

    def mousePressEvent(self, ev):
        r = self._chart()
        x = ev.position().x()
        ax, bx = r.left() + self.a * r.width(), r.left() + self.b * r.width()
        if abs(x - ax) < 14 and abs(x - ax) <= abs(x - bx):
            self.drag = "a"
        elif abs(x - bx) < 14:
            self.drag = "b"
        elif ax < x < bx:
            self.drag, self.off = "move", self._frac(x) - self.a
        else:
            self.drag = None

    def mouseMoveEvent(self, ev):
        if not self.drag:
            return
        f = self._frac(ev.position().x())
        if self.drag == "a":
            self.a = min(f, self.b - 0.02)
        elif self.drag == "b":
            self.b = max(f, self.a + 0.02)
        else:
            width = self.b - self.a
            na = min(max(f - self.off, 0.0), 1.0 - width)
            self.a, self.b = na, na + width
        self.update()
        self.selectionChanged.emit(self.a, self.b)

    def mouseReleaseEvent(self, _):
        self.drag = None

    def mouseDoubleClickEvent(self, _):
        self.reset()


class BottomPanel(QWidget):
    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 6, 0, 6)
        lay.setSpacing(0)
        self.summary, self.timeline = SummaryBar(), Timeline()
        lay.addWidget(self.summary)
        lay.addWidget(self.timeline)

    @painted
    def paintEvent(self, p):
        p.fillRect(self.rect(), col(T.bottom))
        p.setPen(QPen(col(T.border), 1))
        p.drawLine(0, 0, self.width(), 0)


# ============================================================================== pages
def hbox(*widgets, spacing=10):
    lay = QHBoxLayout()
    lay.setSpacing(spacing)
    for w in widgets:
        if isinstance(w, str):
            lay.addStretch(1)
        else:
            lay.addWidget(w)
    return lay


def make_table(headers):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.verticalHeader().setVisible(False)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
    t.setShowGrid(False)
    return t


def rows_apps(db, w0, w1, limit=12):
    countries = db.app_countries(w0, w1)
    return [{"key": r["name"], "label": r["name"], "total": r["total"], "down": r["down"], "up": r["up"],
             "left": ("app", r["name"]), "right": ("flag", countries.get(r["name"], "--"))}
            for r in db.top_apps(w0, w1, limit)]


def rows_countries(db, w0, w1, app=None, limit=12):
    return [{"label": country_name(r["name"]), "total": r["total"], "down": r["down"], "up": r["up"],
             "left": ("flag", r["name"])} for r in db.top_countries(w0, w1, limit, app)]


def rows_hosts(db, w0, w1, app=None, shown=9):
    hosts = db.top_hosts(w0, w1, 400, app)
    top_apps = db.host_top_apps(w0, w1, app)
    rows = [{"label": r["name"], "total": r["total"], "down": r["down"], "up": r["up"],
             "left": ("flag", r["country"]), "right": ("app", top_apps.get(r["name"], ""))} for r in hosts[:shown]]
    rest = hosts[shown:]
    if rest:
        rows.append({"label": f"+{len(rest)} more", "total": sum(r["total"] for r in rest),
                     "down": sum(r["down"] for r in rest), "up": sum(r["up"] for r in rest), "left": ("grid", None)})
    return rows


def rows_types(db, w0, w1, app=None, limit=12):
    return [{"label": TYPE_NAMES.get(r["name"], r["name"]), "total": r["total"], "down": r["down"], "up": r["up"]}
            for r in db.top_types(w0, w1, limit, app)]


class TrafficPage(QWidget):
    def __init__(self, db: Database):
        super().__init__()
        self.db, self.app_filter, self.anchor = db, None, None
        self.range_secs, self.view, self.graph_mode = 300, 1, "line"
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        top = QWidget()
        lay = QVBoxLayout(top)
        lay.setContentsMargins(26, 16, 26, 10)
        lay.setSpacing(0)
        outer.addWidget(top, 1)

        self.filter = FilterPill()
        self.filter.clicked.connect(lambda: self.set_filter(None))
        self.seg = Segmented()
        self.seg.changed.connect(self._view_changed)
        self.export = RoundButton("export")
        self.export.setToolTip("Export current view to CSV")
        self.export.clicked.connect(self._export)
        self.range = RangePill(300)
        self.range.changed.connect(self._range_changed)

        bar = QGridLayout()
        bar.setColumnStretch(0, 1)
        bar.setColumnStretch(1, 0)
        bar.setColumnStretch(2, 1)
        bar.addWidget(self.filter, 0, 0, Qt.AlignLeft | Qt.AlignVCenter)
        bar.addWidget(self.seg, 0, 1, Qt.AlignCenter)
        right = QHBoxLayout()
        right.setSpacing(12)
        right.addStretch(1)
        right.addWidget(self.export)
        right.addWidget(self.range)
        bar.addLayout(right, 0, 2)
        lay.addLayout(bar)
        lay.addSpacing(10)

        self.graph = GraphWidget()
        self.lists = {
            "apps": BarList("Apps", clickable=True), "hosts": BarList("Hosts"),
            "types": BarList("Traffic Type"), "countries": BarList("Countries", sep=False)}
        self.lists["apps"].rowClicked.connect(lambda k: self.set_filter(None if k == self.app_filter else k))
        cols = QWidget()
        cl = QHBoxLayout(cols)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        for w in self.lists.values():
            cl.addWidget(w, 1)
        self.flows = make_table(["App", "Host", "Country", "Type", "Down", "Up"])
        self.stack = QStackedWidget()
        self.stack.addWidget(self.graph)
        self.stack.addWidget(cols)
        self.stack.addWidget(self.flows)
        self.stack.setCurrentIndex(1)
        lay.addWidget(self.stack, 1)

        self.bottom = BottomPanel()
        self.summary, self.timeline = self.bottom.summary, self.bottom.timeline
        self.timeline.selectionChanged.connect(self._sel_changed)
        self.summary.limitRequested.connect(self._set_limit)
        outer.addWidget(self.bottom)

    # ---- events
    def _view_changed(self, i):
        if i == 0 and self.seg.index == 0:
            self.graph_mode = "bars" if self.graph_mode == "line" else "line"
        self.seg.index = i
        self.seg.update()
        self.stack.setCurrentIndex(i)
        self.refresh()

    def _range_changed(self, secs):
        self.range_secs = secs
        self.anchor = None
        self.timeline.a, self.timeline.b = 0.0, 1.0
        self.refresh()

    def _sel_changed(self, a, b):
        if self.timeline.is_full:
            self.anchor = None
        elif self.anchor is None:
            self.anchor = int(time.time())
        self.refresh()

    def set_filter(self, name):
        self.app_filter = name
        self.filter.set_label(name)
        self.refresh()

    def _set_limit(self):
        v, ok = QInputDialog.getInt(self, "Daily data limit", "Alert when daily internet usage exceeds (MB, 0 = off):",
                                    0, 0, 100_000_000, 100)
        if not ok:
            return
        script = str(HERE.parent / "tools" / "show.py")
        try:
            r = subprocess.run(["pkexec", "python3", script, "--set-limit", str(v)], capture_output=True, text=True, timeout=120)
            msg = r.stdout.strip() if r.returncode == 0 else (r.stderr or r.stdout or "failed").strip()
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
        QMessageBox.information(self, "NetWatch", msg)

    def _window(self):
        now = int(time.time())
        end = self.anchor or now
        start = end - self.range_secs
        if self.timeline.is_full:
            return start, end, start, end
        a, b = self.timeline.a, self.timeline.b
        return start, end, int(start + a * self.range_secs), int(start + b * self.range_secs)

    def _export(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export", "netwatch.csv", "CSV (*.csv)")
        if not path:
            return
        _, _, w0, w1 = self._window()
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                wr = csv.writer(f)
                wr.writerow(["section", "name", "down_bytes", "up_bytes", "total_bytes"])
                for sec, rows in (("apps", self.db.top_apps(w0, w1, 500)),
                                  ("hosts", self.db.top_hosts(w0, w1, 500, self.app_filter)),
                                  ("traffic_type", self.db.top_types(w0, w1, 100, self.app_filter)),
                                  ("countries", self.db.top_countries(w0, w1, 300, self.app_filter))):
                    for r in rows:
                        wr.writerow([sec, r["name"], r["down"], r["up"], r["total"]])
        except OSError as exc:
            QMessageBox.warning(self, "Export", str(exc))

    # ---- data
    def refresh(self):
        if not self.isVisible():
            return
        db, app = self.db, self.app_filter
        now = int(time.time())
        try:
            start, end, w0, w1 = self._window()
            b = eff_bucket(start, end)
            overview = db.rate_series(start, end, b, app)
            self.timeline.set_series(overview, b, start, end)
            totals = db.totals(w0, w1, app)
            recent = db.rate_series(now - 3, now, 1, app)
            self.summary.set_data(totals, sum(r[1] for r in recent) / 3, sum(r[2] for r in recent) / 3)
            if self.view == 0:
                if self.timeline.is_full:
                    gpts, gb = overview, b
                else:
                    gb = eff_bucket(w0, w1)
                    gpts = db.rate_series(w0, w1, gb, app)
                self.graph.set_data(gpts, gb, w0, w1, self.graph_mode)
            elif self.view == 1:
                L = self.lists
                L["apps"].set_rows(rows_apps(db, w0, w1), app)
                L["hosts"].set_rows(rows_hosts(db, w0, w1, app))
                L["types"].set_rows(rows_types(db, w0, w1, app))
                L["countries"].set_rows(rows_countries(db, w0, w1, app))
            else:
                flows = [f for f in db.top_flows(now - 60, now, 300) if not app or f["app"] == app]
                self.flows.setRowCount(len(flows))
                for r, f in enumerate(flows):
                    vals = (f["app"], f["host"], country_name(f["country"]), TYPE_NAMES.get(f["ptype"], f["ptype"]),
                            nl.fmt_bytes(f["down"]), nl.fmt_bytes(f["up"]))
                    for c, v in enumerate(vals):
                        self.flows.setItem(r, c, QTableWidgetItem(v))
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc(file=_log_file or sys.stderr)


class UsagePage(QWidget):
    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        lay = QVBoxLayout(self)
        lay.setContentsMargins(26, 16, 26, 16)
        self.range = RangePill(86400)
        self.range.changed.connect(lambda _: self.refresh())
        title = QLabel("Usage")
        title.setObjectName("title")
        lay.addLayout(hbox(title, "stretch", self.range))
        body = QHBoxLayout()
        body.setSpacing(0)
        left = QVBoxLayout()
        self.gauge = ArcGauge(360, 240, 240, bell=False)
        left.addSpacing(10)
        left.addWidget(self.gauge, 0, Qt.AlignHCenter)
        self.inc, self.out, self.wan = QLabel(), QLabel(), QLabel()
        for lab in (self.inc, self.out, self.wan):
            lab.setTextFormat(Qt.RichText)
            lab.setAlignment(Qt.AlignHCenter)
            left.addWidget(lab)
        left.addStretch(1)
        body.addLayout(left, 2)
        self.apps = BarList("Apps")
        self.countries = BarList("Countries", sep=False)
        body.addWidget(self.apps, 3)
        body.addWidget(self.countries, 3)
        lay.addLayout(body, 1)

    def refresh(self):
        if not self.isVisible():
            return
        now = int(time.time())
        since = now - self.range.secs
        try:
            t = self.db.totals(since, now)
            self.gauge.set_values(t["down"], t["up"])
            self.inc.setText(f"<span style='color:{T.down}'>↓ Incoming</span> &nbsp; <b style='font-size:15pt'>{nl.fmt_bytes(t['down'])}</b>")
            self.out.setText(f"<span style='color:{T.up}'>↑ Outgoing</span> &nbsp; <b style='font-size:15pt'>{nl.fmt_bytes(t['up'])}</b>")
            self.wan.setText(f"<span style='color:{T.muted}'>WAN {nl.fmt_bytes(t['wan'])} &nbsp;·&nbsp; LAN {nl.fmt_bytes(t['lan'])}</span>")
            self.apps.set_rows(rows_apps(self.db, since, now, 14))
            self.countries.set_rows(rows_countries(self.db, since, now, None, 14))
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc(file=_log_file or sys.stderr)


class ScanWorker(QObject):
    """Runs the LAN scan in a daemon thread, so closing the window never aborts on a running QThread."""
    done = Signal(list, str)

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            devices, subnet = nl.scan_network()
            self.done.emit(devices, subnet)
        except Exception as exc:  # noqa: BLE001
            self.done.emit([], f"error: {exc}")


class ScannerPage(QWidget):
    def __init__(self):
        super().__init__()
        self.worker, self.busy, self.first = None, False, True
        lay = QVBoxLayout(self)
        lay.setContentsMargins(26, 16, 26, 16)
        self.btn = QPushButton("⟳  Scan network")
        self.btn.clicked.connect(self.scan)
        self.status = QLabel("")
        self.status.setObjectName("muted")
        title = QLabel("Network Scanner")
        title.setObjectName("title")
        lay.addLayout(hbox(title, self.status, "stretch", self.btn))
        self.table = make_table(["IP address", "MAC address", "Name", "Vendor", ""])
        lay.addWidget(self.table, 1)

    def refresh(self):
        if self.first and self.isVisible():
            self.first = False
            self.scan()

    def scan(self):
        if self.busy:
            return
        self.busy = True
        self.btn.setEnabled(False)
        self.status.setText("   scanning…")
        self.worker = ScanWorker()
        self.worker.done.connect(self._done)
        self.worker.start()

    def _done(self, devices, info):
        self.busy = False
        self.btn.setEnabled(True)
        if info.startswith("error"):
            self.status.setText("   " + info)
            return
        self.status.setText(f"   {len(devices)} devices on {info}")
        self.table.setRowCount(len(devices))
        for r, d in enumerate(devices):
            for c, v in enumerate((d["ip"], d["mac"], d["name"] or "—", d["vendor"] or "—", d["note"])):
                item = QTableWidgetItem(v)
                if c == 4 and v:
                    item.setForeground(col(T.accent))
                self.table.setItem(r, c, item)


class FirewallPage(QWidget):
    def __init__(self, db: Database):
        super().__init__()
        self.db, self.store = db, nl.BlockStore()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(26, 16, 26, 16)
        info = QLabel("Blocking an app drops every internet (WAN) address it talked to in the last 7 days, using an nftables "
                      "table named “netwatch” (asks for your password). Other apps using the same addresses are blocked too. "
                      "Rules are cleared on reboot.")
        info.setObjectName("muted")
        info.setWordWrap(True)
        self.unblock_all = QPushButton("Unblock everything")
        self.unblock_all.setObjectName("danger")
        self.unblock_all.clicked.connect(self._clear)
        title = QLabel("Firewall")
        title.setObjectName("title")
        lay.addLayout(hbox(title, "stretch", self.unblock_all))
        lay.addWidget(info)
        self.table = make_table(["App", "Traffic (7 days)", "Status", ""])
        self.table.verticalHeader().setDefaultSectionSize(46)
        lay.addWidget(self.table, 1)

    def refresh(self):
        if not self.isVisible():
            return
        now = int(time.time())
        rows = self.db.top_apps(now - 7 * 86400, now, 60)
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            name = row["name"]
            blocked = name in self.store.apps
            for c, v in enumerate((name, nl.fmt_bytes(row["total"]), "Blocked" if blocked else "Allowed")):
                item = QTableWidgetItem(v)
                if c == 2:
                    item.setForeground(QColor("#e5484d" if blocked else "#2fa866"))
                self.table.setItem(r, c, item)
            btn = QPushButton("Unblock" if blocked else "Block")
            btn.setEnabled(name not in ("Unknown", "System"))
            btn.clicked.connect(lambda _=False, a=name: self.toggle(a))
            self.table.setCellWidget(r, 3, btn)

    def toggle(self, app):
        now = int(time.time())
        previous = dict(self.store.apps)
        if app in self.store.apps:
            del self.store.apps[app]
        else:
            ips = self.db.remote_ips(app, now - 7 * 86400, now)
            if not ips:
                QMessageBox.information(self, "NetWatch", f"No internet addresses recorded for {app} yet.")
                return
            self.store.apps[app] = ips
        ok, msg = nl.apply_nft(self.store.all_ips())
        if ok:
            self.store.save()
        else:
            self.store.apps = previous
            QMessageBox.warning(self, "Firewall", f"Could not apply the rules:\n{msg}")
        self.refresh()

    def _clear(self):
        ok, msg = nl.apply_nft([])
        if ok:
            self.store.apps = {}
            self.store.save()
        else:
            QMessageBox.warning(self, "Firewall", msg)
        self.refresh()


class AlertsPage(QWidget):
    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        lay = QVBoxLayout(self)
        lay.setContentsMargins(26, 16, 26, 16)
        hint = QLabel("Set a daily limit by clicking the bell on the Traffic Monitor gauge")
        hint.setObjectName("muted")
        title = QLabel("Alerts")
        title.setObjectName("title")
        lay.addLayout(hbox(title, "stretch", hint))
        self.table = make_table(["Time", "Type", "App", "Message"])
        lay.addWidget(self.table, 1)

    def refresh(self):
        if not self.isVisible():
            return
        rows = self.db.recent_alerts(200)
        self.table.setRowCount(len(rows))
        names = {"new_app": "New app", "data_limit": "Data limit"}
        for r, a in enumerate(rows):
            vals = (time.strftime("%d %b %H:%M:%S", time.localtime(a["ts"])), names.get(a["kind"], a["kind"]),
                    a["app"] or "—", a["message"])
            for c, v in enumerate(vals):
                self.table.setItem(r, c, QTableWidgetItem(v))


# ============================================================================== window
class MainWindow(QMainWindow):
    def __init__(self, db: Database):
        super().__init__()
        self.db = db
        self.setWindowTitle("NetWatch")
        self.resize(1320, 840)
        self.setMinimumSize(1120, 720)
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        v = QVBoxLayout(root)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        header = Header()
        header.setFixedHeight(76)
        hl = QHBoxLayout(header)
        hl.setContentsMargins(18, 0, 18, 0)
        self.brand = Brand()
        self.brand.clicked.connect(lambda: self._menu(self.brand, quit_item=True))
        left = QWidget()
        left.setFixedWidth(260)
        left.setStyleSheet("background: transparent;")
        ll = QHBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(self.brand)
        ll.addStretch(1)
        self.nav = NavBar([("traffic", "Traffic Monitor"), ("usage", "Usage"), ("scanner", "Network Scanner"),
                           ("firewall", "Firewall"), ("alerts", "Alerts")])
        self.nav.currentChanged.connect(self._go)
        self.live = QLabel("")
        self.live.setTextFormat(Qt.RichText)
        self.theme_btn = RoundButton("palette", 40)
        self.theme_btn.setToolTip("Themes")
        self.theme_btn.clicked.connect(lambda: self._menu(self.theme_btn))
        rightw = QWidget()
        rightw.setFixedWidth(260)
        rightw.setStyleSheet("background: transparent;")
        rl = QHBoxLayout(rightw)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addStretch(1)
        rl.addWidget(self.live)
        rl.addSpacing(10)
        rl.addWidget(self.theme_btn)
        hl.addWidget(left)
        hl.addStretch(1)
        hl.addWidget(self.nav)
        hl.addStretch(1)
        hl.addWidget(rightw)
        v.addWidget(header)

        self.pages = [TrafficPage(db), UsagePage(db), ScannerPage(), FirewallPage(db), AlertsPage(db)]
        self.stack = QStackedWidget()
        for page in self.pages:
            self.stack.addWidget(page)
        v.addWidget(self.stack, 1)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(1000)
        QTimer.singleShot(50, self.tick)

    def _menu(self, anchor, quit_item=False):
        m = QMenu(self)
        for name in THEMES:
            act = m.addAction(("✓  " if name == T.name else "     ") + name)
            act.triggered.connect(lambda _=False, n=name: self.set_theme(n))
        if quit_item:
            m.addSeparator()
            m.addAction("Quit NetWatch").triggered.connect(QApplication.quit)
        m.exec(anchor.mapToGlobal(QPoint(0, anchor.height())))

    def set_theme(self, name):
        global T
        T = THEMES[name]
        s = load_settings()
        s["theme"] = name
        save_settings(s)
        QApplication.instance().setStyleSheet(build_style(T))
        for w in self.findChildren(QWidget):
            w.update()
        self.tick()

    def _go(self, i):
        self.stack.setCurrentIndex(i)
        self.tick()

    def tick(self):
        page = self.stack.currentWidget()
        if hasattr(page, "refresh"):
            page.refresh()
        try:
            last = self.db.last_traffic_ts()
        except Exception:  # noqa: BLE001
            last = None
        age = time.time() - last if last else None
        if age is not None and -5 < age < 10:
            self.live.setText(f"<span style='color:#2fa866'>●</span> <span style='color:{T.muted}'>recording</span>")
        elif age is not None and age <= -5:
            self.live.setText(f"<span style='color:#e0a526'>●</span> <span style='color:{T.muted}'>clock changed</span>")
        else:
            self.live.setText(f"<span style='color:#e5484d'>●</span> <span style='color:{T.muted}'>collector stopped</span>")


def main():
    global T
    setup_crash_log()
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName("NetWatch")
    app.setDesktopFileName("netwatch")
    icon = QIcon.fromTheme("netwatch")
    if icon.isNull():
        for cand in (HERE.parent / "assets" / "netwatch.svg", HERE.parent / "assets" / "netwatch-256.png"):
            if cand.exists():
                icon = QIcon(str(cand))
                break
    app.setWindowIcon(icon)
    f = QFont()
    f.setFamilies(["Inter", "Roboto", "Noto Sans", "DejaVu Sans"])
    f.setPointSizeF(10)
    app.setFont(f)
    saved = load_settings().get("theme")
    if saved in THEMES:
        T = THEMES[saved]
    app.setStyleSheet(build_style(T))
    try:
        db = Database(readonly=True)
    except Exception as exc:  # noqa: BLE001
        QMessageBox.critical(None, "NetWatch",
                             f"Cannot open the database:\n{exc}\n\nIs the collector running?\n"
                             "systemctl status netwatch-collector")
        return 1
    win = MainWindow(db)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
