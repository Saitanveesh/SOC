"""Research export bundle: CSV + JSON + server-side SVG, redacted.

Produces a self-describing bundle (dict of filename -> text, or
written to a directory) containing raw measurements, metric
definitions, metadata, framework versions, evidence references,
comparison and statistics results, limitations, and SVG plots
(latency / accuracy / resources / comparative bar + line). No
external libraries: SVG is generated as text here.

Redaction is on by default and applied to every exported artefact,
including plot labels: credentials, IP addresses, hostnames, email
addresses and student identifiers are replaced with typed markers
(``[REDACTED:ip]`` etc.) and counted in a redaction report, so the
reader can see what classes of data were removed without seeing the
data. Unavailable metrics export as empty value + reason, never 0.

``data_kind`` (``"lab"`` / ``"synthetic"``) is mandatory and travels
in every file, following ``research_metrics``. Standard library
only, offline.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import platform
import re
import sys
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from . import __version__ as _soc_version
from .measurement_engine import METRIC_DEFINITIONS
from .research_metrics import require_data_kind
from .statistics_engine import cohen_dz, describe

DEFAULT_LIMITATIONS = [
    "Values are computed only from the supplied records; absent "
    "inputs are reported unavailable, not estimated.",
    "Synthetic data (when data_kind is 'synthetic') does not "
    "establish lab or field performance.",
    "Time metrics inherit the clock uncertainty recorded with them; "
    "unknown uncertainty is stated, not treated as zero.",
    "Small samples give wide intervals and low power; p-values are "
    "reported with effect sizes and assumptions, not as proof.",
    "Redaction removes credential/IP/hostname/student-identifier "
    "patterns; it is a safety net, not a substitute for reviewing "
    "the bundle before sharing it. A four-part numeric version "
    "value (for example under software_versions) is "
    "indistinguishable from an IPv4 address and is retained as a "
    "version, so review version fields before sharing.",
]

# -- redaction ------------------------------------------------------------------

# Order matters: structured secrets first, then identifiers, then
# network names, so e.g. an email is not half-eaten as a hostname.
_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("private_key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL), "[REDACTED:private_key]"),
    ("credential", re.compile(
        r"(?i)\b(authorization\s*:\s*(?:bearer|basic))\s+\S+"),
     r"\1 [REDACTED:credential]"),
    # Bare Bearer token without the Authorization header name.
    # Six-plus token characters, so the innocent phrase
    # "bearer token" survives.
    ("credential", re.compile(
        r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{6,}"),
     r"\1 [REDACTED:credential]"),
    # JWT (base64url header starts "eyJ" for a JSON object).
    ("credential", re.compile(
        r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"
        r"\.[A-Za-z0-9_-]{6,}\b"),
     "[REDACTED:credential]"),
    ("credential", re.compile(
        r"(?i)\b(password|passwd|pwd|api[_-]?key|access[_-]?token|"
        r"auth[_-]?token|secret|client[_-]?secret|credential)s?"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED:credential]"),
    ("credential", re.compile(
        r"(?i)\b(auth|authorization|cookie|session(?:[_-]?id)?|jwt|"
        r"passphrase|access[_-]?key|ssh[_-]?key|private[_-]?key)"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED:credential]"),
    # Bare HTTP Basic credentials (base64 user:password).
    ("credential", re.compile(
        r"(?i)\b(basic)\s+(?=[A-Za-z0-9+/]*[\d+/])"
        r"[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])"),
     r"\1 [REDACTED:credential]"),
    # "the secret is <value>" prose form.
    ("credential", re.compile(
        r"(?i)\b(password|passwd|secret|token|api[_-]?key|"
        r"access[_-]?token)(\s+is\s+)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED:credential]"),
    # "password <value>" prose form; common following words that
    # are not values (policy, reset, ...) are left alone.
    ("credential", re.compile(
        r"(?i)\b(password|passwd|passphrase)\s+"
        r"(?!(?:is|was|policy|reset|field|hash|hashes|manager|"
        r"strength|length|expired|expiry|authentication|based|"
        r"required|rotation|spraying|stuffing)\b)"
        r"(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1 [REDACTED:credential]"),
    # Credentials embedded in a URL: scheme://user:password@host
    ("credential", re.compile(
        r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"),
     r"\1[REDACTED:credential]\3"),
    ("credential", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "[REDACTED:credential]"),
    ("credential", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
     "[REDACTED:credential]"),
    ("credential", re.compile(
        r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b"),
     "[REDACTED:credential]"),
    ("email", re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "[REDACTED:email]"),
    ("student_id", re.compile(
        r"(?i)\b(student|roll|enrol(?:l)?ment|registration|reg)"
        r"([ _-]?(?:id|no\.?|number))?(\s*[:#=]\s*)"
        r"([A-Za-z0-9][A-Za-z0-9/_-]{2,})"),
     r"\1\2\3[REDACTED:student_id]"),
    ("student_id", re.compile(r"(?i)\bSTU[-_ ]?\d{3,}\b"),
     "[REDACTED:student_id]"),
    # "student-2027-0042" / "student id 20270042" forms.
    ("student_id", re.compile(
        r"(?i)\b(student|roll|enrol(?:l)?ment|registration)"
        r"(?:[-_](?:id[-_])?|\s+id\s+)"
        r"(\d[A-Za-z0-9/_-]*)"),
     r"\1-[REDACTED:student_id]"),
    ("ip", re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b"),
     "[REDACTED:ip]"),
    # IPv6: require "::" or a hex letter, so clock times
    # (10:02:00) and ratios are not eaten as addresses.
    ("ip", re.compile(
        r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F]{0,4}"
        r"(?::[0-9a-fA-F]{1,4})*(?:%[A-Za-z0-9._-]+)?(?![\w:])|"
        r"(?<![\w:])::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}"
        r"(?:%[A-Za-z0-9._-]+)?(?![\w:])|"
        r"(?<![\w:])(?=[0-9a-fA-F:]*[a-fA-F])"
        r"(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}"
        r"(?:%[A-Za-z0-9._-]+)?(?![\w:])"),
     "[REDACTED:ip]"),
    # Hostnames: internal suffixes, or a dotted name ending in a
    # known TLD. File extensions are deliberately not TLDs here, so
    # "measurements.csv" and "plot.svg" survive.
    ("hostname", re.compile(
        r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
        r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
        r"\.(?:local|lan|internal|intranet|corp|home|lab|test|"
        r"example|invalid|onion|arpa|localdomain|"
        r"ac\.in|co\.in|co\.uk|org\.uk|ac\.uk|gov\.uk|"
        r"com\.au|net\.au|org\.au|co\.nz|com\.br|co\.jp|"
        r"com\.cn|com\.tw|co\.kr|co\.za|com\.sg|com\.hk|"
        r"com|net|org|io|edu|gov|in|info|biz|dev|app|ai|co|me|"
        r"xyz|website|space|store|cloud|online|site|tech)"
        r"\b(?::\d{1,5})?"),
     "[REDACTED:hostname]"),
    # Bare Windows machine names (DESKTOP-XXXX / LAPTOP-XXXX).
    ("hostname", re.compile(
        r"(?i)\b(?:DESKTOP|LAPTOP)-[A-Z0-9]{4,}\b"),
     "[REDACTED:hostname]"),
    # host=/server= values: require a digit, dot or hyphen so role
    # names ("host: victim") survive while machine names do not.
    ("hostname", re.compile(
        r"(?i)\b(hostname|host|server|machine)(\s*[:=]\s*)"
        r"((?=[A-Za-z0-9._-]*[0-9._-])[A-Za-z0-9][A-Za-z0-9._-]*)"),
     r"\1\2[REDACTED:hostname]"),
]

_SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|passphrase|secret|token|api[_-]?key|"
    r"access[_-]?key|ssh[_-]?key|credential|private[_-]?key|"
    r"cookie|session[_-]?id|jwt|bearer|student|roll[_-]?no|enrol|"
    r"email|hostname|ip[_-]?address|^ip$|username|user[_-]?name|"
    r"(?:^|[_-])auth(?:[_-]id)?$|"
    r"(?:^|[_-])user(?:[_-]?(?:id|name|email))?$|"
    r"(?:^|[_-])session$)")
# Exact keys whose scalar values are identifiers by design and must
# survive: framework versions look like IPs (1.2.3.4) but are not
# addresses. Exact match only, never a subtree exemption, and a
# sensitive key always wins (QA defect D1: "os_version" previously
# exempted planted credentials from redaction).
# Only a literal "version" key (or a direct scalar inside a
# *_versions mapping) earns the exemption: a metric, status,
# formula or unit whose whole value is "10.24.8.15" is an address
# planted in a label, not a version, and must be redacted.
_EXEMPT_KEYS = frozenset({"version"})
_VERSION_VALUE = re.compile(r"^\d+(\.\d+){1,3}([-.+][\w.]+)?$")


def redact_text(text: Any) -> tuple[str, dict[str, int]]:
    """Redact one string; return (redacted, counts by category)."""
    if not isinstance(text, str):
        text = str(text)
    counts: dict[str, int] = {}
    for category, pattern, replacement in _PATTERNS:
        text, made = pattern.subn(replacement, text)
        if made:
            counts[category] = counts.get(category, 0) + made
    return text, counts


def redact_obj(value: Any, *, _key: str = "",
               _exempt: bool = False,
               _versions: bool = False) -> tuple[Any, dict[str, int]]:
    """Deep-redact a JSON-like structure.

    Values under sensitive keys (password, student_id, hostname, ...)
    are replaced wholesale; other strings go through pattern
    redaction, and so do object keys (an IP or secret used as a key
    must not survive either). The version exemption is scalar-only:
    a direct string value under an exact exempt key, or directly
    inside a ``*_versions`` mapping, survives only when it is
    purely version-shaped (``"1.2.3.4"``), so a framework version
    is not eaten as an IP. The exemption never propagates into a
    nested object or list (QA defect D7: an IP nested under
    ``status``/``version`` previously survived).
    """
    counts: dict[str, int] = {}

    def merge(sub: dict[str, int]) -> None:
        for category, made in sub.items():
            counts[category] = counts.get(category, 0) + made

    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            key_text = str(key)
            # Keys are exported text too: redact secret/IP-shaped
            # keys, keeping the original key object when unchanged.
            redacted_key, sub = redact_text(key_text)
            merge(sub)
            # Keys are normalised to strings (JSON object keys
            # are strings); an int key kept as-is would crash
            # sorted JSON encoding and vanish from CSV columns.
            out_key: Any = redacted_key
            if out_key in out:
                suffix = 2
                while f"{out_key} ({suffix})" in out:
                    suffix += 1
                out_key = f"{out_key} ({suffix})"
            if _SENSITIVE_KEY.search(key_text) and \
                    item not in (None, "", [], {}):
                category = ("student_id" if re.search(
                    r"(?i)student|roll|enrol", key_text) else
                    "email" if "email" in key_text.lower() else
                    "hostname" if "host" in key_text.lower() else
                    "ip" if "ip" in key_text.lower() else "credential")
                out[out_key] = f"[REDACTED:{category}]"
                counts[category] = counts.get(category, 0) + 1
            else:
                lowered = key_text.lower()
                redacted, sub = redact_obj(
                    item, _key=key_text,
                    # Exempt only this direct scalar, never a
                    # subtree: containers reset the flag.
                    _exempt=isinstance(item, str) and (
                        lowered in _EXEMPT_KEYS or _versions),
                    _versions=isinstance(item, dict) and (
                        lowered == "versions"
                        or lowered.endswith("_versions")))
                out[out_key] = redacted
                merge(sub)
        return out, counts
    if isinstance(value, (list, tuple)):
        out_list = []
        for item in value:
            redacted, sub = redact_obj(item, _key=_key)
            out_list.append(redacted)
            merge(sub)
        return out_list, counts
    if isinstance(value, str):
        if _exempt and _VERSION_VALUE.match(value.strip()):
            return value, counts
        redacted, sub = redact_text(value)
        merge(sub)
        return redacted, counts
    return value, counts


def _export_safe(value: Any) -> Any:
    """Structural normalisation applied to every exported value,
    redacted or not: dict keys become strings (collisions after
    conversion are suffixed, never overwritten), tuples become
    lists, non-finite floats become None (missing, never an
    invalid-JSON ``NaN``/``Infinity`` token), lone surrogates are
    replaced so the bundle is encodable UTF-8, and bytes are
    decoded with replacement so redaction can see their text."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            text_key = str(key).encode(
                "utf-8", "replace").decode("utf-8")
            if text_key in out:
                suffix = 2
                while f"{text_key} ({suffix})" in out:
                    suffix += 1
                text_key = f"{text_key} ({suffix})"
            out[text_key] = _export_safe(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_export_safe(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


# -- CSV helpers ------------------------------------------------------------------


def _csv_safe(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float) and not math.isfinite(value):
        return ""
    if isinstance(value, (dict, list, tuple)):
        text = json.dumps(_export_safe(value), sort_keys=True,
                          default=str, allow_nan=False)
    elif isinstance(value, bool):
        text = "true" if value else "false"
    else:
        text = str(value)
    # Spreadsheet formula-injection guard (same as research_metrics).
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def records_to_csv(records: list[dict], *, data_kind: str) -> str:
    """Raw records as CSV with a leading data_kind column."""
    kind = require_data_kind(data_kind)
    rows = [_export_safe(row) for row in records]
    # Sorted columns: deterministic regardless of input key
    # order, so verify_bundle can regenerate the CSV exactly
    # from the JSON records (whose keys are sorted).
    keys = sorted({key for row in rows for key in row
                   if key != "data_kind"})
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["data_kind"] + [_csv_safe(k) for k in keys])
    for row in rows:
        writer.writerow([kind] + [_csv_safe(row.get(k)) for k in keys])
    return output.getvalue()


def metrics_to_csv(metrics: dict[str, dict], *, data_kind: str) -> str:
    """One row per metric; unavailable = empty value + reason."""
    kind = require_data_kind(data_kind)
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["data_kind", "metric", "value", "unit", "status",
                     "undefined_reason", "numerator", "denominator",
                     "sample_count", "excluded_count", "evidence_refs"])
    for name in sorted(metrics):
        metric = metrics[name]
        writer.writerow([
            kind, _csv_safe(name), _csv_safe(metric.get("value")),
            _csv_safe(metric.get("unit", "")),
            _csv_safe(metric.get("status", "")),
            _csv_safe(metric.get("undefined_reason")),
            _csv_safe(metric.get("numerator")),
            _csv_safe(metric.get("denominator")),
            _csv_safe(metric.get("sample_count")),
            _csv_safe(metric.get("excluded_count")),
            _csv_safe(metric.get("evidence_refs") or []),
        ])
    return output.getvalue()


def definitions_to_csv(definitions: dict[str, dict]) -> str:
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["metric", "formula", "boundary", "unit",
                     "direction", "required_records", "missing_policy"])
    for name in sorted(definitions, key=str):
        d = definitions[name] if isinstance(
            definitions[name], dict) else {}
        writer.writerow([_csv_safe(name),
                         _csv_safe(d.get("formula", "")),
                         _csv_safe(d.get("boundary", "")),
                         _csv_safe(d.get("unit", "")),
                         _csv_safe(d.get("direction", "")),
                         _csv_safe(d.get("required_records", "")),
                         _csv_safe(d.get("missing_policy", ""))])
    return output.getvalue()


# -- SVG plots (server-side, no external libraries) -------------------------------

_PALETTE = ["#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed",
            "#0891b2", "#db2777", "#65a30d"]


def _svg_open(width: int, height: int, title: str) -> list[str]:
    # Attribute context: quotes must be escaped too, or a
    # title/metric name containing '"' breaks out of aria-label
    # (QA defect D11).
    aria_label = _xml_escape(
        title, {'"': "&quot;", "'": "&apos;"})
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{aria_label}">',
        "<style>text{font-family:sans-serif;font-size:12px;fill:#111}"
        ".title{font-size:15px;font-weight:bold}"
        ".axis{stroke:#666;stroke-width:1}"
        ".grid{stroke:#ddd;stroke-width:1}</style>",
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text class="title" x="{width / 2}" y="22" '
        f'text-anchor="middle">{_xml_escape(title)}</text>',
    ]


def _usable_points(series: Any) -> list[tuple[str, float]]:
    """[(label, value)] from dict or [(label, value)] input.

    None / non-finite values are skipped (unavailable is not zero);
    the caller notes how many were skipped.
    """
    items = series.items() if isinstance(series, dict) else series
    points = []
    for label, value in items:
        if isinstance(value, dict):  # a measurement result
            value = value.get("value")
        if isinstance(value, (int, float)) \
                and not isinstance(value, bool) and math.isfinite(value):
            points.append((str(label), float(value)))
    return points


def bar_chart_svg(series: Any, *, title: str, y_label: str = "",
                  width: int = 720, height: int = 420) -> str:
    """Bar chart SVG. Unavailable (None) entries are omitted and the
    omission is stated on the chart, never drawn as a zero bar."""
    raw_count = len(series) if hasattr(series, "__len__") else 0
    points = _usable_points(series)
    skipped = raw_count - len(points)
    parts = _svg_open(width, height, title)
    left, right, top, bottom = 70, width - 20, 40, height - 70
    if not points:
        parts.append(f'<text x="{width / 2}" y="{height / 2}" '
                     'text-anchor="middle">no available values to '
                     'plot (unavailable metrics are not zero)</text>')
        parts.append("</svg>")
        return "\n".join(parts) + "\n"
    y_max = max(v for _, v in points)
    y_min = min(0.0, min(v for _, v in points))
    span = (y_max - y_min) or 1.0
    y_max += 0.08 * span

    def y_pos(value: float) -> float:
        return bottom - (value - y_min) / (y_max - y_min) * (bottom - top)

    for step in range(5):
        tick = y_min + (y_max - y_min) * step / 4
        y = y_pos(tick)
        parts.append(f'<line class="grid" x1="{left}" y1="{y:.1f}" '
                     f'x2="{right}" y2="{y:.1f}"/>')
        parts.append(f'<text x="{left - 6}" y="{y + 4:.1f}" '
                     f'text-anchor="end">{tick:.4g}</text>')
    zero_y = y_pos(0.0)
    parts.append(f'<line class="axis" x1="{left}" y1="{zero_y:.1f}" '
                 f'x2="{right}" y2="{zero_y:.1f}"/>')
    slot = (right - left) / len(points)
    bar_w = min(64.0, slot * 0.62)
    for i, (label, value) in enumerate(points):
        x = left + slot * i + (slot - bar_w) / 2
        y = y_pos(max(value, 0.0)) if value >= 0 else zero_y
        bar_h = abs(y_pos(value) - zero_y)
        colour = _PALETTE[i % len(_PALETTE)]
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" '
                     f'height="{bar_h:.1f}" fill="{colour}"/>')
        parts.append(f'<text x="{x + bar_w / 2:.1f}" '
                     f'y="{min(y, zero_y) - 5:.1f}" text-anchor="middle">'
                     f'{value:.4g}</text>')
        parts.append(
            f'<text x="{x + bar_w / 2:.1f}" y="{bottom + 16}" '
            f'text-anchor="end" transform="rotate(-30 '
            f'{x + bar_w / 2:.1f} {bottom + 16})">'
            f'{_xml_escape(label)}</text>')
    if y_label:
        parts.append(f'<text x="16" y="{height / 2}" text-anchor="middle" '
                     f'transform="rotate(-90 16 {height / 2})">'
                     f'{_xml_escape(y_label)}</text>')
    if skipped:
        parts.append(f'<text x="{left}" y="{height - 8}">'
                     f'{skipped} unavailable value(s) omitted '
                     '(not plotted as zero)</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def line_chart_svg(series: Any, *, title: str, x_label: str = "",
                   y_label: str = "", width: int = 720,
                   height: int = 420) -> str:
    """Line chart SVG. ``series`` is {name: [(x, y), ...]} or
    {name: [y, ...]} (x = index). None y values break the line
    instead of dropping to zero."""
    if not isinstance(series, dict) or not series:
        raise ValueError("series must be a non-empty {name: points} object")
    parsed: dict[str, list[tuple[float, float | None]]] = {}
    for name, points in series.items():
        rows = []
        for i, point in enumerate(points):
            if isinstance(point, (list, tuple)) and len(point) == 2:
                x, y = point
            else:
                x, y = i, point
            usable_y = float(y) if isinstance(y, (int, float)) \
                and not isinstance(y, bool) and math.isfinite(y) else None
            rows.append((float(x), usable_y))
        parsed[str(name)] = rows
    parts = _svg_open(width, height, title)
    left, right, top, bottom = 70, width - 130, 40, height - 60
    all_x = [x for rows in parsed.values() for x, _ in rows]
    all_y = [y for rows in parsed.values() for _, y in rows if y is not None]
    if not all_y:
        parts.append(f'<text x="{width / 2}" y="{height / 2}" '
                     'text-anchor="middle">no available values to '
                     'plot (unavailable metrics are not zero)</text>')
        parts.append("</svg>")
        return "\n".join(parts) + "\n"
    x_min, x_max = min(all_x), max(all_x)
    y_min, y_max = min(0.0, min(all_y)), max(all_y)
    if x_max == x_min:
        x_max = x_min + 1
    if y_max == y_min:
        y_max = y_min + 1
    y_max += 0.08 * (y_max - y_min)

    def x_pos(x: float) -> float:
        return left + (x - x_min) / (x_max - x_min) * (right - left)

    def y_pos(y: float) -> float:
        return bottom - (y - y_min) / (y_max - y_min) * (bottom - top)

    for step in range(5):
        tick = y_min + (y_max - y_min) * step / 4
        y = y_pos(tick)
        parts.append(f'<line class="grid" x1="{left}" y1="{y:.1f}" '
                     f'x2="{right}" y2="{y:.1f}"/>')
        parts.append(f'<text x="{left - 6}" y="{y + 4:.1f}" '
                     f'text-anchor="end">{tick:.4g}</text>')
    parts.append(f'<line class="axis" x1="{left}" y1="{bottom}" '
                 f'x2="{right}" y2="{bottom}"/>')
    parts.append(f'<text x="{left}" y="{bottom + 18}">{x_min:.4g}</text>')
    parts.append(f'<text x="{right}" y="{bottom + 18}" '
                 f'text-anchor="end">{x_max:.4g}</text>')
    for i, (name, rows) in enumerate(sorted(parsed.items())):
        colour = _PALETTE[i % len(_PALETTE)]
        segment: list[str] = []
        segments: list[list[str]] = []
        for x, y in rows:
            if y is None:
                if segment:
                    segments.append(segment)
                    segment = []
                continue
            segment.append(f"{x_pos(x):.1f},{y_pos(y):.1f}")
            parts.append(f'<circle cx="{x_pos(x):.1f}" cy="{y_pos(y):.1f}" '
                         f'r="3" fill="{colour}"/>')
        if segment:
            segments.append(segment)
        for seg in segments:
            if len(seg) > 1:
                parts.append(f'<polyline points="{" ".join(seg)}" '
                             f'fill="none" stroke="{colour}" '
                             'stroke-width="2"/>')
        legend_y = top + 14 + i * 18
        parts.append(f'<line x1="{right + 12}" y1="{legend_y - 4}" '
                     f'x2="{right + 34}" y2="{legend_y - 4}" '
                     f'stroke="{colour}" stroke-width="2"/>')
        parts.append(f'<text x="{right + 40}" y="{legend_y}">'
                     f'{_xml_escape(name)}</text>')
    if x_label:
        parts.append(f'<text x="{(left + right) / 2}" y="{height - 10}" '
                     f'text-anchor="middle">{_xml_escape(x_label)}</text>')
    if y_label:
        parts.append(f'<text x="16" y="{height / 2}" text-anchor="middle" '
                     f'transform="rotate(-90 16 {height / 2})">'
                     f'{_xml_escape(y_label)}</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def _metric_series(metrics: dict, names: tuple[str, ...]) -> dict:
    return {name: (metrics.get(name) or {}).get("value") for name in names}


def latency_plot_svg(metrics: dict, *, data_kind: str) -> str:
    kind = require_data_kind(data_kind)
    return bar_chart_svg(
        _metric_series(metrics, ("mttd", "mean_time_to_investigate",
                                 "mttr", "recovery_time",
                                 "twin_sync_latency")),
        title=f"Latency metrics ({kind} data)", y_label="seconds")


def accuracy_plot_svg(metrics: dict, *, data_kind: str) -> str:
    kind = require_data_kind(data_kind)
    return bar_chart_svg(
        _metric_series(metrics, ("precision", "recall", "f1",
                                 "reconstruction_accuracy",
                                 "evidence_traceability",
                                 "twin_state_accuracy",
                                 "defensive_effectiveness")),
        title=f"Accuracy / effectiveness metrics ({kind} data)",
        y_label="ratio")


def resource_plot_svg(metrics: dict, *, data_kind: str) -> str:
    """CPU% and memory MB have different units, so this is a small
    two-panel summary rather than one misleading shared axis."""
    kind = require_data_kind(data_kind)
    cpu = (metrics.get("cpu_percent") or {}).get("value")
    memory = (metrics.get("memory_mb") or {}).get("value")
    throughput = (metrics.get("throughput") or {}).get("value")
    storage = (metrics.get("storage_bytes") or {}).get("value")

    def fmt(value, unit):
        return "unavailable" if value is None else f"{value:.4g} {unit}"

    parts = _svg_open(720, 300, f"Resource use ({kind} data)")
    rows = [("CPU (mean)", fmt(cpu, "%")),
            ("Memory (mean)", fmt(memory, "MB")),
            ("Throughput", fmt(throughput, "records/second")),
            ("Storage (total)", fmt(storage, "bytes"))]
    for i, (label, value) in enumerate(rows):
        y = 80 + i * 48
        parts.append(f'<text x="90" y="{y}">{_xml_escape(label)}</text>')
        parts.append(f'<rect x="300" y="{y - 16}" width="300" height="24" '
                     f'fill="{_PALETTE[i % len(_PALETTE)]}" opacity="0.25"/>')
        parts.append(f'<text x="310" y="{y}">{_xml_escape(value)}</text>')
    parts.append('<text x="90" y="285">different units are listed, '
                 'not plotted on a shared axis</text>')
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def comparative_bar_svg(comparison: dict, *, metric: str,
                        data_kind: str) -> str:
    """Baseline vs variants for one metric from an ablation result."""
    kind = require_data_kind(data_kind)
    series: dict[str, float | None] = {}
    comparisons = (comparison or {}).get("comparisons", {})
    for variant in sorted(comparisons):
        entry = comparisons[variant].get(metric) or {}
        if "baseline" in entry and "baseline" not in series:
            series["baseline"] = entry["baseline"].get("mean")
        treatment = entry.get("treatment") or {}
        series[variant] = treatment.get("mean")
    return bar_chart_svg(
        series, title=f"{metric}: baseline vs variants ({kind} data)",
        y_label=metric)


def comparative_line_svg(series: dict, *, title: str,
                         data_kind: str, x_label: str = "run",
                         y_label: str = "") -> str:
    kind = require_data_kind(data_kind)
    return line_chart_svg(series, title=f"{title} ({kind} data)",
                          x_label=x_label, y_label=y_label)


# -- bundle -----------------------------------------------------------------------


def framework_versions(extra: dict | None = None) -> dict:
    versions = {
        "soc": _soc_version,
        "python": platform.python_version(),
        "platform": sys.platform,
    }
    if extra:
        if not isinstance(extra, dict):
            raise ValueError("framework versions must be an object")
        versions.update({str(k): str(v) for k, v in extra.items()})
    return versions


def _json_text(payload: Any) -> str:
    return json.dumps(_export_safe(payload), indent=2,
                      sort_keys=True, default=str,
                      allow_nan=False) + "\n"


def _manifest_digest(manifest: dict) -> str:
    """SHA-256 over the manifest metadata and file table.

    The digest field itself is excluded, so the manifest can carry
    a self-hash: editing any metadata field (record_count,
    data_kind, a file entry) after export breaks it. This is an
    integrity check, not a signature -- anyone can reseal a forged
    manifest, which is why verify_bundle also recomputes the
    metadata from the bundle contents.
    """
    payload = {key: value for key, value in manifest.items()
               if key != "manifest_sha256"}
    return hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        default=str).encode("utf-8")).hexdigest()


def _seal_manifest(manifest: dict, files: dict[str, str]) -> None:
    """Fill the file hash table, self-hash, and manifest.json."""
    manifest["files"] = {
        name: {"sha256": hashlib.sha256(
            content.encode("utf-8")).hexdigest(),
               "bytes": len(content.encode("utf-8"))}
        for name, content in sorted(files.items())
        if name != "manifest.json"
    }
    manifest["manifest_sha256"] = _manifest_digest(manifest)
    files["manifest.json"] = _json_text(manifest)


def export_bundle(*, data_kind: str,
                  raw_measurements: list[dict] | None = None,
                  metrics: dict[str, dict] | None = None,
                  definitions: dict[str, dict] | None = None,
                  metadata: dict | None = None,
                  versions: dict | None = None,
                  evidence_refs: list | None = None,
                  comparison: dict | None = None,
                  statistics: dict | None = None,
                  limitations: list[str] | None = None,
                  comparative_series: dict | None = None,
                  redact: bool = True) -> dict:
    """Build the export bundle as {filename: text} plus a manifest.

    ``metrics`` is the ``metrics`` dict from
    ``measurement_engine.measure_all`` (or any {name: measurement}).
    Everything is redacted unless ``redact=False``, which is recorded
    as a warning in the manifest. The manifest carries a SHA-256 per
    file so a recipient can verify the bundle was not altered.
    """
    kind = require_data_kind(data_kind)
    raw = raw_measurements or []
    if not isinstance(raw, (list, tuple)) or \
            any(not isinstance(r, dict) for r in raw):
        raise ValueError("raw_measurements must be a list of objects")
    metrics = metrics or {}
    if not isinstance(metrics, dict) or any(
            not isinstance(v, dict) for v in metrics.values()):
        raise ValueError(
            "metrics must be an object of measurement objects")
    for _name, _value in (("comparison", comparison),
                          ("statistics", statistics),
                          ("comparative_series", comparative_series)):
        if _value is not None and not isinstance(_value, dict):
            raise ValueError(f"{_name} must be an object")
    definitions = definitions or METRIC_DEFINITIONS
    metadata = metadata or {}
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if limitations is not None and not isinstance(
            limitations, (list, tuple)):
        raise ValueError("limitations must be a list of strings")
    limitations = list(limitations) if limitations is not None \
        else list(DEFAULT_LIMITATIONS)

    redaction_counts: dict[str, int] = {}

    def clean(value: Any) -> Any:
        # Structural normalisation (string keys, finite numbers,
        # encodable text) applies even when redaction is off, so
        # the bundle is always valid JSON/CSV; only the pattern
        # redaction is optional.
        value = _export_safe(value)
        if not redact:
            return value
        redacted, counts = redact_obj(value)
        for category, made in counts.items():
            redaction_counts[category] = \
                redaction_counts.get(category, 0) + made
        return redacted

    # Versions are caller-supplied text and are redacted like
    # everything else (QA defect D7); wrapping them under the
    # framework_versions key keeps purely version-shaped values
    # ("4.9.0.1") from being eaten as IP addresses.
    versions_payload = clean(
        {"framework_versions": framework_versions(versions)}
    )["framework_versions"]
    raw_clean = clean(list(raw))
    metrics_clean = clean(metrics)
    metadata_clean = clean(metadata)
    evidence_clean = clean(list(evidence_refs or []))
    comparison_clean = clean(comparison) if comparison else None
    statistics_clean = clean(statistics) if statistics else None
    limitations_clean = clean(limitations)
    series_clean = clean(comparative_series) if comparative_series else None
    # Definitions are framework text (formulas/boundaries), not data;
    # still pass them through so a custom definition cannot smuggle
    # an identifier out.
    definitions_clean = clean(definitions)

    files: dict[str, str] = {}
    files["raw_measurements.json"] = _json_text({
        "data_kind": kind, "record_count": len(raw_clean),
        "records": raw_clean})
    files["raw_measurements.csv"] = records_to_csv(raw_clean,
                                                   data_kind=kind)
    files["measurements.json"] = _json_text({
        "data_kind": kind, "metrics": metrics_clean})
    files["measurements.csv"] = metrics_to_csv(metrics_clean,
                                               data_kind=kind)
    files["metric_definitions.json"] = _json_text({
        "data_kind": kind, "definitions": definitions_clean})
    files["metric_definitions.csv"] = definitions_to_csv(definitions_clean)
    files["metadata.json"] = _json_text({
        "data_kind": kind, "metadata": metadata_clean,
        "framework_versions": versions_payload,
        "evidence_refs": evidence_clean})
    if comparison_clean is not None:
        files["comparison.json"] = _json_text({
            "data_kind": kind, "comparison": comparison_clean})
    if statistics_clean is not None:
        files["statistics.json"] = _json_text({
            "data_kind": kind, "statistics": statistics_clean})
    files["limitations.txt"] = (
        f"Limitations ({kind} data)\n"
        + "\n".join(f"- {item}" for item in limitations_clean) + "\n")
    files["plots/latency.svg"] = latency_plot_svg(metrics_clean,
                                                  data_kind=kind)
    files["plots/accuracy.svg"] = accuracy_plot_svg(metrics_clean,
                                                    data_kind=kind)
    files["plots/resources.svg"] = resource_plot_svg(metrics_clean,
                                                     data_kind=kind)
    if comparison_clean:
        for metric in sorted(
                (comparison_clean.get("baseline_metrics") or [])):
            safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(metric))
            files[f"plots/comparative_{safe}.svg"] = comparative_bar_svg(
                comparison_clean, metric=str(metric), data_kind=kind)
    if series_clean:
        files["plots/comparative_line.svg"] = comparative_line_svg(
            series_clean, title="Comparative series", data_kind=kind)

    # No final text sweep over generated files: every value
    # interpolated into CSV/SVG/text was already redacted as an
    # object above, and a blind sweep corrupted legitimate
    # content -- it ate the SVG xmlns host (www.w3.org) and
    # IP-shaped version values in CSV cells, making CSV disagree
    # with the JSON it is supposed to mirror.

    manifest = {
        "bundle_type": "research_export",
        "data_kind": kind,
        "record_count": len(raw_clean),
        "framework_versions": versions_payload,
        "evidence_count": len(evidence_clean),
        # Optional files are named in the manifest so deleting
        # one together with its hash entry (and resealing) is
        # still detected by verify_bundle.
        "comparison_file": ("comparison.json"
                            if comparison_clean is not None
                            else None),
        "statistics_file": ("statistics.json"
                            if statistics_clean is not None
                            else None),
        "comparative_line_plot": (
            "plots/comparative_line.svg" if series_clean else None),
        "redaction": {
            "applied": redact,
            "counts_by_category": redaction_counts,
            "total": sum(redaction_counts.values()),
            "warning": (None if redact else
                        "redaction was disabled by the caller; review "
                        "for credentials/IPs/hostnames/student "
                        "identifiers before sharing"),
        },
        "limitations_file": "limitations.txt",
        "manifest_note": "manifest_sha256 is a self-hash over this "
                         "manifest's metadata and file table; it is "
                         "an integrity check, not a signature",
    }
    _seal_manifest(manifest, files)
    return {"data_kind": kind, "files": files, "manifest": manifest}


def write_bundle(bundle: dict, directory: Any) -> list[str]:
    """Write an export_bundle() result under ``directory``.

    Refuses path traversal in filenames. Returns sorted relative
    paths written.
    """
    files = (bundle or {}).get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("bundle must come from export_bundle()")
    root = Path(directory)
    written = []
    for name, content in sorted(files.items()):
        target = (root / name).resolve()
        if root.resolve() not in target.parents and \
                target != root.resolve():
            raise ValueError(f"refusing to write outside bundle dir: "
                             f"{name!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        # newline="" keeps the bytes identical to the hashed
        # text on every platform (default translation would
        # rewrite \n to \r\n on Windows and break every hash).
        target.write_text(content, encoding="utf-8", newline="")
        written.append(name)
    return written


# -- reproducible export bundle ---------------------------------------------------
#
# A stricter bundle for results that someone else must be able to
# recompute without this framework: the dataset (JSON + CSV, split by
# data_origin), metric definitions, experiment / protocol / config /
# software versions, an evidence manifest with hashes, limitations,
# headline statistics, and a standalone standard-library analysis
# script that recomputes those headline statistics from the exported
# dataset alone. The script contains no record data; it reads the
# dataset file beside it (or one named on the command line).
#
# ``data_origin`` here is the study phase -- "development", "pilot"
# or "final" -- and is mandatory on every record. Origins are never
# pooled: every statistic is grouped by origin, and per-origin
# dataset files are written alongside the combined labelled dataset.
# This is separate from ``data_kind`` ("lab" / "synthetic"), which
# also travels in every file.
#
# Negative and failed records are retained in the dataset and counted
# in the manifest. A record whose status marks a failed run (see
# FAILED_STATUSES) or whose value is missing is excluded from the
# numeric statistics and counted as excluded; a valid negative
# outcome (status "negative" with a numeric value) is included like
# any other measurement. Nothing is dropped silently.

DATA_ORIGINS = ("development", "pilot", "final")
FAILED_STATUSES = frozenset({
    "failed", "failure", "error", "invalid", "aborted",
    "cancelled", "canceled",
})

_REPRODUCIBLE_LIMITATIONS = [
    "Development, pilot and final records are labelled and reported "
    "separately; they are never pooled into one statistic.",
    "Failed records and records with missing values are retained in "
    "the dataset, excluded from numeric statistics, and counted as "
    "excluded; valid negative outcomes are included.",
    "The bundled analysis script recomputes headline statistics "
    "from the exported dataset alone; it cannot recover records or "
    "fields removed by redaction.",
    "manifest.json hashes every other file and carries a "
    "self-hash (manifest_sha256) over its own metadata; "
    "verify_bundle recomputes both plus the record counts and "
    "data_kind from the dataset. A self-hash is not a signature: "
    "keep a separate copy or sign the manifest if an adversary "
    "could rewrite the whole bundle.",
]


def require_data_origin(value: Any) -> str:
    """Validate a study-phase label; unlabelled records are refused
    rather than merged into another phase."""
    if not isinstance(value, str) or \
            value.strip().lower() not in DATA_ORIGINS:
        raise ValueError(
            "data_origin is mandatory on every record and must be "
            f"one of {DATA_ORIGINS}, got {value!r}")
    return value.strip().lower()


def _normalise_dataset(dataset: Any) -> list[dict]:
    if not isinstance(dataset, (list, tuple)):
        raise ValueError("dataset must be a list of record objects")
    records = []
    for index, record in enumerate(dataset):
        if not isinstance(record, dict):
            raise ValueError(f"dataset[{index}] must be an object")
        row = dict(record)
        row["data_origin"] = require_data_origin(row.get("data_origin"))
        metric = row.get("metric")
        if not isinstance(metric, str) or not metric.strip():
            raise ValueError(
                f"dataset[{index}] needs a non-empty 'metric'")
        row["metric"] = metric.strip()
        value = row.get("value")
        if value is not None and (isinstance(value, bool)
                                  or not isinstance(value, (int, float))
                                  or not math.isfinite(value)):
            raise ValueError(
                f"dataset[{index}] 'value' must be a finite number "
                "or None (missing is exported as missing, not zero)")
        condition = row.get("condition", row.get("group", "all"))
        row["condition"] = str(condition).strip() or "all"
        status = row.get("status", row.get("outcome", "unspecified"))
        row["status"] = str(status).strip().lower() or "unspecified"
        pair_id = row.get("pair_id")
        row["pair_id"] = None if pair_id in (None, "") else str(pair_id)
        if not row.get("record_id"):
            row["record_id"] = f"record-{index + 1}"
        records.append(row)
    return records


def _usable_value(record: dict) -> float | None:
    if record.get("status") in FAILED_STATUSES:
        return None
    value = record.get("value")
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value):
        return None
    return float(value)


def _is_ambiguous_csv_label(value: Any) -> bool:
    """A label starting with "'" + a formula-guard character
    ("'-baseline") is indistinguishable in CSV from the guarded
    form of "-baseline", so it cannot round-trip exactly."""
    return isinstance(value, str) and len(value) > 1 \
        and value[0] == "'" and value[1] in ("=", "+", "-", "@")


def _validate_pair_conditions(baseline_condition: Any,
                              treatment_condition: Any,
                              confidence: Any) -> tuple[str, str, float]:
    if isinstance(confidence, bool) \
            or not isinstance(confidence, (int, float)) \
            or not 0.0 < float(confidence) < 1.0:
        raise ValueError("confidence must be a number in (0, 1)")
    baseline = str(baseline_condition).strip()
    treatment = str(treatment_condition).strip()
    if not baseline or not treatment:
        raise ValueError(
            "baseline_condition and treatment_condition must be "
            "non-empty")
    if baseline == treatment:
        raise ValueError(
            "baseline_condition and treatment_condition must "
            "differ; paired differences against itself are "
            "meaningless")
    for label in (baseline, treatment):
        if _is_ambiguous_csv_label(label):
            raise ValueError(
                f"condition name {label!r} cannot round-trip "
                "through CSV (leading apostrophe before a "
                "formula-guard character); rename it")
    return baseline, treatment, float(confidence)


def _finite_summary(values: list[float], confidence: float) -> dict:
    """describe() with overflow/non-finite results refused as a
    clear ValueError instead of an OverflowError crash or an
    invalid-JSON Infinity in the exported headline."""
    try:
        summary = describe(values, confidence=confidence)
    except OverflowError:
        raise ValueError(
            "values are too large in magnitude to summarise "
            "without overflow; rescale the metric (for example "
            "to smaller units) before exporting") from None
    for field in ("mean", "median", "sample_sd"):
        value = summary.get(field)
        if value is not None and not math.isfinite(value):
            raise ValueError(
                "headline statistic is not finite; rescale the "
                "metric before exporting")
    for field in ("low", "high"):
        value = summary["mean_ci"].get(field)
        if value is not None and not math.isfinite(value):
            raise ValueError(
                "headline confidence interval is not finite; "
                "rescale the metric before exporting")
    return summary


def headline_statistics(records: list[dict], *,
                        baseline_condition: str = "baseline",
                        treatment_condition: str = "treatment",
                        confidence: float = 0.95) -> dict:
    """Headline statistics grouped by data_origin, never pooled.

    Per (data_origin, metric, condition): n, excluded and failed
    counts, mean, median, sample SD and a t-based mean CI. Per
    (data_origin, metric) with baseline/treatment records: paired
    differences matched on pair_id within the same origin and
    metric, their mean/median/SD/CI and Cohen dz. This is exactly
    what the bundled analysis script recomputes from the dataset.
    """
    baseline_condition, treatment_condition, confidence = \
        _validate_pair_conditions(baseline_condition,
                                  treatment_condition, confidence)
    # Normalise exactly as the bundled script does when reading
    # the exported dataset, so both paths group identically.
    normalised: list[dict] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"records[{index}] must be an object")
        metric = record.get("metric")
        condition = record.get("condition")
        if not isinstance(metric, str) or not metric.strip():
            raise ValueError(
                f"records[{index}] needs a non-empty 'metric'")
        if not isinstance(condition, str) or not condition.strip():
            raise ValueError(
                f"records[{index}] needs a non-empty 'condition'")
        pair_id = record.get("pair_id")
        normalised.append({
            **record,
            "data_origin": require_data_origin(
                record.get("data_origin")),
            "metric": metric.strip(),
            "condition": condition.strip(),
            "status": str(record.get("status")
                          or "unspecified").strip().lower()
                      or "unspecified",
            "pair_id": None if pair_id in (None, "")
                       else str(pair_id),
        })
    records = normalised
    groups: dict[tuple, list[dict]] = {}
    for record in records:
        key = (record["data_origin"], record["metric"],
               record["condition"])
        groups.setdefault(key, []).append(record)
    group_rows = []
    for (origin, metric, condition), rows in sorted(groups.items()):
        values = [v for v in (_usable_value(r) for r in rows)
                  if v is not None]
        summary = _finite_summary(values, confidence)
        group_rows.append({
            "data_origin": origin, "metric": metric,
            "condition": condition,
            "n": len(values),
            "excluded_count": len(rows) - len(values),
            "failed_count": sum(
                1 for r in rows
                if str(r.get("status") or "").strip().lower()
                in FAILED_STATUSES),
            "mean": summary["mean"], "median": summary["median"],
            "sample_sd": summary["sample_sd"],
            "mean_ci": {"low": summary["mean_ci"]["low"],
                        "high": summary["mean_ci"]["high"],
                        "confidence": confidence},
        })
    paired_rows = []
    pair_keys = sorted({(r["data_origin"], r["metric"]) for r in records
                        if r["condition"] in (baseline_condition,
                                              treatment_condition)})
    for origin, metric in pair_keys:
        rows = [r for r in records
                if r["data_origin"] == origin and r["metric"] == metric
                and r["condition"] in (baseline_condition,
                                       treatment_condition)]
        by_pair: dict[tuple, float] = {}
        seen_pairs: set[str] = set()
        missing_pair_id = 0
        for record in rows:
            if record.get("pair_id") is None:
                missing_pair_id += 1
                continue
            seen_pairs.add(record["pair_id"])
            value = _usable_value(record)
            if value is None:
                continue
            slot = (record["pair_id"], record["condition"])
            if slot in by_pair:
                raise ValueError(
                    f"duplicate paired record for pair_id "
                    f"{record['pair_id']!r}, metric {metric!r}, "
                    f"condition {record['condition']!r}, "
                    f"data_origin {origin!r}")
            by_pair[slot] = value
        differences = [
            by_pair[(pair, treatment_condition)]
            - by_pair[(pair, baseline_condition)]
            for pair in sorted(seen_pairs)
            if (pair, baseline_condition) in by_pair
            and (pair, treatment_condition) in by_pair
        ]
        if any(not math.isfinite(d) for d in differences):
            raise ValueError(
                "paired differences overflow; rescale the metric "
                "before exporting")
        summary = _finite_summary(differences, confidence)
        try:
            dz_value = cohen_dz(differences)["value"]
        except OverflowError:
            raise ValueError(
                "paired differences are too large to summarise "
                "without overflow; rescale the metric before "
                "exporting") from None
        if dz_value is not None and not math.isfinite(dz_value):
            raise ValueError(
                "Cohen dz is not finite; rescale the metric "
                "before exporting")
        paired_rows.append({
            "data_origin": origin, "metric": metric,
            "baseline_condition": baseline_condition,
            "treatment_condition": treatment_condition,
            "n_pairs": len(differences),
            "unpaired_count": (len(seen_pairs) - len(differences)
                               + missing_pair_id),
            "mean_difference": summary["mean"],
            "median_difference": summary["median"],
            "sd_difference": summary["sample_sd"],
            "mean_difference_ci": {
                "low": summary["mean_ci"]["low"],
                "high": summary["mean_ci"]["high"],
                "confidence": confidence},
            "cohen_dz": dz_value,
        })
    return {"confidence": confidence, "groups": group_rows,
            "paired": paired_rows}


def _dataset_csv(records: list[dict], *, data_kind: str) -> str:
    core = ["data_origin", "record_id", "pair_id", "metric",
            "condition", "status", "value", "evidence_refs"]
    records = [_export_safe(row) for row in records]
    extras = sorted({key for row in records for key in row
                     if key not in core and key != "data_kind"})
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["data_kind"] + core
                    + [_csv_safe(k) for k in extras])
    for row in records:
        cells = [data_kind]
        for key in core + extras:
            value = row.get(key)
            if key == "value" and isinstance(value, (int, float)) \
                    and not isinstance(value, bool) \
                    and math.isfinite(value):
                # Plain number, so a negative value is not mangled
                # by the spreadsheet formula guard.
                cells.append(repr(float(value)))
            else:
                cells.append(_csv_safe(value))
        writer.writerow(cells)
    return output.getvalue()


def _scrub_evidence_content(value: Any, index: int) -> Any:
    """Replace every ``content`` value, at any depth, with its
    SHA-256 and byte count. A nested ``{"details": {"content":
    ...}}`` must not smuggle raw evidence past the top-level
    check."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if str(key) == "content" and item is not None:
                raw = item if isinstance(item, bytes) \
                    else str(item).encode("utf-8", "replace")
                digest = hashlib.sha256(raw).hexdigest()
                claimed = value.get("sha256")
                if claimed and str(claimed) != digest:
                    raise ValueError(
                        f"evidence[{index}] sha256 does not match "
                        "its content")
                out["sha256"] = digest
                out["bytes"] = len(raw)
                out["content_exported"] = False
            elif str(key) == "content":
                continue
            else:
                out[key] = _scrub_evidence_content(item, index)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_evidence_content(item, index)
                for item in value]
    return value


def _evidence_manifest(evidence: Any, clean) -> tuple[list[dict], dict]:
    """Evidence entries with hashes; raw content is never exported,
    only its SHA-256 and byte count."""
    entries: list[dict] = []
    counts: dict[str, int] = {}
    for index, item in enumerate(evidence or []):
        if isinstance(item, str):
            entry: dict[str, Any] = {"ref": item}
        elif isinstance(item, dict):
            entry = dict(item)
        else:
            raise ValueError(
                f"evidence[{index}] must be a reference string or "
                "an object")
        entry = _scrub_evidence_content(entry, index)
        digest = entry.get("sha256")
        if digest is not None and not re.fullmatch(
                r"[0-9a-f]{64}", str(digest)):
            raise ValueError(
                f"evidence[{index}] sha256 must be 64 lowercase "
                "hex characters")
        if not entry.get("ref") and not entry.get("id"):
            entry["ref"] = f"evidence-{index + 1}"
        cleaned, sub = clean(entry)
        for category, made in sub.items():
            counts[category] = counts.get(category, 0) + made
        entries.append(cleaned)
    return entries, counts


_ANALYSIS_SCRIPT = '''#!/usr/bin/env python3
"""Recompute headline statistics from an exported dataset.

Standard library only; no framework import. Reads dataset.csv
(beside this script by default) or dataset.json and prints the
headline statistics as JSON: per data_origin / metric / condition
mean, median, sample SD and t-based mean CI, plus paired
treatment-minus-baseline differences and Cohen dz matched on
pair_id within the same data_origin and metric. Development,
pilot and final records are never pooled. Failed records and
missing values are excluded from the numbers and counted.

Usage: python3 analysis.py [dataset.csv|dataset.json]
       [--confidence 0.95] [--baseline NAME] [--treatment NAME]
"""

import argparse
import csv
import json
import math
import sys
from pathlib import Path

DATA_ORIGINS = ("development", "pilot", "final")
FAILED_STATUSES = frozenset({
    "failed", "failure", "error", "invalid", "aborted",
    "cancelled", "canceled",
})
DEFAULT_BASELINE = __BASELINE__
DEFAULT_TREATMENT = __TREATMENT__
DEFAULT_CONFIDENCE = __CONFIDENCE__


def _betacf(a, b, x):
    max_iter, eps, tiny = 200, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < tiny:
        d = tiny
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)),
                   -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d = 1.0 + aa * d
            if abs(d) < tiny:
                d = tiny
            c = 1.0 + aa / c
            if abs(c) < tiny:
                c = tiny
            d = 1.0 / d
            h *= d * c
        if abs(d * c - 1.0) < eps:
            break
    return h


def _regularised_beta(x, a, b):
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
              + a * math.log(x) + b * math.log1p(-x))
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def t_cdf(t, df):
    x = df / (df + t * t)
    ib = _regularised_beta(x, df / 2.0, 0.5)
    return 1.0 - 0.5 * ib if t >= 0 else 0.5 * ib


def t_ppf(p, df):
    if p == 0.5:
        return 0.0
    # Expand the bracket until it straddles p: heavy-tailed
    # cases (df=1, p=0.9999 -> t=3183.1) lie far beyond any
    # fixed bound, and returning the bound would silently cap
    # the quantile (and the confidence interval with it).
    lo, hi = (-1.0, 0.0) if p < 0.5 else (0.0, 1.0)
    for _ in range(200):
        if t_cdf(lo, df) <= p <= t_cdf(hi, df):
            break
        lo, hi = (2.0 * lo, hi) if p < 0.5 else (lo, 2.0 * hi)
    else:
        raise SystemExit("could not bracket the t quantile")
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if t_cdf(mid, df) < p:
            lo = mid
        else:
            hi = mid
        if hi - lo < 1e-12 * max(1.0, abs(lo), abs(hi)):
            break
    return 0.5 * (lo + hi)


def percentile(values, p):
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (p / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[int(rank)]
    frac = rank - low
    return ordered[low] * (1.0 - frac) + ordered[high] * frac


def summarise(values, confidence):
    n = len(values)
    if n == 0:
        return {"mean": None, "median": None, "sample_sd": None,
                "ci_low": None, "ci_high": None}
    try:
        mean = math.fsum(values) / n
    except OverflowError:
        raise SystemExit(
            "values are too large in magnitude to summarise "
            "without overflow; rescale the metric before "
            "exporting")
    median = percentile(values, 50)
    if n < 2:
        return {"mean": mean, "median": median, "sample_sd": None,
                "ci_low": None, "ci_high": None}
    try:
        sd = math.sqrt(
            math.fsum((v - mean) ** 2 for v in values) / (n - 1))
    except OverflowError:
        raise SystemExit(
            "values are too large in magnitude to summarise "
            "without overflow; rescale the metric before "
            "exporting")
    margin = t_ppf(0.5 + confidence / 2.0, n - 1) * (sd / math.sqrt(n))
    result = {"mean": mean, "median": median, "sample_sd": sd,
              "ci_low": mean - margin, "ci_high": mean + margin}
    if not all(math.isfinite(v) for v in result.values()):
        raise SystemExit(
            "headline statistic is not finite; rescale the "
            "metric before exporting")
    return result


def parse_value(raw):
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw) if math.isfinite(raw) else None
    text = str(raw).strip()
    if text.startswith("'") and len(text) > 1:
        text = text[1:]
    if not text:
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def unguard(text):
    # CSV cells starting with =, +, - or @ carry a leading
    # apostrophe (spreadsheet formula guard); the exporter
    # refuses labels that genuinely start with apostrophe +
    # guard character, so stripping one apostrophe here is
    # exact, not a guess.
    if len(text) > 1 and text[0] == "'" and text[1] in "=+-@":
        return text[1:]
    return text


def load_records(path):
    if path.suffix.lower() == ".json":
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SystemExit("cannot read dataset: %s" % exc)
        rows = payload.get("records") if isinstance(payload, dict) \
            else payload
        if not isinstance(rows, list):
            raise SystemExit(
                "dataset JSON must be a list of records or an "
                "object with a 'records' list")
    else:
        try:
            with path.open(newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle, strict=True)
                fieldnames = reader.fieldnames or []
                rows = list(reader)
        except (OSError, ValueError, csv.Error) as exc:
            raise SystemExit("cannot read dataset: %s" % exc)
        missing = [name for name in
                   ("data_origin", "metric", "condition",
                    "status", "pair_id", "value")
                   if name not in fieldnames]
        if missing:
            raise SystemExit(
                "dataset CSV is missing required column(s): %s"
                % ", ".join(missing))
    records = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise SystemExit(
                "record %d is not an object" % (index + 1))
        origin = str(row.get("data_origin") or "").strip().lower()
        if origin not in DATA_ORIGINS:
            raise SystemExit(
                "record %d has no valid data_origin (%r); records "
                "are never pooled across development/pilot/final"
                % (index + 1, row.get("data_origin")))
        status = unguard(
            str(row.get("status") or "unspecified").strip().lower())
        pair_id = row.get("pair_id")
        metric = unguard(str(row.get("metric") or "").strip())
        condition = unguard(
            str(row.get("condition") or "all").strip()) or "all"
        if not metric:
            raise SystemExit(
                "record %d has no metric" % (index + 1))
        records.append({
            "data_origin": origin,
            "metric": metric,
            "condition": condition,
            "status": status or "unspecified",
            "pair_id": None if pair_id in (None, "")
                       else unguard(str(pair_id)),
            "value": parse_value(row.get("value")),
        })
    return records


def usable(record):
    if record["status"] in FAILED_STATUSES:
        return None
    return record["value"]


def headline(records, baseline, treatment, confidence):
    groups = {}
    for record in records:
        key = (record["data_origin"], record["metric"],
               record["condition"])
        groups.setdefault(key, []).append(record)
    group_rows = []
    for (origin, metric, condition), rows in sorted(groups.items()):
        values = [v for v in (usable(r) for r in rows) if v is not None]
        summary = summarise(values, confidence)
        group_rows.append({
            "data_origin": origin, "metric": metric,
            "condition": condition, "n": len(values),
            "excluded_count": len(rows) - len(values),
            "failed_count": sum(
                1 for r in rows
                if str(r.get("status") or "").strip().lower()
                in FAILED_STATUSES),
            "mean": summary["mean"], "median": summary["median"],
            "sample_sd": summary["sample_sd"],
            "mean_ci": {"low": summary["ci_low"],
                        "high": summary["ci_high"],
                        "confidence": confidence},
        })
    paired_rows = []
    pair_keys = sorted({(r["data_origin"], r["metric"]) for r in records
                        if r["condition"] in (baseline, treatment)})
    for origin, metric in pair_keys:
        rows = [r for r in records
                if r["data_origin"] == origin and r["metric"] == metric
                and r["condition"] in (baseline, treatment)]
        by_pair = {}
        seen_pairs = set()
        missing_pair_id = 0
        for record in rows:
            if record.get("pair_id") is None:
                missing_pair_id += 1
                continue
            seen_pairs.add(record["pair_id"])
            value = usable(record)
            if value is None:
                continue
            slot = (record["pair_id"], record["condition"])
            if slot in by_pair:
                raise SystemExit(
                    "duplicate paired record for pair_id %r, metric "
                    "%r, condition %r, data_origin %r"
                    % (record["pair_id"], metric,
                       record["condition"], origin))
            by_pair[slot] = value
        differences = [
            by_pair[(pair, treatment)] - by_pair[(pair, baseline)]
            for pair in sorted(seen_pairs)
            if (pair, baseline) in by_pair
            and (pair, treatment) in by_pair
        ]
        if any(not math.isfinite(d) for d in differences):
            raise SystemExit(
                "paired differences overflow; rescale the "
                "metric before exporting")
        summary = summarise(differences, confidence)
        dz = None
        if len(differences) >= 2 and summary["sample_sd"]:
            dz = summary["mean"] / summary["sample_sd"]
        paired_rows.append({
            "data_origin": origin, "metric": metric,
            "baseline_condition": baseline,
            "treatment_condition": treatment,
            "n_pairs": len(differences),
            "unpaired_count": (len(seen_pairs) - len(differences)
                               + missing_pair_id),
            "mean_difference": summary["mean"],
            "median_difference": summary["median"],
            "sd_difference": summary["sample_sd"],
            "mean_difference_ci": {"low": summary["ci_low"],
                                   "high": summary["ci_high"],
                                   "confidence": confidence},
            "cohen_dz": dz,
        })
    return {"confidence": confidence, "groups": group_rows,
            "paired": paired_rows}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Recompute headline statistics from the "
                    "exported dataset alone.")
    parser.add_argument(
        "dataset", nargs="?",
        default=str(Path(__file__).resolve().with_name("dataset.csv")),
        help="dataset.csv or dataset.json (default: dataset.csv "
             "beside this script)")
    parser.add_argument("--confidence", type=float,
                        default=DEFAULT_CONFIDENCE)
    parser.add_argument("--baseline", default=DEFAULT_BASELINE)
    parser.add_argument("--treatment", default=DEFAULT_TREATMENT)
    args = parser.parse_args(argv)
    if not 0.0 < args.confidence < 1.0:
        parser.error("--confidence must be in (0, 1)")
    baseline = args.baseline.strip()
    treatment = args.treatment.strip()
    if not baseline or not treatment or baseline == treatment:
        parser.error(
            "--baseline and --treatment must be non-empty and "
            "different")
    records = load_records(Path(args.dataset))
    result = headline(records, baseline, treatment,
                      args.confidence)
    json.dump(result, sys.stdout, indent=2, sort_keys=True,
              allow_nan=False)
    sys.stdout.write("\\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def analysis_script_text(*, baseline_condition: str = "baseline",
                         treatment_condition: str = "treatment",
                         confidence: float = 0.95) -> str:
    """The standalone analysis script as text. It embeds only the
    pairing condition names and confidence level, never record
    data, so it cannot leak what redaction removed."""
    baseline, treatment, confidence = _validate_pair_conditions(
        baseline_condition, treatment_condition, confidence)
    return (_ANALYSIS_SCRIPT
            .replace("__BASELINE__", repr(baseline))
            .replace("__TREATMENT__", repr(treatment))
            .replace("__CONFIDENCE__", repr(confidence)))


def reproducible_export_bundle(
        *, data_kind: str, dataset: list[dict],
        definitions: dict[str, dict] | None = None,
        experiment: dict | None = None,
        protocol: dict | str | None = None,
        config: dict | None = None,
        software_versions: dict | None = None,
        evidence: list | None = None,
        limitations: list[str] | None = None,
        baseline_condition: str = "baseline",
        treatment_condition: str = "treatment",
        confidence: float = 0.95,
        redact: bool = True) -> dict:
    """Build a reproducible export bundle: {filename: text} + manifest.

    Every dataset record needs ``data_origin`` (development / pilot
    / final), ``metric`` and ``value`` (finite number, or None for
    missing); ``condition``, ``status``, ``pair_id``, ``record_id``
    and ``evidence_refs`` are recognised, and any other fields are
    carried through. Failed and negative records are retained.
    Headline statistics are computed from the redacted records, so
    the bundled ``analysis.py`` recomputing from the exported
    dataset reproduces them exactly. Redaction is on unless
    ``redact=False``, which the manifest flags as a warning.
    """
    kind = require_data_kind(data_kind)
    _validate_pair_conditions(baseline_condition,
                              treatment_condition, confidence)
    if limitations is not None and not isinstance(
            limitations, (list, tuple)):
        raise ValueError("limitations must be a list of strings")
    for name, value in (("experiment", experiment),
                        ("config", config),
                        ("software_versions", software_versions),
                        ("definitions", definitions)):
        if value is not None and not isinstance(value, dict):
            raise ValueError(f"{name} must be an object")
    records = _normalise_dataset(dataset)

    redaction_counts: dict[str, int] = {}

    def clean(value: Any) -> tuple[Any, dict[str, int]]:
        value = _export_safe(value)
        if not redact:
            return value, {}
        return redact_obj(value)

    def clean_counted(value: Any) -> Any:
        cleaned, counts = clean(value)
        for category, made in counts.items():
            redaction_counts[category] = \
                redaction_counts.get(category, 0) + made
        return cleaned

    # Statistics are computed after redaction, from exactly the
    # records that are exported, so the standalone script matches.
    records_clean = clean_counted(records)
    for row in records_clean:
        row["data_origin"] = require_data_origin(row["data_origin"])
        row["metric"] = str(row["metric"]).strip()
        row["condition"] = str(row["condition"]).strip() or "all"
        row["status"] = str(row["status"]).strip().lower() \
            or "unspecified"
        row["pair_id"] = None if row.get("pair_id") in (None, "") \
            else str(row["pair_id"])
        row["record_id"] = str(row.get("record_id") or "")
        # Checked after redaction: redaction itself can create
        # the ambiguous form ("'-10.0.0.1" -> "'-[REDACTED:ip]").
        for field in ("metric", "condition", "status", "pair_id",
                      "record_id"):
            if _is_ambiguous_csv_label(row.get(field)):
                raise ValueError(
                    f"record {field} {row[field]!r} cannot "
                    "round-trip through CSV (leading apostrophe "
                    "before a formula-guard character); rename it")
    baseline_clean = str(
        clean_counted(str(baseline_condition))).strip()
    treatment_clean = str(
        clean_counted(str(treatment_condition))).strip()
    headline = headline_statistics(
        records_clean, baseline_condition=baseline_clean,
        treatment_condition=treatment_clean, confidence=confidence)

    definitions_clean = clean_counted(definitions or METRIC_DEFINITIONS)
    undefined_metrics = sorted(
        {r["metric"] for r in records_clean}
        - set(definitions_clean))
    provenance = clean_counted({
        "experiment": experiment or {},
        "protocol": protocol if protocol is not None else {},
        "config": config or {},
        "software_versions": software_versions or {},
    })
    versions_payload = clean_counted(
        {"framework_versions": framework_versions(
            provenance["software_versions"] or None)}
    )["framework_versions"]
    config_sha256 = hashlib.sha256(json.dumps(
        provenance["config"], sort_keys=True, default=str,
        allow_nan=False).encode("utf-8")).hexdigest()
    evidence_entries, evidence_counts = _evidence_manifest(evidence, clean)
    for category, made in evidence_counts.items():
        redaction_counts[category] = \
            redaction_counts.get(category, 0) + made
    limitation_rows = clean_counted(
        list(limitations) if limitations is not None
        else list(DEFAULT_LIMITATIONS))
    limitation_rows = limitation_rows + _REPRODUCIBLE_LIMITATIONS

    origin_counts = {origin: sum(
        1 for r in records_clean if r["data_origin"] == origin)
        for origin in DATA_ORIGINS}
    status_counts: dict[str, int] = {}
    for row in records_clean:
        status_counts[row["status"]] = \
            status_counts.get(row["status"], 0) + 1

    files: dict[str, str] = {}
    files["dataset.json"] = _json_text({
        "data_kind": kind, "record_count": len(records_clean),
        "records_by_data_origin": origin_counts,
        "records": records_clean})
    files["dataset.csv"] = _dataset_csv(records_clean, data_kind=kind)
    for origin in DATA_ORIGINS:
        subset = [r for r in records_clean
                  if r["data_origin"] == origin]
        if not subset:
            continue
        files[f"dataset_by_origin/{origin}.json"] = _json_text({
            "data_kind": kind, "data_origin": origin,
            "record_count": len(subset), "records": subset})
        files[f"dataset_by_origin/{origin}.csv"] = _dataset_csv(
            subset, data_kind=kind)
    files["metric_definitions.json"] = _json_text({
        "data_kind": kind, "definitions": definitions_clean,
        "undefined_metrics": undefined_metrics})
    files["metric_definitions.csv"] = definitions_to_csv(
        definitions_clean)
    files["experiment.json"] = _json_text({
        "data_kind": kind,
        "experiment": provenance["experiment"],
        "protocol": provenance["protocol"],
        "config": provenance["config"],
        "config_sha256": config_sha256,
        "software_versions": provenance["software_versions"],
        "framework_versions": versions_payload})
    files["evidence_manifest.json"] = _json_text({
        "data_kind": kind, "evidence_count": len(evidence_entries),
        "evidence": evidence_entries,
        "note": "entries carry references and SHA-256 hashes; raw "
                "evidence content is not exported"})
    files["headline_statistics.json"] = _json_text({
        "data_kind": kind,
        "method": "grouped by data_origin (never pooled); failed "
                  "and missing-value records excluded and counted; "
                  "paired differences are treatment - baseline "
                  "matched on pair_id within data_origin and metric",
        "headline_statistics": headline})
    files["limitations.txt"] = (
        f"Limitations ({kind} data)\n"
        + "\n".join(f"- {item}" for item in limitation_rows) + "\n")
    files["analysis.py"] = analysis_script_text(
        baseline_condition=baseline_clean,
        treatment_condition=treatment_clean, confidence=confidence)
    files["reproduce.txt"] = (
        f"Reproducing the headline statistics ({kind} data)\n"
        "\n"
        "1. Verify the bundle: every file except manifest.json is "
        "listed in manifest.json with its SHA-256 and byte count, "
        "and manifest_sha256 self-hashes the manifest metadata; "
        "a mismatch, a missing required file, or an unlisted "
        "extra file means the bundle changed after export.\n"
        "2. Recompute from the dataset alone (standard library "
        "only):\n"
        "     python3 analysis.py dataset.csv\n"
        "   or: python3 analysis.py dataset.json\n"
        "   The output must match headline_statistics.json "
        "(floating-point values within a 1e-9 relative "
        "tolerance; the script computes t critical values "
        "independently, so last-digit differences at very "
        "small n are expected, not a mismatch).\n"
        f"3. Records by data_origin (never pooled): "
        + ", ".join(f"{origin}={origin_counts[origin]}"
                    for origin in DATA_ORIGINS) + ".\n"
        f"4. Records by status (failed and negative records are "
        f"retained): "
        + (", ".join(f"{status}={status_counts[status]}"
                     for status in sorted(status_counts))
           or "none") + ".\n"
        "5. Metric definitions are in metric_definitions.json; "
        "experiment, protocol, config and software versions are "
        "in experiment.json; evidence references and hashes are "
        "in evidence_manifest.json; limitations are in "
        "limitations.txt.\n")

    # No final text sweep: every interpolated value was redacted
    # as an object above, and a blind sweep made CSV disagree
    # with JSON (IP-shaped version values) -- see export_bundle.

    manifest = {
        "bundle_type": "reproducible_research_export",
        "data_kind": kind,
        "record_count": len(records_clean),
        "records_by_data_origin": origin_counts,
        "records_by_status": status_counts,
        "failed_record_count": sum(
            count for status, count in status_counts.items()
            if status in FAILED_STATUSES),
        "negative_record_count": status_counts.get("negative", 0),
        "data_origins_never_pooled": True,
        "framework_versions": versions_payload,
        "software_versions": provenance["software_versions"],
        "config_sha256": config_sha256,
        "evidence_count": len(evidence_entries),
        "undefined_metrics": undefined_metrics,
        "analysis_script": "analysis.py",
        # Recorded so verify_bundle can regenerate analysis.py
        # byte-for-byte and detect a resealed replacement.
        "analysis_parameters": {
            "baseline_condition": baseline_clean,
            "treatment_condition": treatment_clean,
            "confidence": float(confidence),
        },
        "headline_statistics_file": "headline_statistics.json",
        "limitations_file": "limitations.txt",
        "manifest_note": "manifest.json is not listed in its own "
                         "file hashes; manifest_sha256 is a "
                         "self-hash over this manifest's metadata "
                         "and file table (integrity check, not a "
                         "signature)",
        "redaction": {
            "applied": redact,
            "counts_by_category": redaction_counts,
            "total": sum(redaction_counts.values()),
            "warning": (None if redact else
                        "redaction was disabled by the caller; review "
                        "for credentials/IPs/hostnames/student "
                        "identifiers before sharing"),
        },
    }
    _seal_manifest(manifest, files)
    return {"data_kind": kind, "files": files, "manifest": manifest,
            "headline_statistics": headline}


_MARKER = re.compile(r"\[REDACTED:[a-z_]+\]")
_MARKER_PREFIX = re.compile(
    r"(?i)([a-z][a-z0-9 _-]*\s*[:#=]\s*|bearer\s+|basic\s+|"
    r"student-|roll-|enrol(?:l)?ment-|registration-|"
    r"host:\s*|hostname:\s*|server:\s*|machine:\s*)")


def _leaked_categories(text: str) -> list[str]:
    """Redaction-pattern categories still present in ``text``,
    ignoring the markers redaction itself left behind
    ("password=[REDACTED:credential]" is proof of redaction, not
    a leak; a secret glued before/after a marker still counts).
    IP patterns are excluded: four-part version values are
    indistinguishable from addresses."""
    leaked = set()
    for category, pattern, _replacement in _PATTERNS:
        if category == "ip":
            continue
        for match in pattern.finditer(text):
            matched = match.group(0)
            marker = _MARKER.search(matched)
            # A value pattern may swallow trailing JSON/CSV
            # punctuation after the marker ('password='
            # '[REDACTED:credential]",'); that is still proof
            # of redaction, unlike a secret glued after it.
            suffix = matched[marker.end():] if marker else ""
            if marker and all(
                    char in "\"'`,)]}" for char in suffix) and (
                    marker.start() == 0
                    or _MARKER_PREFIX.fullmatch(
                        matched[:marker.start()])):
                continue
            leaked.add(category)
            break
    return sorted(leaked)


def _strict_json_loads(text: str) -> Any:
    """JSON with NaN/Infinity tokens and duplicate keys refused:
    both are accepted by Python's default parser but rejected or
    interpreted differently by independent tools."""
    def reject_constant(name: str) -> Any:
        raise ValueError(f"invalid JSON constant {name}")
    def no_duplicates(pairs: list) -> dict:
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate JSON key {key!r}")
            out[key] = value
        return out
    return json.loads(text, parse_constant=reject_constant,
                      object_pairs_hook=no_duplicates)


def verify_bundle(bundle_or_directory: Any) -> dict:
    """Check a bundle against its manifest and its own contents.

    Accepts an export result dict or a directory written by
    :func:`write_bundle`. Verification fails (``ok`` False) when a
    listed file is missing or altered, when a file required for
    the bundle type is absent or unlisted (deleting a file
    together with its manifest entry does not pass, QA defect
    D8), when an unlisted extra file is present, when the
    manifest self-hash (``manifest_sha256``) is missing or does
    not match the manifest metadata, or when manifest metadata
    (record counts, records by origin/status, ``data_kind``,
    evidence count, config hash, headline statistics) does not
    match values recomputed from the bundle contents.
    """
    if isinstance(bundle_or_directory, dict):
        files = bundle_or_directory.get("files")
        if not isinstance(files, dict) or not files:
            raise ValueError("bundle must come from an export function")
        contents = {str(name): (content if isinstance(content, bytes)
                                else str(content).encode("utf-8"))
                    for name, content in files.items()}
    else:
        root = Path(bundle_or_directory)
        if not root.is_dir():
            raise ValueError(f"not a bundle directory: {root}")
        contents = {}
        for path in sorted(root.rglob("*")):
            if path.is_file():
                contents[path.relative_to(root).as_posix()] = \
                    path.read_bytes()
    if "manifest.json" not in contents:
        raise ValueError("bundle has no manifest.json")
    try:
        manifest = _strict_json_loads(
            contents["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"manifest.json is not valid JSON: {exc}") \
            from None
    if not isinstance(manifest, dict):
        raise ValueError("manifest.json is not a JSON object")
    listed = manifest.get("files")
    if not isinstance(listed, dict):
        raise ValueError("manifest.json has no file hash table")
    missing, mismatches, checked = [], [], []
    for name, info in sorted(listed.items()):
        if name not in contents:
            missing.append(name)
            continue
        checked.append(name)
        if not isinstance(info, dict):
            info = {}
        actual_sha = hashlib.sha256(contents[name]).hexdigest()
        actual_bytes = len(contents[name])
        if actual_sha != info.get("sha256") \
                or actual_bytes != info.get("bytes"):
            mismatches.append({
                "file": name,
                "expected_sha256": info.get("sha256"),
                "actual_sha256": actual_sha,
                "expected_bytes": info.get("bytes"),
                "actual_bytes": actual_bytes,
            })
    manifest_errors: list[str] = []
    claimed_digest = manifest.get("manifest_sha256")
    if not claimed_digest:
        manifest_errors.append(
            "manifest.json has no manifest_sha256 self-hash; its "
            "metadata cannot be verified")
    elif claimed_digest != _manifest_digest(manifest):
        manifest_errors.append(
            "manifest.json metadata does not match its "
            "manifest_sha256 self-hash (manifest edited after "
            "export)")
    bundle_type = manifest.get("bundle_type")
    if bundle_type == "reproducible_research_export":
        required = {
            "manifest.json", "dataset.json", "dataset.csv",
            "metric_definitions.json", "metric_definitions.csv",
            "experiment.json", "evidence_manifest.json",
            "headline_statistics.json", "limitations.txt",
            "analysis.py", "reproduce.txt",
        }
    elif bundle_type in (None, "research_export"):
        required = {
            "manifest.json", "raw_measurements.json",
            "raw_measurements.csv", "measurements.json",
            "measurements.csv", "metric_definitions.json",
            "metric_definitions.csv", "metadata.json",
            "limitations.txt", "plots/latency.svg",
            "plots/accuracy.svg", "plots/resources.svg",
        }
    else:
        manifest_errors.append(
            f"unknown bundle_type {bundle_type!r}")
        required = {"manifest.json"}
    data_kind = manifest.get("data_kind")
    if data_kind not in ("lab", "synthetic"):
        manifest_errors.append(
            f"manifest data_kind {data_kind!r} is not 'lab' or "
            "'synthetic'")

    def load_json(name: str) -> dict | None:
        if name not in contents:
            return None
        try:
            payload = _strict_json_loads(
                contents[name].decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            manifest_errors.append(f"{name} is not valid JSON")
            return None
        if not isinstance(payload, dict):
            manifest_errors.append(f"{name} is not a JSON object")
            return None
        return payload

    def text_of(name: str) -> str | None:
        if name not in contents:
            return None
        try:
            return contents[name].decode("utf-8")
        except UnicodeDecodeError:
            manifest_errors.append(f"{name} is not valid UTF-8")
            return None

    def check_exact(name: str, expected: str, why: str) -> None:
        # Cross-file consistency: a file edited and resealed
        # (hashes + manifest self-hash recomputed) still fails
        # when it no longer matches the data it mirrors.
        actual = text_of(name)
        if actual is not None and actual != expected:
            manifest_errors.append(
                f"{name} does not match {why}; the bundle was "
                "altered after export (hashes alone cannot "
                "detect a resealed edit)")

    # Redaction report consistency + re-scan. When redaction was
    # applied, no credential/email/hostname/student-identifier
    # pattern may remain in any text file (SVG excluded: its
    # xmlns host is legitimate and plot labels were redacted as
    # objects; IP patterns excluded because four-part version
    # values are indistinguishable from addresses).
    redaction = manifest.get("redaction")
    if not isinstance(redaction, dict) \
            or not isinstance(redaction.get("applied"), bool):
        manifest_errors.append(
            "manifest redaction report is missing or malformed")
    else:
        counts = redaction.get("counts_by_category") or {}
        if isinstance(counts, dict) and redaction.get(
                "total") != sum(
                    v for v in counts.values()
                    if isinstance(v, int)):
            manifest_errors.append(
                "manifest redaction total does not match its "
                "counts_by_category")
        if redaction["applied"] and redaction.get("warning"):
            manifest_errors.append(
                "manifest claims redaction was applied but also "
                "carries a redaction warning")
        if not redaction["applied"] \
                and not redaction.get("warning"):
            manifest_errors.append(
                "manifest claims redaction was disabled but "
                "carries no warning")
        if redaction["applied"]:
            for name in sorted(contents):
                if name.endswith(".svg"):
                    continue
                text = text_of(name)
                if text is None:
                    continue
                leaked = _leaked_categories(text)
                if leaked:
                    manifest_errors.append(
                        f"{name} still contains "
                        f"{', '.join(leaked)} pattern(s) although "
                        "the manifest claims redaction was "
                        "applied")
    limitations_text = text_of("limitations.txt")
    if limitations_text is not None and data_kind in (
            "lab", "synthetic") and not limitations_text.startswith(
            f"Limitations ({data_kind} data)\n"):
        manifest_errors.append(
            "limitations.txt does not start with its "
            "data_kind header; limitations were altered")

    def check_data_kind(name: str, payload: dict | None) -> None:
        if payload is not None and \
                payload.get("data_kind") != data_kind:
            manifest_errors.append(
                f"{name} data_kind {payload.get('data_kind')!r} "
                f"does not match manifest data_kind {data_kind!r}")

    def check_manifest_field(label: str, actual: Any) -> None:
        if manifest.get(label) != actual:
            manifest_errors.append(
                f"manifest {label} {manifest.get(label)!r} does "
                f"not match recomputed {actual!r}")

    if bundle_type == "reproducible_research_export":
        dataset = load_json("dataset.json")
        check_data_kind("dataset.json", dataset)
        records = dataset.get("records") if dataset else None
        if dataset is not None and not isinstance(records, list):
            manifest_errors.append(
                "dataset.json records is not a list")
            records = None
        if isinstance(records, list):
            check_manifest_field("record_count", len(records))
            if dataset.get("record_count") != len(records):
                manifest_errors.append(
                    "dataset.json record_count "
                    f"{dataset.get('record_count')!r} does not "
                    f"match its {len(records)} records")
            origin_counts = {origin: 0 for origin in DATA_ORIGINS}
            status_counts: dict[str, int] = {}
            for record in records:
                if not isinstance(record, dict):
                    manifest_errors.append(
                        "dataset.json contains a non-object record")
                    continue
                origin = record.get("data_origin")
                if origin in origin_counts:
                    origin_counts[origin] += 1
                else:
                    manifest_errors.append(
                        f"record data_origin {origin!r} is not "
                        f"one of {DATA_ORIGINS}")
                status = str(record.get("status")
                             or "unspecified")
                status_counts[status] = \
                    status_counts.get(status, 0) + 1
                if record.get("data_kind") not in (None, data_kind):
                    manifest_errors.append(
                        "record data_kind "
                        f"{record.get('data_kind')!r} does not "
                        f"match bundle data_kind {data_kind!r}")
                for field in ("metric", "condition", "status",
                              "pair_id", "record_id"):
                    if _is_ambiguous_csv_label(record.get(field)):
                        manifest_errors.append(
                            f"record {field} "
                            f"{record[field]!r} cannot round-trip "
                            "through CSV; analysis.py on "
                            "dataset.csv would group it "
                            "differently from dataset.json")
            check_manifest_field("records_by_data_origin",
                                 origin_counts)
            check_manifest_field("records_by_status", status_counts)
            check_manifest_field(
                "failed_record_count",
                sum(count for status, count in status_counts.items()
                    if status in FAILED_STATUSES))
            check_manifest_field(
                "negative_record_count",
                status_counts.get("negative", 0))
            if dataset.get("records_by_data_origin") != origin_counts:
                manifest_errors.append(
                    "dataset.json records_by_data_origin does not "
                    "match its records")
            for origin, count in origin_counts.items():
                if not count:
                    continue
                for suffix in ("json", "csv"):
                    required.add(
                        f"dataset_by_origin/{origin}.{suffix}")
                origin_payload = load_json(
                    f"dataset_by_origin/{origin}.json")
                check_data_kind(
                    f"dataset_by_origin/{origin}.json",
                    origin_payload)
                subset = [r for r in records
                          if isinstance(r, dict)
                          and r.get("data_origin") == origin]
                if origin_payload is not None and (
                        origin_payload.get("data_origin") != origin
                        or origin_payload.get("record_count")
                        != count
                        or origin_payload.get("records") != subset):
                    manifest_errors.append(
                        f"dataset_by_origin/{origin}.json does "
                        f"not hold exactly the {count} {origin} "
                        "records from dataset.json")
                if data_kind in ("lab", "synthetic"):
                    check_exact(
                        f"dataset_by_origin/{origin}.csv",
                        _dataset_csv(subset, data_kind=data_kind),
                        f"the {origin} records in dataset.json")
            if "dataset.csv" in contents:
                try:
                    rows = list(csv.DictReader(io.StringIO(
                        contents["dataset.csv"].decode("utf-8"))))
                except UnicodeDecodeError:
                    manifest_errors.append(
                        "dataset.csv is not valid UTF-8")
                    rows = []
                if len(rows) != len(records):
                    manifest_errors.append(
                        f"dataset.csv has {len(rows)} rows, "
                        f"dataset.json has {len(records)} records")
                csv_kinds = {row.get("data_kind") for row in rows}
                if csv_kinds - {data_kind}:
                    manifest_errors.append(
                        "dataset.csv data_kind values "
                        f"{sorted(k for k in csv_kinds if k)} do "
                        f"not match bundle data_kind {data_kind!r}")
            if data_kind in ("lab", "synthetic") and all(
                    isinstance(r, dict) for r in records):
                check_exact(
                    "dataset.csv",
                    _dataset_csv(records, data_kind=data_kind),
                    "the records in dataset.json")
            headline_payload = load_json("headline_statistics.json")
            check_data_kind("headline_statistics.json",
                            headline_payload)
            params = manifest.get("analysis_parameters")
            if isinstance(params, dict):
                try:
                    check_exact(
                        "analysis.py",
                        analysis_script_text(
                            baseline_condition=params.get(
                                "baseline_condition", "baseline"),
                            treatment_condition=params.get(
                                "treatment_condition",
                                "treatment"),
                            confidence=params.get(
                                "confidence", 0.95)),
                        "the analysis script for the manifest "
                        "analysis_parameters")
                except ValueError as exc:
                    manifest_errors.append(
                        f"manifest analysis_parameters are "
                        f"invalid: {exc}")
                    params = None
            if headline_payload is not None:
                claimed = headline_payload.get(
                    "headline_statistics")
                try:
                    paired = (claimed or {}).get("paired") or []
                    if isinstance(params, dict):
                        baseline_name = params.get(
                            "baseline_condition", "baseline")
                        treatment_name = params.get(
                            "treatment_condition", "treatment")
                        confidence_value = params.get(
                            "confidence", 0.95)
                        if (claimed or {}).get(
                                "confidence") != confidence_value:
                            manifest_errors.append(
                                "headline confidence does not "
                                "match manifest "
                                "analysis_parameters")
                    else:
                        baseline_name = (
                            paired[0]["baseline_condition"]
                            if paired else "baseline")
                        treatment_name = (
                            paired[0]["treatment_condition"]
                            if paired else "treatment")
                        confidence_value = (claimed or {}).get(
                            "confidence", 0.95)
                    normalised = [{
                        **record,
                        "condition": str(
                            record.get("condition") or "all"),
                        "status": str(record.get("status")
                                      or "unspecified"),
                        "pair_id": record.get("pair_id"),
                    } for record in records
                        if isinstance(record, dict)]
                    recomputed = headline_statistics(
                        normalised,
                        baseline_condition=baseline_name,
                        treatment_condition=treatment_name,
                        confidence=confidence_value)
                    if recomputed != claimed:
                        manifest_errors.append(
                            "headline_statistics.json does not "
                            "match recomputation from dataset.json")
                except Exception as exc:  # tampered records
                    manifest_errors.append(
                        "headline statistics cannot be recomputed "
                        f"from dataset.json: {exc}")
            reproduce_text = text_of("reproduce.txt")
            if reproduce_text is not None:
                origin_line = ", ".join(
                    f"{origin}={origin_counts[origin]}"
                    for origin in DATA_ORIGINS)
                if "python3 analysis.py dataset.csv" \
                        not in reproduce_text \
                        or origin_line not in reproduce_text:
                    manifest_errors.append(
                        "reproduce.txt does not describe "
                        "recomputing this bundle's dataset "
                        "(record counts by data_origin or the "
                        "analysis.py command are missing)")
            if limitations_text is not None:
                for line in _REPRODUCIBLE_LIMITATIONS:
                    if line not in limitations_text:
                        manifest_errors.append(
                            "limitations.txt is missing a "
                            "reproducible-export limitation; "
                            "limitations were altered")
                        break
        experiment = load_json("experiment.json")
        check_data_kind("experiment.json", experiment)
        if experiment is not None:
            config_digest = hashlib.sha256(json.dumps(
                experiment.get("config") or {}, sort_keys=True,
                default=str).encode("utf-8")).hexdigest()
            check_manifest_field("config_sha256", config_digest)
            if experiment.get("config_sha256") != config_digest:
                manifest_errors.append(
                    "experiment.json config_sha256 does not match "
                    "its config")
            check_manifest_field(
                "framework_versions",
                experiment.get("framework_versions"))
            check_manifest_field(
                "software_versions",
                experiment.get("software_versions"))
        evidence_payload = load_json("evidence_manifest.json")
        check_data_kind("evidence_manifest.json", evidence_payload)
        if evidence_payload is not None:
            evidence = evidence_payload.get("evidence")
            evidence_count = len(evidence) \
                if isinstance(evidence, list) else None
            check_manifest_field("evidence_count", evidence_count)
            if evidence_payload.get("evidence_count") \
                    != evidence_count:
                manifest_errors.append(
                    "evidence_manifest.json evidence_count does "
                    "not match its evidence list")
            if isinstance(evidence, list):
                def has_content(value: Any) -> bool:
                    if isinstance(value, dict):
                        return "content" in value or any(
                            has_content(v) for v in value.values())
                    if isinstance(value, list):
                        return any(has_content(v) for v in value)
                    return False
                for entry in evidence:
                    if not isinstance(entry, dict):
                        manifest_errors.append(
                            "evidence_manifest.json contains a "
                            "non-object entry")
                        continue
                    if has_content(entry):
                        manifest_errors.append(
                            "evidence_manifest.json contains raw "
                            "evidence content; only references "
                            "and hashes may be exported")
                    digest = entry.get("sha256")
                    if digest is not None and not re.fullmatch(
                            r"[0-9a-f]{64}", str(digest)):
                        manifest_errors.append(
                            "evidence_manifest.json entry sha256 "
                            "is not 64 lowercase hex characters")
                    if not entry.get("ref") and not entry.get("id"):
                        manifest_errors.append(
                            "evidence_manifest.json entry has no "
                            "ref or id")
        definitions_payload = load_json("metric_definitions.json")
        check_data_kind("metric_definitions.json",
                        definitions_payload)
        if definitions_payload is not None:
            check_manifest_field(
                "undefined_metrics",
                definitions_payload.get("undefined_metrics"))
            definitions = definitions_payload.get("definitions")
            if isinstance(definitions, dict):
                check_exact(
                    "metric_definitions.csv",
                    definitions_to_csv(definitions),
                    "the definitions in metric_definitions.json")
                if isinstance(records, list):
                    undefined = sorted(
                        {str(r.get("metric")) for r in records
                         if isinstance(r, dict)}
                        - set(definitions))
                    if definitions_payload.get(
                            "undefined_metrics") != undefined:
                        manifest_errors.append(
                            "metric_definitions.json "
                            "undefined_metrics does not match "
                            "the dataset metrics and definitions")
            else:
                manifest_errors.append(
                    "metric_definitions.json definitions is not "
                    "an object")
    elif bundle_type in (None, "research_export"):
        # Optional files named in the manifest are required:
        # deleting one with its hash entry and resealing fails.
        for field in ("comparison_file", "statistics_file",
                      "comparative_line_plot"):
            named = manifest.get(field)
            if isinstance(named, str) and named:
                required.add(named)
        raw_payload = load_json("raw_measurements.json")
        check_data_kind("raw_measurements.json", raw_payload)
        if raw_payload is not None:
            raw_records = raw_payload.get("records")
            if isinstance(raw_records, list):
                if raw_payload.get("record_count") \
                        != len(raw_records):
                    manifest_errors.append(
                        "raw_measurements.json record_count does "
                        "not match its records")
                if "record_count" in manifest:
                    check_manifest_field("record_count",
                                         len(raw_records))
                if data_kind in ("lab", "synthetic") and all(
                        isinstance(r, dict) for r in raw_records):
                    check_exact(
                        "raw_measurements.csv",
                        records_to_csv(raw_records,
                                       data_kind=data_kind),
                        "the records in raw_measurements.json")
            else:
                manifest_errors.append(
                    "raw_measurements.json records is not a list")
        measurements_payload = load_json("measurements.json")
        check_data_kind("measurements.json", measurements_payload)
        metrics = measurements_payload.get("metrics") \
            if measurements_payload else None
        if measurements_payload is not None:
            if isinstance(metrics, dict) and all(
                    isinstance(v, dict) for v in metrics.values()):
                if data_kind in ("lab", "synthetic"):
                    check_exact(
                        "measurements.csv",
                        metrics_to_csv(metrics,
                                       data_kind=data_kind),
                        "the metrics in measurements.json")
                    check_exact(
                        "plots/latency.svg",
                        latency_plot_svg(metrics,
                                         data_kind=data_kind),
                        "the metrics in measurements.json")
                    check_exact(
                        "plots/accuracy.svg",
                        accuracy_plot_svg(metrics,
                                          data_kind=data_kind),
                        "the metrics in measurements.json")
                    check_exact(
                        "plots/resources.svg",
                        resource_plot_svg(metrics,
                                          data_kind=data_kind),
                        "the metrics in measurements.json")
            else:
                manifest_errors.append(
                    "measurements.json metrics is not an object "
                    "of measurement objects")
        definitions_payload = load_json("metric_definitions.json")
        check_data_kind("metric_definitions.json",
                        definitions_payload)
        if definitions_payload is not None:
            definitions = definitions_payload.get("definitions")
            if isinstance(definitions, dict):
                check_exact(
                    "metric_definitions.csv",
                    definitions_to_csv(definitions),
                    "the definitions in metric_definitions.json")
            else:
                manifest_errors.append(
                    "metric_definitions.json definitions is not "
                    "an object")
        metadata_payload = load_json("metadata.json")
        check_data_kind("metadata.json", metadata_payload)
        if metadata_payload is not None:
            check_manifest_field(
                "framework_versions",
                metadata_payload.get("framework_versions"))
            if "evidence_count" in manifest:
                refs = metadata_payload.get("evidence_refs")
                check_manifest_field(
                    "evidence_count",
                    len(refs) if isinstance(refs, list) else None)
        if "comparison.json" in contents:
            comparison_payload = load_json("comparison.json")
            check_data_kind("comparison.json", comparison_payload)
            comparison = comparison_payload.get("comparison") \
                if comparison_payload else None
            if isinstance(comparison, dict) and data_kind in (
                    "lab", "synthetic"):
                for metric in sorted(
                        comparison.get("baseline_metrics") or []):
                    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                                  str(metric))
                    plot = f"plots/comparative_{safe}.svg"
                    required.add(plot)
                    check_exact(
                        plot,
                        comparative_bar_svg(
                            comparison, metric=str(metric),
                            data_kind=data_kind),
                        "the comparison in comparison.json")
        if "statistics.json" in contents:
            check_data_kind("statistics.json",
                            load_json("statistics.json"))

    missing_required = sorted(required - set(contents))
    unlisted_required = sorted(
        (required - {"manifest.json"}) - set(listed))
    if unlisted_required:
        manifest_errors.append(
            "required files missing from the manifest file "
            f"table: {', '.join(unlisted_required)}")
    missing = sorted(set(missing) | set(missing_required))
    extra = sorted(name for name in contents
                   if name != "manifest.json" and name not in listed)
    return {"ok": not missing and not mismatches and not extra
            and not manifest_errors,
            "checked": checked, "missing": missing,
            "missing_required": missing_required,
            "unlisted_required": unlisted_required,
            "required_files": sorted(required),
            "mismatches": mismatches, "extra_files": extra,
            "manifest_errors": manifest_errors}



__all__ = [
    "DEFAULT_LIMITATIONS", "redact_text", "redact_obj",
    "records_to_csv", "metrics_to_csv", "definitions_to_csv",
    "bar_chart_svg", "line_chart_svg", "latency_plot_svg",
    "accuracy_plot_svg", "resource_plot_svg", "comparative_bar_svg",
    "comparative_line_svg", "framework_versions", "export_bundle",
    "write_bundle", "DATA_ORIGINS", "FAILED_STATUSES",
    "require_data_origin", "headline_statistics",
    "analysis_script_text", "reproducible_export_bundle",
    "verify_bundle",
]
