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
    "the bundle before sharing it.",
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
    ("credential", re.compile(
        r"(?i)\b(password|passwd|pwd|api[_-]?key|access[_-]?token|"
        r"auth[_-]?token|secret|client[_-]?secret|credential)s?"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
     r"\1\2[REDACTED:credential]"),
    ("credential", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "[REDACTED:credential]"),
    ("credential", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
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
    ("ip", re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b"),
     "[REDACTED:ip]"),
    # IPv6: require "::" or a hex letter, so clock times
    # (10:02:00) and ratios are not eaten as addresses.
    ("ip", re.compile(
        r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F]{0,4}"
        r"(?::[0-9a-fA-F]{1,4})*(?![\w:])|"
        r"(?<![\w:])::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}"
        r"(?![\w:])|"
        r"(?<![\w:])(?=[0-9a-fA-F:]*[a-fA-F])"
        r"(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}(?![\w:])"),
     "[REDACTED:ip]"),
    # Hostnames: internal suffixes, or a dotted name ending in a
    # known TLD. File extensions are deliberately not TLDs here, so
    # "measurements.csv" and "plot.svg" survive.
    ("hostname", re.compile(
        r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
        r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
        r"\.(?:local|lan|internal|intranet|corp|home|"
        r"com|net|org|io|edu|gov|ac\.in|co\.in|in|info|biz|dev|"
        r"cloud|online|site|tech)\b(?::\d{1,5})?"),
     "[REDACTED:hostname]"),
    # host=/server= values: require a digit, dot or hyphen so role
    # names ("host: victim") survive while machine names do not.
    ("hostname", re.compile(
        r"(?i)\b(hostname|host|server|machine)(\s*[:=]\s*)"
        r"((?=[A-Za-z0-9._-]*[0-9._-])[A-Za-z0-9][A-Za-z0-9._-]*)"),
     r"\1\2[REDACTED:hostname]"),
]

_SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|credential|"
    r"private[_-]?key|student|roll[_-]?no|enrol|email|hostname|"
    r"ip[_-]?address|^ip$|username|user[_-]?name)")
# Exact keys whose scalar values are identifiers by design and must
# survive: framework versions look like IPs (1.2.3.4) but are not
# addresses. Exact match only, never a subtree exemption, and a
# sensitive key always wins (QA defect D1: "os_version" previously
# exempted planted credentials from redaction).
_EXEMPT_KEYS = frozenset({
    "version", "data_kind", "metric", "unit", "status", "formula",
    "boundary", "direction", "method",
})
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
               _exempt: bool = False) -> tuple[Any, dict[str, int]]:
    """Deep-redact a JSON-like structure.

    Values under sensitive keys (password, student_id, hostname, ...)
    are replaced wholesale; other strings go through pattern
    redaction. Version-like keys are exempt from pattern redaction so
    ``"1.2.3.4"`` as a framework version is not eaten as an IP.
    """
    counts: dict[str, int] = {}

    def merge(sub: dict[str, int]) -> None:
        for category, made in sub.items():
            counts[category] = counts.get(category, 0) + made

    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            key_text = str(key)
            if _SENSITIVE_KEY.search(key_text) and \
                    item not in (None, "", [], {}):
                category = ("student_id" if re.search(
                    r"(?i)student|roll|enrol", key_text) else
                    "email" if "email" in key_text.lower() else
                    "hostname" if "host" in key_text.lower() else
                    "ip" if "ip" in key_text.lower() else "credential")
                out[key] = f"[REDACTED:{category}]"
                counts[category] = counts.get(category, 0) + 1
            else:
                redacted, sub = redact_obj(
                    item, _key=key_text,
                    _exempt=_exempt
                    or key_text.lower() in _EXEMPT_KEYS
                    or key_text.lower().endswith("_versions"))
                out[key] = redacted
                merge(sub)
        return out, counts
    if isinstance(value, (list, tuple)):
        out_list = []
        for item in value:
            redacted, sub = redact_obj(item, _key=_key, _exempt=_exempt)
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


# -- CSV helpers ------------------------------------------------------------------


def _csv_safe(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        text = json.dumps(value, sort_keys=True, default=str)
    elif isinstance(value, bool):
        text = "true" if value else "false"
    else:
        text = str(value)
    # Spreadsheet formula-injection guard (same as research_metrics).
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def records_to_csv(records: list[dict], *, data_kind: str) -> str:
    """Raw records as CSV with a leading data_kind column."""
    kind = require_data_kind(data_kind)
    keys: list[str] = []
    for row in records:
        for key in row:
            if key not in keys and key != "data_kind":
                keys.append(str(key))
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["data_kind"] + keys)
    for row in records:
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
            kind, name, _csv_safe(metric.get("value")),
            metric.get("unit", ""), metric.get("status", ""),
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
    for name in sorted(definitions):
        d = definitions[name]
        writer.writerow([name, d.get("formula", ""), d.get("boundary", ""),
                         d.get("unit", ""), d.get("direction", ""),
                         d.get("required_records", ""),
                         d.get("missing_policy", "")])
    return output.getvalue()


# -- SVG plots (server-side, no external libraries) -------------------------------

_PALETTE = ["#2563eb", "#dc2626", "#059669", "#d97706", "#7c3aed",
            "#0891b2", "#db2777", "#65a30d"]


def _svg_open(width: int, height: int, title: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="{_xml_escape(title)}">',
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
    return json.dumps(payload, indent=2, sort_keys=True,
                      default=str) + "\n"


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
    if not isinstance(metrics, dict):
        raise ValueError("metrics must be an object")
    definitions = definitions or METRIC_DEFINITIONS
    metadata = metadata or {}
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    limitations = list(limitations) if limitations is not None \
        else list(DEFAULT_LIMITATIONS)
    versions_payload = framework_versions(versions)

    redaction_counts: dict[str, int] = {}

    def clean(value: Any) -> Any:
        if not redact:
            return value
        redacted, counts = redact_obj(value)
        for category, made in counts.items():
            redaction_counts[category] = \
                redaction_counts.get(category, 0) + made
        return redacted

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

    if redact:
        # Final sweep over generated text (plot labels, CSV cells,
        # limitations) in case a label carried an identifier the
        # object pass could not see in context. JSON files are
        # skipped: they were redacted as objects, and a text sweep
        # would eat IP-shaped framework versions in metadata.
        for name in list(files):
            if name.endswith(".json"):
                continue
            files[name], counts = redact_text(files[name])
            for category, made in counts.items():
                redaction_counts[category] = \
                    redaction_counts.get(category, 0) + made

    manifest = {
        "data_kind": kind,
        "framework_versions": versions_payload,
        "files": {
            name: {"sha256": hashlib.sha256(
                content.encode("utf-8")).hexdigest(),
                   "bytes": len(content.encode("utf-8"))}
            for name, content in sorted(files.items())
        },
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
    }
    files["manifest.json"] = _json_text(manifest)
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
        target.write_text(content, encoding="utf-8")
        written.append(name)
    return written


__all__ = [
    "DEFAULT_LIMITATIONS", "redact_text", "redact_obj",
    "records_to_csv", "metrics_to_csv", "definitions_to_csv",
    "bar_chart_svg", "line_chart_svg", "latency_plot_svg",
    "accuracy_plot_svg", "resource_plot_svg", "comparative_bar_svg",
    "comparative_line_svg", "framework_versions", "export_bundle",
    "write_bundle",
]
