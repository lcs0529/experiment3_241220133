"""Reusable presentation and input helpers for the HTTP interface."""
from __future__ import annotations

import csv
import io
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Iterable, Mapping
from urllib.parse import urlencode


PRODUCT_CATEGORIES = (
    "书籍", "数码", "生活", "运动", "服饰", "文具", "宿舍用品", "其他",
)

STATUS_LABELS = {
    "draft": "草稿",
    "pending": "待审核",
    "changes": "待修改",
    "published": "已发布",
    "reserved": "已预约",
    "trading": "交易中",
    "completed": "已完成",
    "offline": "已下架",
    "active": "有效",
    "cancelled": "已取消",
    "open": "待处理",
    "accepted": "已接受",
    "rejected": "已驳回",
}


def parse_positive_integer(value: Any, default: int = 1,
                           maximum: int = 1_000_000) -> int:
    """Parse a bounded integer from a URL or form field."""
    try:
        result = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return min(maximum, max(1, result))


def parse_optional_decimal(value: Any) -> Decimal | None:
    """Return a decimal value, or None when the field is intentionally blank."""
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        result = Decimal(raw)
    except InvalidOperation:
        return None
    if not result.is_finite():
        return None
    return result


def normalize_search_term(value: Any, limit: int = 100) -> str:
    """Normalize whitespace and cap potentially expensive search input."""
    words = str(value or "").split()
    return " ".join(words)[:limit]


def validate_date_range(start: Any, end: Any) -> tuple[date | None, date | None]:
    """Parse optional ISO dates and reject ranges whose start follows their end."""
    parsed_start = _parse_date(start)
    parsed_end = _parse_date(end)
    if parsed_start and parsed_end and parsed_start > parsed_end:
        raise ValueError("开始日期不能晚于结束日期")
    return parsed_start, parsed_end


def _parse_date(value: Any) -> date | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError:
        raise ValueError("日期格式应为 YYYY-MM-DD") from None


def status_label(value: Any) -> str:
    key = str(value or "")
    return STATUS_LABELS.get(key, key or "未知")


def category_options(selected: str = "") -> str:
    """Render a category select list with safe HTML escaping."""
    from html import escape
    choices = ['<option value="">全部分类</option>']
    for category in PRODUCT_CATEGORIES:
        current = ' selected' if category == selected else ''
        safe = escape(category, quote=True)
        choices.append(f'<option value="{safe}"{current}>{safe}</option>')
    return "".join(choices)


def page_links(path: str, current: int, pages: int,
               parameters: Mapping[str, Any] | None = None) -> list[tuple[str, str]]:
    """Create a small window of pagination links around the current page."""
    start = max(1, current - 2)
    end = min(max(1, pages), current + 2)
    links: list[tuple[str, str]] = []
    base = dict(parameters or {})
    for number in range(start, end + 1):
        values = dict(base)
        values["page"] = number
        links.append((str(number), f"{path}?{urlencode(values)}"))
    return links


def rows_to_csv(rows: Iterable[Mapping[str, Any]],
                columns: list[tuple[str, str]]) -> bytes:
    """Serialize selected columns to UTF-8 with BOM for desktop spreadsheet apps."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow([label for _, label in columns])
    for row in rows:
        writer.writerow([_csv_value(row.get(key)) for key, _ in columns])
    return ("\ufeff" + buffer.getvalue()).encode("utf-8")


def _csv_value(value: Any) -> str:
    """Neutralize spreadsheet formula prefixes in user-controlled exports."""
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def export_filename(prefix: str, moment: datetime | None = None) -> str:
    """Build a stable, filesystem-safe export name with a timestamp."""
    stamp = (moment or datetime.now()).strftime("%Y%m%d_%H%M%S")
    safe_prefix = "".join(ch for ch in prefix if ch.isascii() and (ch.isalnum() or ch in "-_"))
    return f"{safe_prefix or 'export'}_{stamp}.csv"


def summarize_counts(rows: Iterable[Mapping[str, Any]],
                     key: str = "status") -> dict[str, int]:
    """Aggregate rows into a deterministic status-count mapping."""
    result: dict[str, int] = {}
    for row in rows:
        label = str(row.get(key, "unknown"))
        result[label] = result.get(label, 0) + int(row.get("total", 1))
    return dict(sorted(result.items()))


def safe_filename(value: Any, fallback: str = "download") -> str:
    """Remove path separators and control characters from a download name."""
    candidate = str(value or "")
    cleaned = "".join(
        char for char in candidate
        if char.isalnum() or char in "._-"
    ).strip("._")
    return cleaned[:100] or fallback


def display_timestamp(value: Any) -> str:
    """Format ISO timestamps for tables while preserving unknown input."""
    raw = str(value or "")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return raw
    return parsed.astimezone().strftime("%Y-%m-%d %H:%M:%S") if parsed.tzinfo else parsed.strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def price_range_matches(value: Any, minimum: Any = None,
                        maximum: Any = None) -> bool:
    """Check a numeric price against optional bounds without float rounding."""
    try:
        price = Decimal(str(value))
        low = Decimal(str(minimum)) if minimum not in (None, "") else None
        high = Decimal(str(maximum)) if maximum not in (None, "") else None
    except InvalidOperation:
        return False
    if not price.is_finite():
        return False
    if low is not None and price < low:
        return False
    if high is not None and price > high:
        return False
    return True


def clip_text(value: Any, length: int = 80, suffix: str = "…") -> str:
    """Clip long text for compact tables without changing stored values."""
    text = str(value or "")
    if len(text) <= length:
        return text
    return text[:max(0, length - len(suffix))] + suffix


def product_summary(row: Mapping[str, Any]) -> dict[str, str]:
    """Map a database product row into display-ready scalar values."""
    return {
        "id": str(row.get("id", "")),
        "title": clip_text(row.get("title", ""), 48),
        "category": str(row.get("category", "")),
        "price": f"¥{Decimal(str(row.get('price', '0'))):.2f}",
        "status": status_label(row.get("status")),
        "seller": str(row.get("seller_name", "")),
    }


def grouped_products(rows: Iterable[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    """Group product records by category while preserving original order."""
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for row in rows:
        category = str(row.get("category", "其他")) or "其他"
        groups.setdefault(category, []).append(row)
    return groups


def sort_rows(rows: Iterable[Mapping[str, Any]], key: str,
              descending: bool = False) -> list[Mapping[str, Any]]:
    """Sort records by a known display key with predictable None handling."""
    return sorted(rows, key=lambda row: (row.get(key) is None, row.get(key)),
                  reverse=descending)


def make_filter_query(filters: Mapping[str, Any]) -> str:
    """Create a compact query string by dropping empty filter values."""
    cleaned = {
        str(key): str(value).strip()
        for key, value in filters.items()
        if value is not None and str(value).strip()
    }
    return urlencode(cleaned)


def accessible_statuses(role: str) -> tuple[str, ...]:
    """Return status values relevant to a role's product management view."""
    if role == "admin":
        return tuple(STATUS_LABELS)
    if role == "seller":
        return ("draft", "pending", "changes", "published", "reserved",
                "trading", "completed", "offline")
    return ("published", "reserved", "trading", "completed")


def empty_state_message(entity: str, filters_active: bool = False) -> str:
    """Choose a helpful no-results message for list pages."""
    if filters_active:
        return f"没有符合筛选条件的{entity}，请调整关键词或分类。"
    return f"目前还没有{entity}记录。"

