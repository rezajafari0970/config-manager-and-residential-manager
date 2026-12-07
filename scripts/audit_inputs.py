"""Read and verify inputs for the optional inventory audit tools."""
import hashlib
import re


def conversion_pages(fetch_page, page_limit=100):
    """Read independent live pages, keeping the first observation of each ID."""
    if page_limit < 1:
        raise ValueError("page_limit must be positive")
    entries = {}
    duplicates = 0
    for page in range(page_limit):
        rows = fetch_page(page)["entries"]
        for row in rows:
            identity = row["id"]
            if identity in entries:
                duplicates += 1
            else:
                entries[identity] = row
        if len(rows) < 100:
            break
    return list(entries.values()), {
        "pagination": "live_offset",
        "pages_read": page + 1,
        "page_limit": page_limit,
        "page_limit_reached": page + 1 == page_limit and len(rows) == 100,
        "duplicate_ids_ignored": duplicates,
    }


def raw_revision_error(body, headers, expected):
    """Bind the original revision and the bytes served with its country label."""
    original = headers.get("X-Raw-SHA256", "")
    content = headers.get("X-Content-SHA256", "")
    if not all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)
               for h in (expected, original, content)):
        return "snapshot_unverifiable"
    if original != expected:
        return "snapshot_changed"
    if hashlib.sha256(body).hexdigest() != content:
        return "snapshot_integrity_failed"
    return None
