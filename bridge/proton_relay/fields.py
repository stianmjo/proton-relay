"""A Custom item's fields, named, ordered and matched the way pass-cli's Item::fields() and get_field() do."""


def item_fields(item: dict) -> list[tuple[str, str]]:
    """The item's (name, value) pairs: title, note, its fields, then each section's fields as Section.field."""
    data = item.get("content") or {}
    pairs = [(key, data[key]) for key in ("title", "note") if data.get(key)]
    pairs += _named(data.get("extra_fields"))
    for section in ((data.get("content") or {}).get("Custom") or {}).get("sections") or []:
        pairs += _named(section.get("section_fields"), f"{section.get('section_name', '')}.")
    return pairs


def get_field(fields: list[tuple[str, str]], query: str) -> str | None:
    """Case-insensitive: the exact name first ('Section.field'), then the part after the last '.'."""
    q = query.lower()
    for name, value in fields:
        if name.lower() == q:
            return value
    for name, value in fields:
        if name.rsplit(".", 1)[-1].lower() == q:
            return value
    return None


def _named(fields: list, prefix: str = "") -> list[tuple[str, str]]:
    """(prefix + name, value) per field. A field's content is {"Text"|"Hidden"|"Totp": str} or {"Timestamp": int}."""
    out = []
    for f in fields or []:
        content = f.get("content") or {}
        value = next((content[k] for k in ("Text", "Hidden", "Totp", "Timestamp") if k in content), None)
        if value is not None:
            out.append((f"{prefix}{f.get('name', '')}", str(value)))
    return out
