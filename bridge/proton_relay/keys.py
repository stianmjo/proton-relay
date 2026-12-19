"""Keys: the part of the URL after /secret/ or /fields/, naming one item and, for /secret/, its field."""

from dataclasses import dataclass

from fastapi import HTTPException

KEY_HELP = "key must be <folder>/.../<item>/<field> or id:<ItemID>/<field>"


@dataclass(frozen=True)
class Ref:
    """The item a key names: a folder path and title, or a Proton item ID."""
    folders: tuple[str, ...] = ()
    title: str = ""
    item_id: str = ""

    def __str__(self) -> str:
        return f"id:{self.item_id}" if self.item_id else "/".join((*self.folders, self.title))


def parse(key: str, with_field: bool) -> tuple[Ref, str | None]:
    """Split a key into the item it names and, if with_field, the field.

    <folder>/.../<item>/<field>   the item at exactly that folder path (no folder: the vault root)
    id:<ItemID>/<field>           the item with that ID, in any folder
    """
    parts = key.split("/")
    field = parts.pop() if with_field and len(parts) > 1 else None
    if "" in parts or (with_field and not field):
        raise HTTPException(400, KEY_HELP)
    if parts[0].startswith("id:"):
        if len(parts) > 1 or parts[0] == "id:":
            raise HTTPException(400, KEY_HELP)
        return Ref(item_id=parts[0][3:]), field
    return Ref(folders=tuple(parts[:-1]), title=parts[-1]), field
