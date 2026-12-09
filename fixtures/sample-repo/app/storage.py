"""Read UTF-8 documents stored under one root directory."""

from pathlib import Path


class Storage:
    """Resolve caller paths and read documents inside ``root``."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def resolve(self, relative: str) -> Path:
        """Return ``relative`` resolved inside the root.

        Absolute paths, parent segments, and links that escape are rejected.
        """
        if relative == "" or relative.startswith(("/", "\\")):
            raise ValueError("path escapes storage root")
        if ".." in Path(relative).parts:
            raise ValueError("path escapes storage root")
        candidate = (self.root / relative).resolve()
        root = self.root.resolve()
        if candidate != root and root not in candidate.parents:
            raise ValueError("path escapes storage root")
        return candidate

    def read_text(self, relative: str) -> str:
        return self.resolve(relative).read_text(encoding="utf-8")
