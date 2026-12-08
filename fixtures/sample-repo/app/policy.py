"""Allow-list policy loaded from a JSON file."""

import json
from pathlib import Path


class Policy:
    """Allow named actions only when the config parses and lists them."""

    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)

    def allows(self, action: str) -> bool:
        """Return True when ``action`` is listed. Unreadable config denies."""
        try:
            raw = self.config_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError, UnicodeError):
            return False
        if not isinstance(data, dict):
            return False
        allow = data.get("allow", [])
        if not isinstance(allow, list):
            return False
        return action in allow
