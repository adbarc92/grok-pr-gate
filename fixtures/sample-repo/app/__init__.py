"""Document store and allow-list policy for the sample service."""

from app.policy import Policy
from app.storage import Storage

__all__ = ["Policy", "Storage"]
