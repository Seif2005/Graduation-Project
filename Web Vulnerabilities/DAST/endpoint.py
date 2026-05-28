"""
Shared Endpoint data model used by getapi.py and dynamic_scan.py.

Provides a structured, type-safe representation of discovered API endpoints
to eliminate dict-key mismatches between the two scripts.
"""

from dataclasses import dataclass, field
from typing import List


@dataclass
class Endpoint:
    """Represents a single API endpoint discovered from source code."""
    method: str
    path: str
    path_params: List[str] = field(default_factory=list)
    query_params: List[str] = field(default_factory=list)
    body_params: List[str] = field(default_factory=list)
    source_file: str = ""

    def key(self) -> tuple:
        """Return a hashable key for deduplication."""
        return (self.method, self.path)

    def __hash__(self):
        return hash(self.key())

    def __eq__(self, other):
        if isinstance(other, Endpoint):
            return self.key() == other.key()
        return False

    def __repr__(self):
        return f"Endpoint({self.method} {self.path})"
