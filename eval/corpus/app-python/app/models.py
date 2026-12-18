"""First-party models."""
from dataclasses import dataclass

@dataclass
class Order:
    id: str
    total: int
