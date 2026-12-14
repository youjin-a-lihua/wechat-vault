"""Database layer for WeChat Vault v2.0."""

from .schema import FTS_TYPES, SCHEMA_VERSION
from .store import VaultStore

__all__ = ["FTS_TYPES", "SCHEMA_VERSION", "VaultStore"]
