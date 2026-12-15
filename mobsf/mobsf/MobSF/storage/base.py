"""Storage backend protocol."""
from pathlib import Path
from typing import Protocol, runtime_checkable


@runtime_checkable
class StorageBackend(Protocol):
    """Object storage operations used by ScanCache."""

    def put_file(self, key: str, local_path: Path) -> None:
        """Upload a local file to the given object key."""

    def get_file(self, key: str, local_path: Path) -> bool:
        """Download object key to local_path. Return True if found."""

    def exists(self, key: str) -> bool:
        """Return True when the object key exists."""

    def delete_prefix(self, prefix: str) -> None:
        """Delete all objects whose keys start with prefix."""

    def delete_key(self, key: str) -> None:
        """Delete a single object key if it exists."""

    def ping(self) -> bool:
        """Return True when the backend is reachable."""

    def list_keys(self, prefix: str) -> list:
        """Return object keys under prefix."""
