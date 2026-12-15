"""Local no-op backend — durable data stays on the local filesystem only."""
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class LocalStorageBackend:
    """Default backend when MOBSF_STORAGE_BACKEND=local."""

    name = 'local'

    def put_file(self, key: str, local_path: Path) -> None:
        logger.debug('Local storage skip put: %s', key)

    def get_file(self, key: str, local_path: Path) -> bool:
        logger.debug('Local storage skip get: %s', key)
        return False

    def exists(self, key: str) -> bool:
        return False

    def delete_prefix(self, prefix: str) -> None:
        logger.debug('Local storage skip delete_prefix: %s', prefix)

    def delete_key(self, key: str) -> None:
        logger.debug('Local storage skip delete_key: %s', key)

    def ping(self) -> bool:
        return True

    def list_keys(self, prefix: str) -> list:
        return []
