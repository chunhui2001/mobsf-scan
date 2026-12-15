"""S3-compatible object storage (AWS S3, MinIO, RustFS)."""
import logging
from pathlib import Path

import boto3

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


class S3StorageBackend:
    """boto3 client against any S3-compatible endpoint."""

    name = 's3'

    def __init__(
            self,
            bucket,
            endpoint_url=None,
            access_key=None,
            secret_key=None,
            region='us-east-1'):
        self.bucket = bucket
        kwargs = {
            'service_name': 's3',
            'region_name': region or 'us-east-1',
        }
        # TLS follows endpoint scheme (http:// vs https://); AWS default is HTTPS.
        if endpoint_url:
            kwargs['endpoint_url'] = endpoint_url
        if access_key:
            kwargs['aws_access_key_id'] = access_key
        if secret_key:
            kwargs['aws_secret_access_key'] = secret_key
        self.client = boto3.client(**kwargs)
        self._ensure_bucket()

    def _ensure_bucket(self):
        try:
            self.client.head_bucket(Bucket=self.bucket)
        except ClientError:
            try:
                self.client.create_bucket(Bucket=self.bucket)
                logger.info('Created S3 bucket: %s', self.bucket)
            except ClientError:
                logger.exception(
                    'Unable to create or access S3 bucket: %s', self.bucket)
                raise

    def ping(self) -> bool:
        try:
            self.client.head_bucket(Bucket=self.bucket)
            return True
        except ClientError:
            return False
        except Exception:
            logger.exception('S3 ping failed for bucket %s', self.bucket)
            return False

    def put_file(self, key: str, local_path: Path) -> None:
        local_path = Path(local_path)
        logger.info('S3 put %s -> s3://%s/%s', local_path, self.bucket, key)
        self.client.upload_file(local_path.as_posix(), self.bucket, key)

    def get_file(self, key: str, local_path: Path) -> bool:
        local_path = Path(local_path)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            logger.info(
                'S3 get s3://%s/%s -> %s', self.bucket, key, local_path)
            self.client.download_file(
                self.bucket, key, local_path.as_posix())
            return True
        except ClientError as exc:
            code = exc.response.get('Error', {}).get('Code', '')
            if code in ('404', 'NoSuchKey', 'NotFound'):
                return False
            logger.exception('S3 get failed for %s', key)
            raise

    def exists(self, key: str) -> bool:
        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
            return True
        except ClientError as exc:
            code = exc.response.get('Error', {}).get('Code', '')
            if code in ('404', 'NoSuchKey', 'NotFound', '403'):
                return False
            logger.exception('S3 exists check failed for %s', key)
            raise

    def delete_prefix(self, prefix: str) -> None:
        paginator = self.client.get_paginator('list_objects_v2')
        to_delete = []
        for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
            for obj in page.get('Contents', []):
                to_delete.append({'Key': obj['Key']})
                if len(to_delete) >= 1000:
                    self.client.delete_objects(
                        Bucket=self.bucket,
                        Delete={'Objects': to_delete},
                    )
                    to_delete = []
        if to_delete:
            self.client.delete_objects(
                Bucket=self.bucket,
                Delete={'Objects': to_delete},
            )
        logger.info('S3 deleted prefix s3://%s/%s', self.bucket, prefix)

    def delete_key(self, key: str) -> None:
        try:
            self.client.delete_object(Bucket=self.bucket, Key=key)
            logger.info('S3 deleted s3://%s/%s', self.bucket, key)
        except ClientError:
            logger.exception('S3 delete failed for %s', key)
            raise

    def list_keys(self, prefix: str) -> list:
        keys = []
        paginator = self.client.get_paginator('list_objects_v2')
        for page in paginator.paginate(Bucket=self.bucket, Prefix=prefix):
            for obj in page.get('Contents', []):
                keys.append(obj['Key'])
        return keys
