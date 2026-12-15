"""Restore scan DB rows from object-storage report backups."""
from django.core.management.base import BaseCommand

from mobsf.MobSF.storage.restore import (
    restore_all_reports_from_storage,
    restore_from_storage_if_db_empty,
)


class Command(BaseCommand):
    help = (  # noqa: A003
        'Rebuild RecentScans/StaticAnalyzer rows from '
        'object-storage reports/*/report.json backups.'
    )

    def add_arguments(self, parser):
        parser.add_argument(
            '--if-empty',
            action='store_true',
            help='Only restore when RecentScansDB has no rows',
        )

    def handle(self, *args, **options):
        if options.get('if_empty'):
            result = restore_from_storage_if_db_empty()
        else:
            result = restore_all_reports_from_storage()
        self.stdout.write(
            self.style.SUCCESS(
                'restore complete: '
                f"restored={result.get('restored', 0)} "
                f"skipped={result.get('skipped', 0)} "
                f"failed={result.get('failed', 0)} "
                f"reason={result.get('reason', '')}"
            ),
        )
