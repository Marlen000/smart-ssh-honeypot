#!/bin/bash
# Nightly PostgreSQL backup -> /var/backups/postgres, rotated 14 days, synced to s3
set -euo pipefail
export PGPASSFILE=/root/.pgpass
DST=/var/backups/postgres
TS=$(date +%F)
for DB in billing crm analytics; do
  pg_dump -h 10.20.4.21 -U backup_ro -Fc "$DB" > "$DST/${DB}_${TS}.dump"
done
find "$DST" -name '*.dump' -mtime +14 -delete
aws s3 sync "$DST" s3://corp-db-backups-eu/db-backup-02/ --storage-class STANDARD_IA
