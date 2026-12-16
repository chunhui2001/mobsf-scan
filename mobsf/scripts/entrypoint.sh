#!/bin/bash
set -e

# Suppress MobSF banner/env dump while running sequential manage.py init steps.
export MOBSF_QUIET_INIT=1

echo "[init] makemigrations"
python3 manage.py makemigrations
python3 manage.py makemigrations StaticAnalyzer

echo "[init] migrate"
python3 manage.py migrate

echo "[init] createsuperuser (skip if exists)"
set +e
createsuperuser_out="$(python3 manage.py createsuperuser --noinput --email "" 2>&1)"
createsuperuser_rc=$?
set -e
if [ "$createsuperuser_rc" -ne 0 ]; then
  case "$createsuperuser_out" in
    *"already taken"*) ;;
    *)
      echo "$createsuperuser_out"
      exit "$createsuperuser_rc"
      ;;
  esac
elif [ -n "$createsuperuser_out" ]; then
  echo "$createsuperuser_out"
fi

echo "[init] create_roles"
python3 manage.py create_roles

echo "[init] restore_from_storage"
set +e
python3 manage.py restore_from_storage --if-empty
set -e

unset MOBSF_QUIET_INIT
echo "[init] starting gunicorn"
exec gunicorn --config scripts/gunicorn_config.py -b 0.0.0.0:8000 "mobsf.MobSF.wsgi:application" --workers=1 --threads=10 --timeout=3600 \
    --worker-tmp-dir=/dev/shm --log-level=critical --log-file=- --access-logfile=- --error-logfile=- --capture-output
