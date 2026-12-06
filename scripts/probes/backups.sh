#!/usr/bin/env bash
#
# Backups that never run are the most expensive kind: everything looks configured until the day
# somebody needs one. This asserts the timer is armed and that a recent backup actually exists on
# disk with a dump per database.
#
#   bash scripts/probes/backups.sh
set -uo pipefail

DIR="${BACKUP_DIR:-/opt/monaca/backups}"
MAX_AGE_HOURS="${MAX_AGE_HOURS:-2}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

# 1. The timer is armed.
if command -v systemctl >/dev/null 2>&1; then
  systemctl is-active --quiet monaca-backup.timer && ok "the backup timer is active" || no "the backup timer is not active"
  systemctl is-enabled --quiet monaca-backup.timer && ok "the backup timer survives a reboot" || no "the backup timer is not enabled"
fi

# 2. The newest backup directory is recent.
NEWEST=$(ls -dt "$DIR"/20* 2>/dev/null | head -1)
if [ -z "$NEWEST" ]; then
  no "no backup directory under $DIR"
else
  AGE_MIN=$(( ( $(date +%s) - $(stat -c %Y "$NEWEST") ) / 60 ))
  [ "$AGE_MIN" -le $((MAX_AGE_HOURS * 60)) ] && ok "the newest backup is $AGE_MIN minutes old" ||
    no "the newest backup is $AGE_MIN minutes old (limit $((MAX_AGE_HOURS * 60)))"

  # 3. It holds a dump per database the manifest names, and none of them is empty.
  MANIFEST="$NEWEST/manifest.txt"
  if [ -f "$MANIFEST" ]; then
    EXPECTED=$(grep -c . "$MANIFEST" || true)
    ACTUAL=$(ls "$NEWEST"/*.dump 2>/dev/null | wc -l)
    [ "$ACTUAL" -ge 1 ] && [ "$ACTUAL" -eq "$EXPECTED" ] && ok "the manifest names $EXPECTED database(s) and $ACTUAL dump(s) are present" ||
      no "manifest names $EXPECTED, dumps on disk: $ACTUAL"
    EMPTY=$(find "$NEWEST" -name '*.dump' -size 0 | wc -l)
    [ "$EMPTY" -eq 0 ] && ok "no dump is empty" || no "$EMPTY empty dump(s)"
  else
    no "the newest backup has no manifest.txt"
  fi
fi

# 4. The last service run succeeded, if systemd knows about it.
if command -v systemctl >/dev/null 2>&1; then
  RESULT=$(systemctl show -p Result --value monaca-backup.service 2>/dev/null || echo "")
  [ "$RESULT" = "success" ] && ok "the last backup run reported success" || no "the last backup run reported: ${RESULT:-unknown}"
fi

# The disk has to have room for the next dump. This check exists because a full disk did not stop
# the backup first — it stopped Postgres, which spent ten minutes in recovery while every request
# answered 500 "pool timed out". A backup that cannot be written is the symptom; a full disk is the
# cause, and only one of them is worth alerting on at 6am.
AVAIL_MB=$(df -Pm /opt/monaca 2>/dev/null | awk 'NR==2 {print $4}')
[ -n "${AVAIL_MB:-}" ] && [ "$AVAIL_MB" -gt 1024 ] &&
  ok "the filesystem holding the backups has ${AVAIL_MB} MB free" ||
  no "only ${AVAIL_MB:-?} MB free where the backups are written"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
