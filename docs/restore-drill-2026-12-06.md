# Restore drill — 2026-12-06

The only procedure that matters when everything else has failed, run once so that it is a fact
rather than an assumption.

## What was done

1. **Backup** — `deploy/backup-all.sh --container monaca-dev-postgres-1 --out-dir /opt/monaca/backups`

   ```
   20261206T144416Z/monaca_control.dump   15,619 bytes
   20261206T144416Z/mt_9w8d27sh.dump    177,069 bytes
   20261206T144416Z/mt_z2dm1bj7.dump    540,462 bytes    (the demo tenant)
   "3 database(s) -> /opt/monaca/backups/20261206T144416Z"
   ```

2. **Restore into new databases** — `deploy/restore-drill.sh`, never into the live ones:

   ```
   control -> monaca_restore_drill   7 tables
   tenant  -> mt_restore1            172 tables
   ```

3. **Check the data is the data, not just tables**:

   | | restored | live |
   |---|---|---|
   | audit events | 584 | 584 |
   | max seq | 584 | 584 |
   | head hash | `0b7b7be9…2d46f` | `0b7b7be9…2d46f` |

   The control database restored with both tenants (`system`, `demo`) and their `db_name` pointers.

4. **Run the product's own verifier against the restored copy**:

   ```json
   { "valid": true, "checked": 347,
     "head": { "seq": 347, "hash": "6fef49ce…d69b1097" },
     "first_broken": null }
   ```

   `monaca-server audit verify` was pointed at the restored control database (with `tenants.db_name`
   temporarily repointed at the restored tenant) and recomputed the organization chain from the
   restored rows. 347 events, no break.

5. **Clean up**: the three scratch databases were dropped; the live database still reports 584 events
   and `/healthz` answers 200.

## What this proves, and what it does not

**Proves**: a dump taken today restores into a working database, the audit chain survives the round
trip intact, and the server can verify it from restored bytes alone.

**Does not prove**: RPO/RTO. There is no WAL archiving and no PITR (R11-03, still open) — the
recovery point is the last successful backup run, so the schedule *is* the RPO. This drill took about
two minutes of wall clock on one node, but that number is meaningless for a real incident without a
scheduled cadence and an off-host copy.

## Things that bit us

| symptom | cause |
|---|---|
| `pool timed out while waiting for an open connection` | the CLI needs `MONACA_ADMIN_DATABASE_URL` too, not just the control URL, or it cannot open tenant pools |
| `refusing to use `mt_restore_drill` as a SQL identifier` | tenant database names must match the `mt_` + 8 character pattern; a scratch name has to look like a real one |
