# Audit log

Every change made in IP Manager is written to the audit log: who made it, when, and the values before
and after. Open it from **Settings › Audit log › Open the audit log**. Read-only users can read it too.

## What is recorded

| Area | Changes |
|---|---|
| Hosts, Subnets | Added, changed (with each changed field) or deleted, from the pages, the inbox, the NetBox import or the command line |
| Inbox | A found device approved, merged into a host, ignored or put back |
| Sync | Every apply to the router, with its result and a link to the run. Dry runs change nothing and are not logged; they stay in the sync history |
| Settings | Each setting changed on the Settings page, notification channels added, changed or deleted, and deleting the collected traffic |
| Users | Users added or deleted, role changes and password changes. Password hashes are never logged |
| Backup | Each backup downloaded, and each restore |
| API tokens | Tokens made and revoked, with their scopes and expiry. The token itself is never logged |

**Who** is the signed-in user, `alice (token ansible)` for a change made through the [API](api.md)
with alice's token called ansible, `cli` for the `ip-manager` command, `setup` for the first admin made
with the setup code, and `system` for the app's own background work. A save that changes nothing is
not logged.

## Finding a change

The page lists the newest changes first, 100 at a time (*Older entries* for more). Filter by area, by
who made the change, by a word in the name or the change (a hostname, a setting such as
`router.host`), and by a range of days in the server's time zone. Each entry opens to show the values
before and after.

## Keeping it

Entries older than **Keep the audit log for** (`audit.days`, 365 days by default) are deleted by the
service. The log is in the database, so it is part of every [backup](backup.md). A restore replaces
it with the backup's log and adds the restore to it; the log from before the restore stays in the
`-pre-restore` copy.
