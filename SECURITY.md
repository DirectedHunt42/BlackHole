# Security Policy

## Supported versions

Only the latest release receives security updates.

## Reporting a vulnerability

Please do not report security issues in a public issue. Use the
[GitHub Security Advisory form](https://github.com/DirectedHunt42/BlackHole/security/advisories/new)
and include the affected version, impact, and steps to reproduce the issue.

## Vault data handling

- Version 1 vaults encrypt passwords with Fernet. Usernames and notes remain
  readable in a version 1 database.
- Version 2 vaults encrypt passwords, usernames, and notes. Entry names remain
  readable so sorting and pinned tray labels continue to work while locked.
- The database stores an `encryption_version` marker. The app offers the
  username and notes encryption upgrade only while the marker is version 1.
- The upgrade converts fields in a database transaction, enables SQLite
  `secure_delete`, and vacuums the database after conversion. If cleanup is
  blocked, the app records that state and retries at startup. This cannot erase
  existing backups, copied databases, filesystem snapshots, or storage-device
  remanence.
- Vault files use `.singularity` for version 1 and `.singularity2` for version
  2. Spreadsheet and document exports contain readable data; protect and remove
  them when they are no longer needed.
- Master passwords require at least 12 characters. The current key derivation
  uses PBKDF2-HMAC-SHA256 with 390,000 iterations. A future KDF change needs its
  own stored version and compatibility migration.
- Copied clipboard values are cleared after 30 seconds if the clipboard still
  contains the value copied by Black Hole.
- The app decrypts fields for the operations that need them and clears the UI
  when it locks. Python strings and Fernet's immutable byte buffers cannot be
  reliably zeroized, so plaintext may remain in process memory temporarily.

These controls do not replace Windows account security, disk encryption, or
careful handling of vault backups.
