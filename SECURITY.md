# Security Policy

## Supported Versions

Only the most recent release of this project receives security updates and patches.

| Version | Supported          |
|----------|--------------------|
| Latest | ✅ Supported       |
| Older versions   | ❌ Not supported  |

To stay secure, please always update to the latest release as soon as possible.

---

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please **do not open a public issue**.

Instead, report it privately through GitHub:

[Report a vulnerability](https://github.com/DirectedHunt42/BlackHole/security/advisories/new)

Please include the following details in your report:

- A detailed description of the vulnerability  
- Steps to reproduce the issue  
- The potential impact or severity  
- Any suggested mitigations or patches  

---

## Security Guidelines

Contributors should follow these best practices to maintain project security:

- Never include secrets, API keys, or passwords in commits  
- Use HTTPS and other secure protocols where applicable  
- Keep dependencies up to date before submitting pull requests  
- Follow the [Code of Conduct](./CODE_OF_CONDUCT.md)

## Vault data handling

- The SQLite vault encrypts password values with Fernet. Titles, usernames,
  notes, and other entry metadata remain readable in the database file.
- Password exports (including CSV, text, spreadsheets, and documents) are
  readable files. Keep them in a protected location and remove them when they
  are no longer needed.
- New and changed master passwords must contain at least 12 characters. The
  current PBKDF2-HMAC-SHA256 derivation uses 390,000 iterations. Increasing
  that value safely requires recording a KDF version and supporting existing
  vaults and sync keys during migration.
- Clipboard values copied by the app are cleared after 30 seconds if the
  clipboard still contains the value Black Hole copied.

These protections do not replace Windows account security, disk encryption,
or safe handling of vault backups.

---

## Disclosure Policy

Once a vulnerability is confirmed and fixed:

1. The fix will be included in the next release.  
2. The release notes will acknowledge the issue and credit the reporter (unless anonymity is requested).  
3. Users will be encouraged to update immediately.  

---

## Security Resources

For best practices and guidance, see:  
- [GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories)  
- [Open Source Security Foundation](https://openssf.org/)
