# Black Hole

Black Hole is a Windows password manager built with Python and a bundled,
local Microsoft Edge WebView2 interface. The web interface does not run in a
browser or contact a remote service to access the vault.

## Features

- Store passwords, usernames, notes, and optional account icons in a local vault.
- Organize cards into custom lists with selectable icons and custom ordering.
- Pin cards to the system tray and choose their tray-menu order.
- Search and sort entries, copy credentials, and copy pinned passwords from the
  Windows tray.
- Import spreadsheet data and export vault contents to common document formats.
- Convert entry icons to PNG when they are saved.
- Use either the original vault encryption format or the newer format that also
  encrypts usernames and notes.

## Vault formats and security

Both formats encrypt saved passwords. Version 1 leaves usernames and notes
readable in the database. Version 2 encrypts usernames and notes as well. Entry
names remain readable so the app can sort entries and show tray labels while
locked.

The app shows an older-format warning when a version 1 vault is open. Choose
**Settings > Data encryption** to upgrade it. You can have Black Hole export a
version 1 `.singularity` backup before conversion, or continue without one.
Older Black Hole releases cannot read a vault after it is upgraded. The app
stores the format marker in the database so it will not keep offering the
upgrade after conversion. If database cleanup cannot finish immediately, the
app shows that status and retries cleanup the next time it starts.

Vault exports use `.singularity` for version 1 and `.singularity2` for version
2. Other export formats contain readable data and should be kept in a protected
location. Protect the database and its backups as well. See [SECURITY.md](SECURITY.md)
for details and limitations.

## Run from Visual Studio Code

Open the repository folder in VS Code and choose **Black Hole (source)** under
**Run and Debug**. The workspace creates a local `.venv` and installs
`Requirements.txt` when needed. Black Hole uses the Microsoft Edge WebView2
Runtime; if it is missing, install the
[Evergreen WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/)
and restart the app.

## Build the Windows installer

1. Install Python and Inno Setup 6 or 7.
2. Run `Build.bat` from the repository folder.
3. Find the installer in your Downloads folder.
