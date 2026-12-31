# Black Hole

Black Hole is a Windows password manager that keeps password data on your
device. A master password protects access to the vault, and saved password
values are encrypted before they are stored.

## Features

- Store passwords, usernames, notes, and optional account icons in a local vault.
- Search and sort entries, copy credentials in the app, and copy pinned
  passwords from the Windows tray.
- Import and export vault data in several document formats.
- Encrypt stored passwords with a master password.

## Security and storage

Password values in the vault database are encrypted. Entry titles, usernames,
notes, and other database metadata are not encrypted, so protect the database
file and any backups. Files created by the export tools contain readable
passwords. The app clears a copied value from the clipboard after 30 seconds
when it is still the value Black Hole copied.

## Use in Visual Studio Code

Open the repository folder in VS Code. Use **Run and Debug** and select
**Black Hole (source)** to run the Python app. VS Code creates a local `.venv`
and installs `Requirements.txt` the first time. To create the Windows
installer, run **Terminal → Run Task → Black Hole: Build installer**; the
installer is placed in your Downloads folder.

## Install

Download the latest [Black Hole installer](https://sourceforge.net/projects/black-hole-passmang/files/latest/download)
and follow the setup prompts.

## Build from source

1. Clone the repository:

   ```powershell
   git clone https://github.com/DirectedHunt42/BlackHole.git
   ```

2. Install Python and Inno Setup 6 or 7.
3. Run `Build.bat`. It builds `BlackHole.exe` and creates
   `Black_hole_setup.exe` in your Downloads folder.
