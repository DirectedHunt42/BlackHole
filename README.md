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
