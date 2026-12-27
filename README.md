# Rclone Open Crypt

A portable Windows 10 x64 utility that opens local folders and files encrypted
with **rclone crypt**, shows the decrypted tree, and lets you extract selected
files and folders into a normal folder.

<img src="https://github.com/avelender/Rclone-open-crypt/blob/main/ss.png">

One `.exe`, no installation, no .NET/Java/Python runtime.

The prebuilt `dist\RcloneOpenCrypt.exe` is not stored in the repository; build
it with `build.cmd` or download it from Releases.

Russian version: [`README(ru).md`](README%28ru%29.md)

## Quick start

1. Run `dist\RcloneOpenCrypt.exe`.
2. Drag an encrypted folder or file into the window, or click
   `Open folder...` / `Open file...`.
3. Enter the password and salt (`password2`). If you have an `rclone.conf`,
   click `Load rclone.conf...` and choose a crypt remote — the password and
   salt will be filled in automatically.
4. Check the `Advanced` section (name encryption, directory name encryption,
   encoding, suffix, `No data encryption`). When a new folder is opened, the
   utility tries to detect these settings automatically; adjust them manually
   if needed.
5. Click `Open`.
6. Select files/folders and click `Extract...` (or double-click a file), then
   choose the destination folder.

## Features

- Open a local folder containing rclone crypt encrypted data.
- Open a single encrypted file.
- Drag an encrypted folder/file into the window.
- Manual password and salt (`password2`) entry.
- Load `rclone.conf` and choose a crypt remote.
- Name encryption modes: `standard`, `obfuscate`, `off`.
- Directory name encryption: on/off.
- Name encodings: `base32`, `base64`, `base32768`.
- Suffix `.bin` or a custom one.
- `no_data_encryption` (data is not encrypted, only names).
- Folder navigation, column sorting, item properties.
- Extract selected files/folders or the whole contents:
  - streaming decryption (large files are not loaded into memory at once);
  - progress and cancel;
  - integrity check for every block;
  - modification time preservation;
  - overwrite prompts (`Replace` / `Skip` / `Rename`, with an option to apply
    to all);
  - removal of an incomplete `.part` file on cancel/error.
- Clear error messages: wrong password/salt, corrupted file, unsupported
  format.
- Portable `settings.json` next to the exe (no passwords).

## Hotkeys

- `Ctrl+O` — open a folder.
- `Ctrl+E` — extract selected items (or everything if nothing is selected).
- `F5` — refresh.
- `Backspace` — go one level up.
- `Enter` — enter a folder / extract a file.
- `Ctrl+A` — select all (in the list).

## Security

- All decryption is performed locally. The utility does not use the network,
  telemetry, or auto-updates.
- Source encrypted files are opened read-only and are never modified.
- The password is not saved in settings and is not written to logs.
- No temporary decrypted files: extraction streams directly into the chosen
  folder (first to a `.part` file, then renames it).
- You cannot extract files into the encrypted source folder — the utility
  blocks that choice.
- Integrity check: every block is protected by Poly1305; a wrong password or
  corruption produces an error instead of silent garbage.
- Names are sanitized for Windows: invalid characters, reserved names
  (`CON`, `PRN`, `NUL`, `COM1`…), trailing dots/spaces; case collisions are
  handled by renaming.
- `rclone.conf` stores the password in an obscured form (not real encryption).
  Keep the configuration file safe.
- If `rclone.conf` is protected by an rclone configuration password, version 1
  does not support it — a clear message will be shown.

## Version 1 limitations

- Read-only extraction; encryption and modification of data are not supported.
- Local folders/files only; cloud remotes are not supported directly.
- No "crypt over crypt" (double encryption).
- No recovery of corrupted blocks (`pass_bad_blocks`).
- No file preview/opening.
- No code signing: Windows SmartScreen may warn on first launch.

## Building

The project can use a portable Go toolchain in `.tools/go` (not included in
the repository). You can also use a regular `go` from PATH.

```powershell
# from the project folder
.tools\go\bin\go.exe test ./...
.tools\go\bin\go.exe build -trimpath -ldflags "-s -w -H=windowsgui" -o dist\RcloneOpenCrypt.exe .\cmd\rclone-open-crypt
```

The icon and manifest are already compiled into
`cmd\rclone-open-crypt\rsrc.syso`. To rebuild the resources:

```powershell
python tools\make_icon.py
cd cmd\rclone-open-crypt
..\..\.tools\go\bin\go.exe run github.com/akavel/rsrc@latest -manifest app.manifest -ico app.ico -o rsrc.syso
```

## Testing

```powershell
# unit tests for the crypto core and VFS
.tools\go\bin\go.exe test ./...

# generate fixtures with real rclone (rclone is not included;
# place rclone.exe under .tools\rclone or edit the script)
python testdata\gen_fixtures.py

# GUI smoke tests (launch dist\RcloneOpenCrypt.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File testdata\ui_smoke.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File testdata\ui_extract_smoke.ps1
```

`ui_extract_smoke.ps1` extracts test files only into
`testdata\ui_extract_out` inside the project folder.

The test fixtures use the public test password `test-password-123` and salt
`test-salt-456`; they contain no real secrets.

## Project structure

- `cmd/rclone-open-crypt/` — entry point, manifest, icon, `rsrc.syso`.
- `internal/crypt/` — rclone crypt core (names, contents, `rclone.conf`,
  obscure/reveal).
- `internal/vfs/` — tree reading, password validation, extraction, path
  sanitization, name mode auto-detection.
- `internal/app/` — window, dialogs, settings, formatting.
- `testdata/` — test fixtures and scripts.
- `tools/` — icon generator.
- `PLAN.md` — plan and decision log.

## Licenses and acknowledgements

- The rclone crypt format and cryptographic primitives are ported from
  [rclone](https://github.com/rclone/rclone) (MIT License, Copyright (c)
  Nick Craig-Wood and contributors).
- GUI: [Windigo](https://github.com/rodrigocfd/windigo) (MIT License).
- EME: [rfjakob/eme](https://github.com/rfjakob/eme) (MIT License).
- base32768: [Max-Sum/base32768](https://github.com/Max-Sum/base32768) (MIT
  License).
- `golang.org/x/crypto` (BSD-style license).
