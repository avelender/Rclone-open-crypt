# Security

Rclone Open Crypt is a local, read-only utility for rclone crypt encrypted
data. This document describes the security model and how to report issues.

## Security model

- All decryption happens locally. The application does not use the network,
  telemetry, or auto-updates.
- Source encrypted files are opened read-only and are never modified.
- Passwords are not stored in settings and are not written to logs.
- Extraction streams plaintext directly into the user-chosen destination
  folder. No temporary plaintext files are created outside that folder; an
  incomplete `.part` file is removed on cancel or error.
- The application refuses to extract into the encrypted source folder.
- Every encrypted block is authenticated with Poly1305. A wrong password or
  corrupted data produces an error instead of silent garbage.
- Decrypted names are sanitized for Windows (invalid characters, reserved
  names, trailing dots/spaces, case collisions, path traversal).
- `rclone.conf` stores passwords in an obscured form, which is not real
  encryption. Users should protect their `rclone.conf`.
- `rclone.conf` files protected by an rclone configuration password are not
  supported in version 1.

## Reporting a vulnerability

Please do not open a public issue with sensitive details. Use GitHub's private
vulnerability reporting / security advisory feature for this repository, or
contact the repository owner privately. Include:

- a description of the issue and its impact;
- steps to reproduce;
- the affected version or commit;
- any suggested fix, if you have one.

## Scope

Security-relevant areas include:

- rclone crypt compatibility (names, contents, key derivation);
- password and salt handling;
- path traversal and Windows filename sanitization;
- extraction destination checks;
- temporary files and cleanup;
- any accidental network access or data leakage.
