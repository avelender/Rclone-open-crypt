#!/usr/bin/env python3
"""Generate rclone crypt test fixtures using a real rclone binary.

The fixtures are small, deterministic test data encrypted with a test
password and salt. They are used by Go tests to verify compatibility with
rclone. The rclone binary is expected under .tools/rclone (not shipped).
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTDATA = ROOT / "testdata"
PLAIN = TESTDATA / "plain"
FIXTURES = TESTDATA / "fixtures"
CONFIGS = TESTDATA / "configs"

PASSWORD = "test-password-123"
SALT = "test-salt-456"


def find_rclone() -> Path:
    candidates = sorted(glob.glob(str(ROOT / ".tools" / "rclone" / "**" / "rclone.exe"), recursive=True))
    if not candidates:
        sys.exit("rclone.exe not found under .tools/rclone")
    return Path(candidates[-1])


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd))
    kwargs.setdefault("cwd", ROOT)
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kwargs)


def make_plain() -> None:
    if PLAIN.exists():
        shutil.rmtree(PLAIN)
    PLAIN.mkdir(parents=True)

    (PLAIN / "empty.txt").write_bytes(b"")
    (PLAIN / "one.txt").write_bytes(b"A")
    (PLAIN / "small.txt").write_bytes(b"Hello, rclone crypt!\n")
    (PLAIN / "boundary_65535.bin").write_bytes(bytes((i * 7 + 3) % 256 for i in range(65535)))
    (PLAIN / "boundary_65536.bin").write_bytes(bytes((i * 11 + 5) % 256 for i in range(65536)))
    (PLAIN / "boundary_65537.bin").write_bytes(bytes((i * 13 + 7) % 256 for i in range(65537)))
    (PLAIN / "big_1m.bin").write_bytes(bytes((i * 17 + 9) % 256 for i in range(1024 * 1024)))

    unicode_dir = PLAIN / "unicode"
    unicode_dir.mkdir()
    (unicode_dir / "Привет мир.txt").write_text("Привет, мир!\n", encoding="utf-8")
    (unicode_dir / "日本語.txt").write_text("こんにちは\n", encoding="utf-8")

    nested = PLAIN / "nested" / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "c.txt").write_text("nested file\n", encoding="utf-8")

    (PLAIN / "empty_dir").mkdir()


def obscure(rclone: Path, value: str) -> str:
    result = run([str(rclone), "obscure", value])
    return result.stdout.strip()


def write_config(path: Path, name: str, remote: Path, extra: dict[str, str], password: str, salt: str | None) -> None:
    remote_rel = remote.relative_to(ROOT).as_posix()
    lines = [
        f"[{name}]",
        "type = crypt",
        f"remote = {remote_rel}",
        f"password = {password}",
    ]
    if salt is not None:
        lines.append(f"password2 = {salt}")
    for key, value in extra.items():
        lines.append(f"{key} = {value}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    rclone = find_rclone()
    print("Using rclone:", rclone)

    make_plain()
    if FIXTURES.exists():
        shutil.rmtree(FIXTURES)
    if CONFIGS.exists():
        shutil.rmtree(CONFIGS)
    FIXTURES.mkdir(parents=True)
    CONFIGS.mkdir(parents=True)

    obscured_password = obscure(rclone, PASSWORD)
    obscured_salt = obscure(rclone, SALT)

    modes: dict[str, dict[str, str]] = {
        "standard_base32": {
            "filename_encryption": "standard",
            "directory_name_encryption": "true",
            "filename_encoding": "base32",
        },
        "standard_base64": {
            "filename_encryption": "standard",
            "directory_name_encryption": "true",
            "filename_encoding": "base64",
        },
        "standard_base32768": {
            "filename_encryption": "standard",
            "directory_name_encryption": "true",
            "filename_encoding": "base32768",
        },
        "obfuscate": {
            "filename_encryption": "obfuscate",
            "directory_name_encryption": "true",
        },
        "off": {
            "filename_encryption": "off",
            "suffix": ".bin",
        },
        "off_custom_suffix": {
            "filename_encryption": "off",
            "suffix": ".crypt",
        },
        "dirs_plain": {
            "filename_encryption": "standard",
            "directory_name_encryption": "false",
            "filename_encoding": "base32",
        },
        "no_data_encryption": {
            "filename_encryption": "standard",
            "directory_name_encryption": "true",
            "filename_encoding": "base32",
            "no_data_encryption": "true",
        },
    }

    for name, extra in modes.items():
        remote = FIXTURES / name
        remote.mkdir(parents=True)
        conf = CONFIGS / f"{name}.conf"
        write_config(conf, name, remote, extra, obscured_password, obscured_salt)
        run([str(rclone), "--config", str(conf), "copy", "--create-empty-src-dirs", str(PLAIN), f"{name}:"])

    # A fixture without password2 (rclone's built-in salt).
    remote = FIXTURES / "no_salt"
    remote.mkdir(parents=True)
    conf = CONFIGS / "no_salt.conf"
    write_config(
        conf,
        "no_salt",
        remote,
        {
            "filename_encryption": "standard",
            "directory_name_encryption": "true",
            "filename_encoding": "base32",
        },
        obscured_password,
        None,
    )
    run([str(rclone), "--config", str(conf), "copy", "--create-empty-src-dirs", str(PLAIN), "no_salt:"])

    # A config with a crypt remote and a non-crypt remote, for parser tests.
    parser_conf = CONFIGS / "parser.conf"
    parser_conf.write_text(
        "\n".join(
            [
                "; comment",
                "[not_crypt]",
                "type = local",
                "",
                "[mycrypt]",
                "type = crypt",
                f"remote = {remote.relative_to(ROOT).as_posix()}",
                f"password = {obscured_password}",
                f"password2 = {obscured_salt}",
                "filename_encryption = standard",
                "directory_name_encryption = true",
                "filename_encoding = base32",
                "suffix = .bin",
                "",
            ]
        ),
        encoding="utf-8",
    )

    print("Fixtures generated in", FIXTURES)


if __name__ == "__main__":
    main()
