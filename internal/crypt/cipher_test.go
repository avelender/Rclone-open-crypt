package crypt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testPassword = "test-password-123"
	testSalt     = "test-salt-456"
)

var fixtureModes = []string{
	"standard_base32",
	"standard_base64",
	"standard_base32768",
	"obfuscate",
	"off",
	"off_custom_suffix",
	"dirs_plain",
	"no_data_encryption",
	"no_salt",
}

func testdataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("testdata directory not found: %v", err)
	}
	return dir
}

func loadModeOptions(t *testing.T, mode string) Options {
	t.Helper()
	conf := filepath.Join(testdataDir(t), "configs", mode+".conf")
	remotes, err := LoadRcloneConf(conf)
	if err != nil {
		t.Fatalf("LoadRcloneConf(%s): %v", conf, err)
	}
	if len(remotes) != 1 {
		t.Fatalf("expected 1 crypt remote in %s, got %d", conf, len(remotes))
	}
	return remotes[0].Options
}

func newTestCipher(t *testing.T, mode string) *Cipher {
	t.Helper()
	c, err := NewCipher(loadModeOptions(t, mode))
	if err != nil {
		t.Fatalf("NewCipher(%s): %v", mode, err)
	}
	return c
}

func walkTree(root string) (files map[string]string, dirs map[string]bool, err error) {
	files = map[string]string{}
	dirs = map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !d.IsDir() && d.Name() == ".gitkeep" {
			return nil
		}
		if d.IsDir() {
			dirs[rel] = true
		} else {
			files[rel] = path
		}
		return nil
	})
	return files, dirs, err
}

func decryptTree(t *testing.T, c *Cipher, root string) (files map[string]string, dirs map[string]bool) {
	t.Helper()
	files = map[string]string{}
	dirs = map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !d.IsDir() && d.Name() == ".gitkeep" {
			return nil
		}
		if d.IsDir() {
			dec, err := c.DecryptDirName(rel)
			if err != nil {
				return fmt.Errorf("decrypt dir %q: %w", rel, err)
			}
			dirs[dec] = true
		} else {
			dec, err := c.DecryptFileName(rel)
			if err != nil {
				return fmt.Errorf("decrypt file %q: %w", rel, err)
			}
			files[dec] = path
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk encrypted tree %s: %v", root, err)
	}
	return files, dirs
}

func decryptFileBytes(c *Cipher, path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rc, err := c.DecryptData(f)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func TestObscureReveal(t *testing.T) {
	for _, value := range []string{"", "hello", testPassword, testSalt, "пароль с пробелами"} {
		obscured, err := Obscure(value)
		if err != nil {
			t.Fatalf("Obscure(%q): %v", value, err)
		}
		revealed, err := Reveal(obscured)
		if err != nil {
			t.Fatalf("Reveal(%q): %v", obscured, err)
		}
		if revealed != value {
			t.Fatalf("round trip mismatch: got %q, want %q", revealed, value)
		}
	}
}

func TestParseRcloneConf(t *testing.T) {
	conf := filepath.Join(testdataDir(t), "configs", "parser.conf")
	remotes, err := LoadRcloneConf(conf)
	if err != nil {
		t.Fatalf("LoadRcloneConf: %v", err)
	}
	if len(remotes) != 1 {
		t.Fatalf("expected 1 crypt remote, got %d", len(remotes))
	}
	r := remotes[0]
	if r.Name != "mycrypt" {
		t.Fatalf("remote name = %q, want mycrypt", r.Name)
	}
	if r.Options.Password != testPassword {
		t.Fatalf("password = %q, want %q", r.Options.Password, testPassword)
	}
	if r.Options.Salt != testSalt {
		t.Fatalf("salt = %q, want %q", r.Options.Salt, testSalt)
	}
	if r.Options.FilenameEncryption != "standard" {
		t.Fatalf("filename encryption = %q", r.Options.FilenameEncryption)
	}
	if !r.Options.DirectoryNameEncryption {
		t.Fatalf("directory name encryption should be true")
	}
	if r.Options.FilenameEncoding != "base32" {
		t.Fatalf("filename encoding = %q", r.Options.FilenameEncoding)
	}
	if r.Options.Suffix != ".bin" {
		t.Fatalf("suffix = %q", r.Options.Suffix)
	}
	if r.Options.NoDataEncryption {
		t.Fatalf("no data encryption should be false")
	}
}

func TestParseEncryptedConfig(t *testing.T) {
	_, err := ParseRcloneConf([]byte("[x]\ntype = crypt\npassword = *** ENCRYPTED ***\n"))
	if !errors.Is(err, ErrConfigEncrypted) {
		t.Fatalf("expected ErrConfigEncrypted, got %v", err)
	}
}

func TestDecryptFixtures(t *testing.T) {
	plainFiles, plainDirs, err := walkTree(filepath.Join(testdataDir(t), "plain"))
	if err != nil {
		t.Fatalf("walk plain: %v", err)
	}

	for _, mode := range fixtureModes {
		t.Run(mode, func(t *testing.T) {
			c := newTestCipher(t, mode)
			encRoot := filepath.Join(testdataDir(t), "fixtures", mode)
			decFiles, decDirs := decryptTree(t, c, encRoot)

			if len(decFiles) != len(plainFiles) {
				t.Fatalf("file count mismatch: got %d, want %d", len(decFiles), len(plainFiles))
			}
			if len(decDirs) != len(plainDirs) {
				t.Fatalf("dir count mismatch: got %d, want %d", len(decDirs), len(plainDirs))
			}
			for dir := range plainDirs {
				if !decDirs[dir] {
					t.Errorf("missing decrypted dir %q", dir)
				}
			}
			for rel, plainPath := range plainFiles {
				encPath, ok := decFiles[rel]
				if !ok {
					t.Errorf("missing decrypted file %q", rel)
					continue
				}
				want, err := os.ReadFile(plainPath)
				if err != nil {
					t.Fatalf("read plain %s: %v", plainPath, err)
				}
				got, err := decryptFileBytes(c, encPath)
				if err != nil {
					t.Errorf("decrypt %q (%s): %v", rel, encPath, err)
					continue
				}
				if !bytes.Equal(got, want) {
					t.Errorf("content mismatch for %q: got %d bytes, want %d bytes", rel, len(got), len(want))
				}

				info, err := os.Stat(encPath)
				if err != nil {
					t.Fatalf("stat %s: %v", encPath, err)
				}
				decSize, err := c.DecryptedSize(info.Size())
				if err != nil {
					t.Errorf("DecryptedSize(%d) for %q: %v", info.Size(), rel, err)
				} else if decSize != int64(len(want)) {
					t.Errorf("DecryptedSize for %q = %d, want %d", rel, decSize, len(want))
				}
				if encSize := c.EncryptedSize(int64(len(want))); encSize != info.Size() {
					t.Errorf("EncryptedSize for %q = %d, actual %d", rel, encSize, info.Size())
				}
			}
		})
	}
}

func findEncryptedFile(t *testing.T, c *Cipher, root, wantDecrypted string) string {
	t.Helper()
	files, _ := decryptTree(t, c, root)
	path, ok := files[wantDecrypted]
	if !ok {
		t.Fatalf("encrypted file for %q not found", wantDecrypted)
	}
	return path
}

func TestWrongPassword(t *testing.T) {
	opts := loadModeOptions(t, "standard_base32")
	correct, err := NewCipher(opts)
	if err != nil {
		t.Fatal(err)
	}
	encPath := findEncryptedFile(t, correct, filepath.Join(testdataDir(t), "fixtures", "standard_base32"), "small.txt")

	opts.Password = "wrong-password"
	wrong, err := NewCipher(opts)
	if err != nil {
		t.Fatal(err)
	}
	_, err = decryptFileBytes(wrong, encPath)
	if !errors.Is(err, ErrorEncryptedBadBlock) {
		t.Fatalf("expected ErrorEncryptedBadBlock, got %v", err)
	}
}

func TestCorruptedFiles(t *testing.T) {
	c := newTestCipher(t, "standard_base32")
	encPath := findEncryptedFile(t, c, filepath.Join(testdataDir(t), "fixtures", "standard_base32"), "small.txt")
	valid, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid) < fileHeaderSize+blockHeaderSize+1 {
		t.Fatalf("fixture too short: %d", len(valid))
	}

	writeTemp := func(data []byte) string {
		path := filepath.Join(t.TempDir(), "file.bin")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("bad magic", func(t *testing.T) {
		data := append([]byte(nil), valid...)
		data[0] = 'X'
		_, err := decryptFileBytes(c, writeTemp(data))
		if !errors.Is(err, ErrorEncryptedBadMagic) {
			t.Fatalf("expected ErrorEncryptedBadMagic, got %v", err)
		}
	})

	t.Run("too short", func(t *testing.T) {
		_, err := decryptFileBytes(c, writeTemp(valid[:10]))
		if !errors.Is(err, ErrorEncryptedFileTooShort) {
			t.Fatalf("expected ErrorEncryptedFileTooShort, got %v", err)
		}
	})

	t.Run("truncated block header", func(t *testing.T) {
		_, err := decryptFileBytes(c, writeTemp(valid[:fileHeaderSize+5]))
		if !errors.Is(err, ErrorEncryptedFileBadHeader) {
			t.Fatalf("expected ErrorEncryptedFileBadHeader, got %v", err)
		}
	})

	t.Run("bad block", func(t *testing.T) {
		data := append([]byte(nil), valid...)
		data[fileHeaderSize+blockHeaderSize+3] ^= 0xFF
		_, err := decryptFileBytes(c, writeTemp(data))
		if !errors.Is(err, ErrorEncryptedBadBlock) {
			t.Fatalf("expected ErrorEncryptedBadBlock, got %v", err)
		}
	})
}

func TestNameRoundTrip(t *testing.T) {
	names := []string{
		"small.txt",
		"nested/a/b/c.txt",
		"unicode/Привет мир.txt",
		"unicode/日本語.txt",
		"file with spaces.txt",
		"file-v2024-01-02-150405-123.txt",
	}
	dirs := []string{
		"unicode",
		"nested/a/b",
		"empty_dir",
	}

	for _, mode := range fixtureModes {
		t.Run(mode, func(t *testing.T) {
			c := newTestCipher(t, mode)
			for _, name := range names {
				enc := c.EncryptFileName(name)
				dec, err := c.DecryptFileName(enc)
				if err != nil {
					t.Errorf("DecryptFileName(%q) for %q: %v", enc, name, err)
					continue
				}
				if dec != name {
					t.Errorf("file name round trip: got %q, want %q", dec, name)
				}
			}
			for _, dir := range dirs {
				enc := c.EncryptDirName(dir)
				dec, err := c.DecryptDirName(enc)
				if err != nil {
					t.Errorf("DecryptDirName(%q) for %q: %v", enc, dir, err)
					continue
				}
				if dec != dir {
					t.Errorf("dir name round trip: got %q, want %q", dec, dir)
				}
			}
		})
	}
}

func TestDecryptedSize(t *testing.T) {
	c := newTestCipher(t, "standard_base32")
	sizes := []int64{0, 1, 2, 65535, 65536, 65537, 1 << 20, (1 << 20) + 123}
	for _, size := range sizes {
		enc := c.EncryptedSize(size)
		dec, err := c.DecryptedSize(enc)
		if err != nil {
			t.Errorf("DecryptedSize(%d) for size %d: %v", enc, size, err)
			continue
		}
		if dec != size {
			t.Errorf("size round trip: got %d, want %d", dec, size)
		}
	}
	if _, err := c.DecryptedSize(0); !errors.Is(err, ErrorEncryptedFileTooShort) {
		t.Errorf("DecryptedSize(0): expected ErrorEncryptedFileTooShort, got %v", err)
	}
	if _, err := c.DecryptedSize(int64(fileHeaderSize)); err != nil {
		t.Errorf("DecryptedSize(header) for empty file: %v", err)
	}
	if _, err := c.DecryptedSize(int64(fileHeaderSize + blockHeaderSize)); !errors.Is(err, ErrorEncryptedFileBadHeader) {
		t.Errorf("DecryptedSize(header+tag): expected ErrorEncryptedFileBadHeader, got %v", err)
	}
}

func TestNoDataEncryptionSizes(t *testing.T) {
	opts := DefaultOptions()
	opts.Password = testPassword
	opts.Salt = testSalt
	opts.NoDataEncryption = true
	c, err := NewCipher(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{0, 1, 12345} {
		if got := c.EncryptedSize(size); got != size {
			t.Errorf("EncryptedSize(%d) = %d", size, got)
		}
		if got, err := c.DecryptedSize(size); err != nil || got != size {
			t.Errorf("DecryptedSize(%d) = %d, %v", size, got, err)
		}
	}
}

func TestVersionSuffixPreserved(t *testing.T) {
	c := newTestCipher(t, "standard_base32")
	name := "file-v2024-01-02-150405-123.txt"
	enc := c.EncryptFileName(name)
	if !strings.HasSuffix(enc, "-v2024-01-02-150405-123") {
		t.Fatalf("version suffix was not preserved in plain text: %q", enc)
	}
	dec, err := c.DecryptFileName(enc)
	if err != nil {
		t.Fatal(err)
	}
	if dec != name {
		t.Fatalf("got %q, want %q", dec, name)
	}
}
