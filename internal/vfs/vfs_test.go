package vfs

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/avelender/Rclone-open-crypt/internal/crypt"
)

func testdataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata")
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("testdata directory not found: %v", err)
	}
	return dir
}

func loadCipher(t *testing.T, mode string) *crypt.Cipher {
	t.Helper()
	conf := filepath.Join(testdataDir(t), "configs", mode+".conf")
	remotes, err := crypt.LoadRcloneConf(conf)
	if err != nil {
		t.Fatalf("LoadRcloneConf(%s): %v", conf, err)
	}
	if len(remotes) != 1 {
		t.Fatalf("expected 1 crypt remote in %s, got %d", conf, len(remotes))
	}
	c, err := crypt.NewCipher(remotes[0].Options)
	if err != nil {
		t.Fatalf("NewCipher(%s): %v", mode, err)
	}
	return c
}

func fixtureRoot(t *testing.T, mode string) string {
	t.Helper()
	return filepath.Join(testdataDir(t), "fixtures", mode)
}

func plainRoot(t *testing.T) string {
	t.Helper()
	return filepath.Join(testdataDir(t), "plain")
}

func findEncryptedFile(t *testing.T, c *crypt.Cipher, root, want string) string {
	t.Helper()
	var found string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		dec, err := c.DecryptFileName(filepath.ToSlash(rel))
		if err == nil && dec == want {
			found = p
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if found == "" {
		t.Fatalf("encrypted file for %q not found", want)
	}
	return found
}

func TestListDir(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.ListDir("")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Entry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	for _, name := range []string{"empty.txt", "one.txt", "small.txt", "big_1m.bin", "unicode", "nested"} {
		if _, ok := byName[name]; !ok {
			t.Errorf("missing root entry %q", name)
		}
	}
	if e := byName["small.txt"]; e.IsDir || e.Size != int64(len("Hello, rclone crypt!\n")) {
		t.Errorf("small.txt entry = %+v", e)
	}
	if e := byName["unicode"]; !e.IsDir {
		t.Errorf("unicode should be a directory")
	}
	if e := byName["empty.txt"]; e.Size != 0 {
		t.Errorf("empty.txt size = %d, want 0", e.Size)
	}

	unicodeEntries, err := root.ListDir("unicode")
	if err != nil {
		t.Fatal(err)
	}
	if len(unicodeEntries) != 2 {
		t.Fatalf("unicode entries = %d, want 2", len(unicodeEntries))
	}
	names := []string{unicodeEntries[0].Name, unicodeEntries[1].Name}
	if !(contains(names, "Привет мир.txt") && contains(names, "日本語.txt")) {
		t.Errorf("unexpected unicode entries: %v", names)
	}

}

func TestEmptyDirectory(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	rootDir := t.TempDir()
	encName := c.EncryptDirName("empty_dir")
	if err := os.MkdirAll(filepath.Join(rootDir, encName), 0o755); err != nil {
		t.Fatal(err)
	}

	root, err := OpenRoot(rootDir, c)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.ListDir("")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !entries[0].IsDir || entries[0].Name != "empty_dir" {
		t.Fatalf("unexpected entries: %+v", entries)
	}

	dest := t.TempDir()
	result, err := Extract(context.Background(), root, []ExtractItem{{RelPath: "empty_dir", IsDir: true}}, dest, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("extract errors: %v", result.Errors)
	}
	info, err := os.Stat(filepath.Join(dest, "empty_dir"))
	if err != nil || !info.IsDir() {
		t.Fatalf("empty_dir was not created: %v", err)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestValidate(t *testing.T) {
	t.Run("correct password", func(t *testing.T) {
		c := loadCipher(t, "standard_base32")
		root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		conf := filepath.Join(testdataDir(t), "configs", "standard_base32.conf")
		remotes, err := crypt.LoadRcloneConf(conf)
		if err != nil {
			t.Fatal(err)
		}
		opts := remotes[0].Options
		opts.Password = "wrong-password"
		c, err := crypt.NewCipher(opts)
		if err != nil {
			t.Fatal(err)
		}
		root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("expected ErrWrongPassword, got %v", err)
		}
	})

	t.Run("wrong salt", func(t *testing.T) {
		conf := filepath.Join(testdataDir(t), "configs", "standard_base32.conf")
		remotes, err := crypt.LoadRcloneConf(conf)
		if err != nil {
			t.Fatal(err)
		}
		opts := remotes[0].Options
		opts.Salt = "wrong-salt"
		c, err := crypt.NewCipher(opts)
		if err != nil {
			t.Fatal(err)
		}
		root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("expected ErrWrongPassword, got %v", err)
		}
	})

	t.Run("no salt", func(t *testing.T) {
		c := loadCipher(t, "no_salt")
		root, err := OpenRoot(fixtureRoot(t, "no_salt"), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("no data encryption", func(t *testing.T) {
		c := loadCipher(t, "no_data_encryption")
		root, err := OpenRoot(fixtureRoot(t, "no_data_encryption"), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("single file", func(t *testing.T) {
		c := loadCipher(t, "off")
		root, err := OpenRoot(filepath.Join(fixtureRoot(t, "off"), "small.txt.bin"), c)
		if err != nil {
			t.Fatal(err)
		}
		if !root.IsSingleFile {
			t.Fatal("expected single file root")
		}
		if err := root.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})

	t.Run("single file wrong password", func(t *testing.T) {
		conf := filepath.Join(testdataDir(t), "configs", "off.conf")
		remotes, err := crypt.LoadRcloneConf(conf)
		if err != nil {
			t.Fatal(err)
		}
		opts := remotes[0].Options
		opts.Password = "wrong-password"
		c, err := crypt.NewCipher(opts)
		if err != nil {
			t.Fatal(err)
		}
		root, err := OpenRoot(filepath.Join(fixtureRoot(t, "off"), "small.txt.bin"), c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); !errors.Is(err, ErrWrongPassword) {
			t.Fatalf("expected ErrWrongPassword, got %v", err)
		}
	})

	t.Run("empty files only", func(t *testing.T) {
		c := loadCipher(t, "standard_base32")
		encEmpty := findEncryptedFile(t, c, fixtureRoot(t, "standard_base32"), "empty.txt")
		dir := t.TempDir()
		data, err := os.ReadFile(encEmpty)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(encEmpty)), data, 0o600); err != nil {
			t.Fatal(err)
		}
		root, err := OpenRoot(dir, c)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.Validate(); err != nil {
			t.Fatalf("Validate empty-only folder: %v", err)
		}
	})
}

func TestExtractAll(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.ListDir("")
	if err != nil {
		t.Fatal(err)
	}
	items := make([]ExtractItem, 0, len(entries))
	for _, e := range entries {
		items = append(items, ExtractItem{RelPath: e.RelPath, IsDir: e.IsDir, DecryptErr: e.DecryptErr})
	}

	dest := t.TempDir()
	result, err := Extract(context.Background(), root, items, dest, ExtractOptions{
		Overwrite: func(string) OverwriteAction { return OverwriteReplace },
	})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("extract errors: %v", result.Errors)
	}

	plain := plainRoot(t)
	err = filepath.WalkDir(plain, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(plain, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if !d.IsDir() && d.Name() == ".gitkeep" {
			return nil
		}
		destPath := filepath.Join(dest, rel)
		if d.IsDir() {
			info, err := os.Stat(destPath)
			if err != nil {
				t.Errorf("missing extracted dir %q: %v", rel, err)
			} else if !info.IsDir() {
				t.Errorf("%q is not a dir", rel)
			}
			return nil
		}
		want, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		got, err := os.ReadFile(destPath)
		if err != nil {
			t.Errorf("missing extracted file %q: %v", rel, err)
			return nil
		}
		if !bytes.Equal(got, want) {
			t.Errorf("content mismatch for %q", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// No .part files should remain.
	_ = filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".part") {
			t.Errorf("leftover part file: %s", p)
		}
		return nil
	})
}

func TestExtractSelected(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
	if err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	result, err := Extract(context.Background(), root, []ExtractItem{
		{RelPath: "small.txt"},
		{RelPath: "unicode", IsDir: true},
	}, dest, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("extract errors: %v", result.Errors)
	}
	got, err := os.ReadFile(filepath.Join(dest, "small.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "Hello, rclone crypt!\n" {
		t.Fatalf("small.txt = %q", got)
	}
	got, err = os.ReadFile(filepath.Join(dest, "unicode", "Привет мир.txt"))
	if err != nil {
		t.Fatal(err)
	}
	wantUnicode, err := os.ReadFile(filepath.Join(plainRoot(t), "unicode", "Привет мир.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantUnicode) {
		t.Fatalf("unicode file = %q, want %q", got, wantUnicode)
	}
	if _, err := os.Stat(filepath.Join(dest, "one.txt")); !os.IsNotExist(err) {
		t.Fatalf("one.txt should not have been extracted")
	}
}

func TestExtractSingleFile(t *testing.T) {
	t.Run("off mode", func(t *testing.T) {
		c := loadCipher(t, "off")
		root, err := OpenRoot(filepath.Join(fixtureRoot(t, "off"), "small.txt.bin"), c)
		if err != nil {
			t.Fatal(err)
		}
		dest := t.TempDir()
		result, err := Extract(context.Background(), root, []ExtractItem{{RelPath: root.Single.RelPath}}, dest, ExtractOptions{})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if len(result.Errors) != 0 {
			t.Fatalf("extract errors: %v", result.Errors)
		}
		got, err := os.ReadFile(filepath.Join(dest, "small.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "Hello, rclone crypt!\n" {
			t.Fatalf("content = %q", got)
		}
	})

	t.Run("standard mode", func(t *testing.T) {
		c := loadCipher(t, "standard_base32")
		encPath := findEncryptedFile(t, c, fixtureRoot(t, "standard_base32"), "small.txt")
		root, err := OpenRoot(encPath, c)
		if err != nil {
			t.Fatal(err)
		}
		if root.Single.Name != "small.txt" {
			t.Fatalf("single name = %q, want small.txt", root.Single.Name)
		}
		dest := t.TempDir()
		result, err := Extract(context.Background(), root, []ExtractItem{{RelPath: root.Single.RelPath}}, dest, ExtractOptions{})
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if len(result.Errors) != 0 {
			t.Fatalf("extract errors: %v", result.Errors)
		}
		got, err := os.ReadFile(filepath.Join(dest, "small.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "Hello, rclone crypt!\n" {
			t.Fatalf("content = %q", got)
		}
	})
}

func TestOverwritePolicies(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
	if err != nil {
		t.Fatal(err)
	}
	items := []ExtractItem{{RelPath: "small.txt"}}
	dest := t.TempDir()
	if _, err := Extract(context.Background(), root, items, dest, ExtractOptions{}); err != nil {
		t.Fatal(err)
	}
	destFile := filepath.Join(dest, "small.txt")
	if err := os.WriteFile(destFile, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Skip keeps the changed file.
	if _, err := Extract(context.Background(), root, items, dest, ExtractOptions{
		Overwrite: func(string) OverwriteAction { return OverwriteSkip },
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(destFile); string(got) != "changed" {
		t.Fatalf("skip changed file: %q", got)
	}

	// Replace restores the original content.
	if _, err := Extract(context.Background(), root, items, dest, ExtractOptions{
		Overwrite: func(string) OverwriteAction { return OverwriteReplace },
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(destFile); string(got) != "Hello, rclone crypt!\n" {
		t.Fatalf("replace content: %q", got)
	}

	// Rename creates "small (2).txt".
	if _, err := Extract(context.Background(), root, items, dest, ExtractOptions{
		Overwrite: func(string) OverwriteAction { return OverwriteRename },
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "small (2).txt")); err != nil || string(got) != "Hello, rclone crypt!\n" {
		t.Fatalf("rename content: %q, %v", got, err)
	}
}

func TestExtractCancel(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	root, err := OpenRoot(fixtureRoot(t, "standard_base32"), c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dest := t.TempDir()
	_, err = Extract(ctx, root, []ExtractItem{{RelPath: "big_1m.bin"}}, dest, ExtractOptions{
		OnProgress: func(p Progress) {
			if p.CurrentBytes > 0 {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	_ = filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".part") {
			t.Errorf("leftover part file after cancel: %s", p)
		}
		return nil
	})
}

func TestExtractUndecryptableName(t *testing.T) {
	c := loadCipher(t, "standard_base32")
	encSmall := findEncryptedFile(t, c, fixtureRoot(t, "standard_base32"), "small.txt")
	data, err := os.ReadFile(encSmall)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "garbage-name"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(dir, c)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := root.ListDir("")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].DecryptErr == nil {
		t.Fatalf("expected one entry with decrypt error, got %+v", entries)
	}
	dest := t.TempDir()
	result, err := Extract(context.Background(), root, []ExtractItem{{
		RelPath:    entries[0].RelPath,
		DecryptErr: entries[0].DecryptErr,
	}}, dest, ExtractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 1 {
		t.Fatalf("expected 1 extract error, got %v", result.Errors)
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"normal.txt":     "normal.txt",
		"a:b*c?.txt":     "a_b_c_.txt",
		"trailing. ":     "trailing",
		"..":             "_",
		".":              "_",
		"":               "_",
		"CON":            "_CON",
		"con.txt":        "_con.txt",
		"COM1":           "_COM1",
		"LPT9.log":       "_LPT9.log",
		"COM0":           "COM0",
		"bad\x00name":    "bad_name",
		"  spaces  ":     "  spaces",
		"a/b":            "a_b",
		"a\\b":           "a_b",
		"Привет мир.txt": "Привет мир.txt",
		"日本語.txt":        "日本語.txt",
	}
	for in, want := range cases {
		if got := sanitizeSegment(in); got != want {
			t.Errorf("sanitizeSegment(%q) = %q, want %q", in, got, want)
		}
	}

	if got := sanitizeRelPath("../../evil"); got != "evil" {
		t.Errorf("sanitizeRelPath traversal = %q, want evil", got)
	}
	if got := sanitizeRelPath("a/../../b"); got != "a/b" {
		t.Errorf("sanitizeRelPath mixed traversal = %q, want a/b", got)
	}
	if got := sanitizeRelPath("a\\b\\c.txt"); got != "a/b/c.txt" {
		t.Errorf("sanitizeRelPath backslashes = %q", got)
	}
}

func TestAddSuffix(t *testing.T) {
	if got := addSuffix("dir/file.txt", false, 2); got != "dir/file (2).txt" {
		t.Errorf("file suffix = %q", got)
	}
	if got := addSuffix("dir/file", false, 2); got != "dir/file (2)" {
		t.Errorf("no-ext suffix = %q", got)
	}
	if got := addSuffix("dir/sub", true, 2); got != "dir/sub (2)" {
		t.Errorf("dir suffix = %q", got)
	}
	if got := addSuffix(".hidden", false, 2); got != ".hidden (2)" {
		t.Errorf("hidden suffix = %q", got)
	}
}

func TestReserveRel(t *testing.T) {
	dest := t.TempDir()
	used := map[string]bool{}
	if got := reserveRel("a.txt", false, used, dest, ""); got != "a.txt" {
		t.Fatalf("first = %q", got)
	}
	if got := reserveRel("a.txt", false, used, dest, ""); got != "a (2).txt" {
		t.Fatalf("second = %q", got)
	}
	if got := reserveRel("A.TXT", false, used, dest, ""); got != "A (3).TXT" {
		t.Fatalf("case-insensitive third = %q", got)
	}
}

func TestReserveRelAvoidsForbidden(t *testing.T) {
	dest := t.TempDir()
	forbidden := filepath.Join(dest, "sub")
	used := map[string]bool{}
	if got := reserveRel("sub", true, used, dest, forbidden); got != "sub (2)" {
		t.Fatalf("got %q, want sub (2)", got)
	}
}

func TestExtractSingleFileDoesNotOverwriteSource(t *testing.T) {
	conf := filepath.Join(testdataDir(t), "configs", "off.conf")
	remotes, err := crypt.LoadRcloneConf(conf)
	if err != nil {
		t.Fatal(err)
	}
	opts := remotes[0].Options
	opts.Suffix = "none"
	c, err := crypt.NewCipher(opts)
	if err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "small.txt.bin")
	data, err := os.ReadFile(filepath.Join(fixtureRoot(t, "off"), "small.txt.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenRoot(srcPath, c)
	if err != nil {
		t.Fatal(err)
	}
	if root.Single.Name != "small.txt.bin" {
		t.Fatalf("single name = %q, want small.txt.bin", root.Single.Name)
	}
	result, err := Extract(context.Background(), root, []ExtractItem{{RelPath: root.Single.RelPath}}, srcDir, ExtractOptions{})
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("extract errors: %v", result.Errors)
	}
	after, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, data) {
		t.Fatalf("encrypted source file was modified")
	}
	extracted, err := os.ReadFile(filepath.Join(srcDir, "small.txt (2).bin"))
	if err != nil {
		t.Fatalf("expected renamed extracted file: %v", err)
	}
	if string(extracted) != "Hello, rclone crypt!\n" {
		t.Fatalf("extracted content = %q", extracted)
	}
}
