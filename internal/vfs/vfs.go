// Package vfs provides read-only access to an rclone crypt tree and
// streaming extraction to a normal folder.
package vfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/avelender/Rclone-open-crypt/internal/crypt"
)

var (
	// ErrWrongPassword is returned when the password/salt cannot decrypt
	// any non-empty file or any file name.
	ErrWrongPassword = errors.New("wrong password or salt")
	// ErrNotRcloneCrypt is returned when the input does not look like an
	// rclone crypt folder or file.
	ErrNotRcloneCrypt = errors.New("not an rclone crypt folder or file")
)

// Entry is one item in a decrypted directory listing.
type Entry struct {
	Name          string
	EncryptedName string
	RelPath       string // decrypted relative path using '/'
	IsDir         bool
	Size          int64 // decrypted size for files
	ModTime       time.Time
	DecryptErr    error
}

// Root is an opened encrypted folder or a single encrypted file.
type Root struct {
	Path         string // absolute local path
	IsSingleFile bool
	Cipher       *crypt.Cipher
	Single       *Entry // set when IsSingleFile is true
}

// OpenRoot opens an encrypted folder or a single encrypted file.
func OpenRoot(p string, cipher *crypt.Cipher) (*Root, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return nil, err
	}
	abs = filepath.Clean(abs)
	info, err := os.Stat(longPath(abs))
	if err != nil {
		return nil, err
	}
	r := &Root{Path: abs, Cipher: cipher}
	if info.IsDir() {
		return r, nil
	}

	r.IsSingleFile = true
	base := filepath.Base(abs)
	dec, derr := cipher.DecryptFileName(base)
	name := dec
	if derr != nil {
		name = base
	}
	size, serr := cipher.DecryptedSize(info.Size())
	if serr != nil {
		size = 0
	}
	r.Single = &Entry{
		Name:          name,
		EncryptedName: base,
		RelPath:       name,
		IsDir:         false,
		Size:          size,
		ModTime:       info.ModTime(),
		DecryptErr:    derr,
	}
	return r, nil
}

// ListDir lists one decrypted directory. relDir is a decrypted relative path
// using '/' (empty for the root).
func ListDir(cipher *crypt.Cipher, rootPath, relDir string) ([]Entry, error) {
	encRelDir := cipher.EncryptDirName(relDir)
	dirPath := filepath.Join(rootPath, filepath.FromSlash(encRelDir))
	des, err := os.ReadDir(longPath(dirPath))
	if err != nil {
		return nil, err
	}

	entries := make([]Entry, 0, len(des))
	for _, de := range des {
		info, err := de.Info()
		if err != nil {
			continue
		}
		encName := de.Name()
		isDir := de.IsDir()
		var dec string
		var derr error
		if isDir {
			dec, derr = cipher.DecryptDirName(encName)
		} else {
			dec, derr = cipher.DecryptFileName(encName)
		}
		if derr != nil {
			dec = encName
		}
		size := int64(0)
		if !isDir {
			if s, err := cipher.DecryptedSize(info.Size()); err == nil {
				size = s
			}
		}
		entries = append(entries, Entry{
			Name:          dec,
			EncryptedName: encName,
			RelPath:       path.Join(relDir, dec),
			IsDir:         isDir,
			Size:          size,
			ModTime:       info.ModTime(),
			DecryptErr:    derr,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		li := strings.ToLower(entries[i].Name)
		lj := strings.ToLower(entries[j].Name)
		if li != lj {
			return li < lj
		}
		return entries[i].Name < entries[j].Name
	})
	return entries, nil
}

// ListDir lists one decrypted directory of this root.
func (r *Root) ListDir(relDir string) ([]Entry, error) {
	return ListDir(r.Cipher, r.Path, relDir)
}

// Validate checks that the password/salt can decrypt the root. It tries the
// first chunk of up to three non-empty files; if all files are empty it
// validates file names instead.
func (r *Root) Validate() error {
	if r.IsSingleFile {
		return r.validateSingleFile()
	}
	return r.validateFolder()
}

func (r *Root) validateSingleFile() error {
	if r.Cipher.NoDataEncryption() {
		if r.Single.DecryptErr != nil {
			return ErrWrongPassword
		}
		return nil
	}
	info, err := os.Stat(longPath(r.Path))
	if err != nil {
		return err
	}
	emptySize := r.Cipher.EncryptedSize(0)
	if info.Size() <= emptySize {
		if r.Single.DecryptErr != nil {
			return ErrWrongPassword
		}
		return nil
	}
	f, err := os.Open(longPath(r.Path))
	if err != nil {
		return err
	}
	rc, err := r.Cipher.DecryptData(f)
	if err != nil {
		_ = f.Close()
		return err
	}
	var b [1]byte
	_, rerr := rc.Read(b[:])
	_ = rc.Close()
	if rerr == nil || rerr == io.EOF {
		return nil
	}
	if errors.Is(rerr, crypt.ErrorEncryptedBadBlock) {
		return ErrWrongPassword
	}
	return rerr
}

func (r *Root) validateFolder() error {
	if r.Cipher.NoDataEncryption() {
		return r.validateNames()
	}

	emptySize := r.Cipher.EncryptedSize(0)
	attempts := 0
	checked := 0
	badBlocks := 0
	var firstErr error
	var openErr error
	valid := false

	err := filepath.WalkDir(longPath(r.Path), func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() <= emptySize {
			return nil
		}
		attempts++
		f, err := os.Open(p)
		if err != nil {
			if openErr == nil {
				openErr = err
			}
			return nil
		}
		checked++
		rc, derr := r.Cipher.DecryptData(f)
		if derr != nil {
			_ = f.Close()
			if firstErr == nil {
				firstErr = derr
			}
			return nil
		}
		var b [1]byte
		_, rerr := rc.Read(b[:])
		_ = rc.Close()
		if rerr == nil || rerr == io.EOF {
			valid = true
			return fs.SkipAll
		}
		if errors.Is(rerr, crypt.ErrorEncryptedBadBlock) {
			badBlocks++
		} else if firstErr == nil {
			firstErr = rerr
		}
		if attempts >= 3 {
			return fs.SkipAll
		}
		return nil
	})
	if err != nil {
		return err
	}
	if valid {
		return nil
	}
	if attempts == 0 {
		return r.validateNames()
	}
	if checked == 0 {
		if err := r.validateNames(); err != nil {
			return err
		}
		if openErr != nil {
			return openErr
		}
		return nil
	}
	if badBlocks > 0 && badBlocks == checked {
		return ErrWrongPassword
	}
	if firstErr != nil {
		return firstErr
	}
	return nil
}

func (r *Root) validateNames() error {
	entries, err := r.ListDir("")
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	allFailed := true
	for _, e := range entries {
		if e.DecryptErr == nil {
			allFailed = false
			break
		}
	}
	if allFailed {
		return ErrWrongPassword
	}
	return nil
}

// FindEncryptedPath maps a decrypted relative path to its encrypted local
// path under rootPath.
func FindEncryptedPath(cipher *crypt.Cipher, rootPath, relPath string, isDir bool) (string, error) {
	var enc string
	if isDir {
		enc = cipher.EncryptDirName(relPath)
	} else {
		enc = cipher.EncryptFileName(relPath)
	}
	return filepath.Join(rootPath, filepath.FromSlash(enc)), nil
}

// longPath adds the Windows \\?\ prefix so that paths longer than 260
// characters work. On other platforms it returns p unchanged.
func longPath(p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	abs = filepath.Clean(abs)
	if strings.HasPrefix(abs, `\\?\`) {
		return abs
	}
	if strings.HasPrefix(abs, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(abs, `\\`)
	}
	return `\\?\` + abs
}
