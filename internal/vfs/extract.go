package vfs

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// OverwriteAction is the decision made when a destination file already exists.
type OverwriteAction int

const (
	OverwriteSkip OverwriteAction = iota
	OverwriteReplace
	OverwriteRename
)

// Progress describes extraction progress.
type Progress struct {
	FilesDone    int
	FilesTotal   int
	BytesDone    int64
	BytesTotal   int64
	CurrentFile  string
	CurrentBytes int64
	CurrentTotal int64
}

// ExtractOptions controls extraction behavior.
type ExtractOptions struct {
	// Overwrite is called when a destination file already exists. If nil,
	// existing files are skipped.
	Overwrite func(destPath string) OverwriteAction
	// OnProgress is called periodically while extracting.
	OnProgress func(Progress)
}

// ExtractError is a per-item extraction failure.
type ExtractError struct {
	RelPath string
	Err     error
}

// ExtractResult summarizes an extraction.
type ExtractResult struct {
	FilesExtracted int
	DirsCreated    int
	BytesExtracted int64
	Errors         []ExtractError
}

// ExtractItem is a selected file or directory to extract.
type ExtractItem struct {
	RelPath    string
	IsDir      bool
	DecryptErr error
}

type fileTask struct {
	RelPath       string
	DestRel       string
	EncryptedPath string
	Size          int64
	ModTime       time.Time
}

type dirTask struct {
	DestRel string
}

// Extract decrypts the selected items into destDir. It streams file contents
// and never writes plaintext outside destDir.
func Extract(ctx context.Context, root *Root, items []ExtractItem, destDir string, opts ExtractOptions) (ExtractResult, error) {
	var result ExtractResult

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return result, err
	}
	absDest = filepath.Clean(absDest)
	if !root.IsSingleFile && isPathInsideOrEqual(root.Path, absDest) {
		return result, fmt.Errorf("destination folder is inside the encrypted source folder")
	}
	if err := os.MkdirAll(longPath(absDest), 0o755); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}

	used := map[string]bool{}

	if root.IsSingleFile {
		destRel := reserveRel(sanitizeSegment(root.Single.Name), false, used, absDest, root.Path)
		task := fileTask{
			RelPath:       root.Single.Name,
			DestRel:       destRel,
			EncryptedPath: root.Path,
			Size:          root.Single.Size,
			ModTime:       root.Single.ModTime,
		}
		if err := extractFiles(ctx, root, []fileTask{task}, absDest, used, opts, &result); err != nil {
			return result, err
		}
		return result, nil
	}

	var files []fileTask
	var dirs []dirTask
	seenSource := map[string]bool{}

	addError := func(rel string, err error) {
		result.Errors = append(result.Errors, ExtractError{RelPath: rel, Err: err})
	}

	var collectDir func(decRel, destParent string)
	collectDir = func(decRel, destParent string) {
		entries, err := ListDir(root.Cipher, root.Path, decRel)
		if err != nil {
			addError(decRel, err)
			return
		}
		for _, entry := range entries {
			if entry.DecryptErr != nil {
				addError(entry.RelPath, entry.DecryptErr)
				continue
			}
			if seenSource[entry.RelPath] {
				continue
			}
			seenSource[entry.RelPath] = true

			destName := sanitizeSegment(entry.Name)
			destRel := path.Join(destParent, destName)
			if entry.IsDir {
				destRel = reserveRel(destRel, true, used, absDest, root.Path)
				dirs = append(dirs, dirTask{DestRel: destRel})
				collectDir(entry.RelPath, destRel)
				continue
			}

			destRel = reserveRel(destRel, false, used, absDest, root.Path)
			encPath, err := FindEncryptedPath(root.Cipher, root.Path, entry.RelPath, false)
			if err != nil {
				addError(entry.RelPath, err)
				continue
			}
			info, err := os.Stat(longPath(encPath))
			if err != nil {
				addError(entry.RelPath, err)
				continue
			}
			size, err := root.Cipher.DecryptedSize(info.Size())
			if err != nil {
				addError(entry.RelPath, err)
				continue
			}
			files = append(files, fileTask{
				RelPath:       entry.RelPath,
				DestRel:       destRel,
				EncryptedPath: encPath,
				Size:          size,
				ModTime:       info.ModTime(),
			})
		}
	}

	for _, item := range items {
		if item.DecryptErr != nil {
			addError(item.RelPath, item.DecryptErr)
			continue
		}
		if item.RelPath == "" || seenSource[item.RelPath] {
			continue
		}
		seenSource[item.RelPath] = true

		name := path.Base(item.RelPath)
		destName := sanitizeSegment(name)
		if item.IsDir {
			destRel := reserveRel(destName, true, used, absDest, root.Path)
			dirs = append(dirs, dirTask{DestRel: destRel})
			collectDir(item.RelPath, destRel)
			continue
		}

		destRel := reserveRel(destName, false, used, absDest, root.Path)
		encPath, err := FindEncryptedPath(root.Cipher, root.Path, item.RelPath, false)
		if err != nil {
			addError(item.RelPath, err)
			continue
		}
		info, err := os.Stat(longPath(encPath))
		if err != nil {
			addError(item.RelPath, err)
			continue
		}
		size, err := root.Cipher.DecryptedSize(info.Size())
		if err != nil {
			addError(item.RelPath, err)
			continue
		}
		files = append(files, fileTask{
			RelPath:       item.RelPath,
			DestRel:       destRel,
			EncryptedPath: encPath,
			Size:          size,
			ModTime:       info.ModTime(),
		})
	}

	for _, d := range dirs {
		destPath := filepath.Join(absDest, filepath.FromSlash(d.DestRel))
		if isPathInsideOrEqual(root.Path, destPath) {
			addError(d.DestRel, fmt.Errorf("refusing to create a directory inside the encrypted source"))
			continue
		}
		if err := os.MkdirAll(longPath(destPath), 0o755); err != nil {
			addError(d.DestRel, err)
			continue
		}
		result.DirsCreated++
	}

	if err := extractFiles(ctx, root, files, absDest, used, opts, &result); err != nil {
		return result, err
	}
	return result, nil
}

func extractFiles(ctx context.Context, root *Root, files []fileTask, absDest string, used map[string]bool, opts ExtractOptions, result *ExtractResult) error {
	totalBytes := int64(0)
	for _, t := range files {
		totalBytes += t.Size
	}
	filesTotal := len(files)
	bytesDone := int64(0)

	report := func(current string, currentBytes, currentTotal int64) {
		if opts.OnProgress == nil {
			return
		}
		opts.OnProgress(Progress{
			FilesDone:    result.FilesExtracted,
			FilesTotal:   filesTotal,
			BytesDone:    bytesDone,
			BytesTotal:   totalBytes,
			CurrentFile:  current,
			CurrentBytes: currentBytes,
			CurrentTotal: currentTotal,
		})
	}

	for _, task := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		destPath := filepath.Join(absDest, filepath.FromSlash(task.DestRel))
		if err := os.MkdirAll(longPath(filepath.Dir(destPath)), 0o755); err != nil {
			result.Errors = append(result.Errors, ExtractError{RelPath: task.RelPath, Err: err})
			continue
		}

		destExists := false
		if _, err := os.Stat(longPath(destPath)); err == nil {
			destExists = true
		} else if !os.IsNotExist(err) {
			result.Errors = append(result.Errors, ExtractError{RelPath: task.RelPath, Err: err})
			continue
		}

		action := OverwriteSkip
		if destExists {
			if opts.Overwrite != nil {
				action = opts.Overwrite(destPath)
			}
			if action == OverwriteSkip {
				continue
			}
			if action == OverwriteRename {
				destPath = uniqueExistingFile(destPath, absDest, used, root.Path)
			}
		}

		var currentBytes int64
		written, err := extractFile(ctx, root, task, destPath, action, func(n int64) {
			currentBytes += n
			bytesDone += n
			report(task.RelPath, currentBytes, task.Size)
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			result.Errors = append(result.Errors, ExtractError{RelPath: task.RelPath, Err: err})
			continue
		}
		result.FilesExtracted++
		result.BytesExtracted += written
		report(task.RelPath, currentBytes, task.Size)
	}
	return nil
}

func extractFile(ctx context.Context, root *Root, task fileTask, destPath string, action OverwriteAction, onBytes func(int64)) (int64, error) {
	if isPathInsideOrEqual(root.Path, destPath) {
		return 0, fmt.Errorf("refusing to write inside the encrypted source")
	}
	partPath := destPath + ".part"
	part, err := os.OpenFile(longPath(partPath), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	cleanup := func() {
		_ = part.Close()
		_ = os.Remove(longPath(partPath))
	}

	f, err := os.Open(longPath(task.EncryptedPath))
	if err != nil {
		cleanup()
		return 0, err
	}
	rc, err := root.Cipher.DecryptData(f)
	if err != nil {
		_ = f.Close()
		cleanup()
		return 0, err
	}

	buf := make([]byte, 64*1024)
	var written int64
	var copyErr error
	for {
		if err := ctx.Err(); err != nil {
			copyErr = err
			break
		}
		n, rerr := rc.Read(buf)
		if n > 0 {
			if _, werr := part.Write(buf[:n]); werr != nil {
				copyErr = werr
				break
			}
			written += int64(n)
			if onBytes != nil {
				onBytes(int64(n))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			copyErr = rerr
			break
		}
	}
	_ = rc.Close()
	_ = f.Close()
	if copyErr != nil {
		cleanup()
		return written, copyErr
	}
	if err := part.Close(); err != nil {
		_ = os.Remove(longPath(partPath))
		return written, err
	}

	if action == OverwriteReplace {
		if err := os.Remove(longPath(destPath)); err != nil && !os.IsNotExist(err) {
			_ = os.Remove(longPath(partPath))
			return written, err
		}
	}
	if err := os.Rename(longPath(partPath), longPath(destPath)); err != nil {
		_ = os.Remove(longPath(partPath))
		return written, err
	}
	if !task.ModTime.IsZero() {
		_ = os.Chtimes(longPath(destPath), task.ModTime, task.ModTime)
	}
	return written, nil
}

func reserveRel(destRel string, isDir bool, used map[string]bool, destRoot, forbidden string) string {
	for n := 1; ; n++ {
		candidate := destRel
		if n > 1 {
			candidate = addSuffix(destRel, isDir, n)
		}
		full := filepath.Join(destRoot, filepath.FromSlash(candidate))
		if forbidden != "" && isPathInsideOrEqual(forbidden, full) {
			continue
		}
		key := strings.ToLower(candidate)
		if used[key] {
			continue
		}
		if isDir {
			if info, err := os.Stat(longPath(full)); err == nil && !info.IsDir() {
				continue
			}
		}
		used[key] = true
		return candidate
	}
}

func uniqueExistingFile(destPath, destRoot string, used map[string]bool, forbidden string) string {
	rel, err := filepath.Rel(destRoot, destPath)
	if err != nil {
		rel = filepath.Base(destPath)
	}
	rel = filepath.ToSlash(rel)
	for n := 2; ; n++ {
		candidateRel := addSuffix(rel, false, n)
		key := strings.ToLower(candidateRel)
		if used[key] {
			continue
		}
		full := filepath.Join(destRoot, filepath.FromSlash(candidateRel))
		if forbidden != "" && isPathInsideOrEqual(forbidden, full) {
			continue
		}
		if _, err := os.Stat(longPath(full)); err != nil {
			used[key] = true
			return full
		}
	}
}

func addSuffix(rel string, isDir bool, n int) string {
	dir := path.Dir(rel)
	name := path.Base(rel)
	if isDir {
		name = fmt.Sprintf("%s (%d)", name, n)
	} else {
		ext := path.Ext(name)
		base := strings.TrimSuffix(name, ext)
		if base == "" {
			base = name
			ext = ""
		}
		name = fmt.Sprintf("%s (%d)%s", base, n, ext)
	}
	if dir == "." {
		return name
	}
	return path.Join(dir, name)
}

func sanitizeRelPath(rel string) string {
	rel = strings.ReplaceAll(rel, "\\", "/")
	parts := strings.Split(rel, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			continue
		}
		out = append(out, sanitizeSegment(p))
	}
	if len(out) == 0 {
		return "_"
	}
	return strings.Join(out, "/")
}

func sanitizeSegment(seg string) string {
	seg = strings.ToValidUTF8(seg, "_")
	var b strings.Builder
	for _, r := range seg {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			b.WriteRune('_')
		} else {
			b.WriteRune(r)
		}
	}
	seg = b.String()
	seg = strings.TrimRight(seg, " .")
	if seg == "" || seg == "." || seg == ".." {
		seg = "_"
	}
	if isReservedName(seg) {
		seg = "_" + seg
	}
	runes := []rune(seg)
	if len(runes) > 255 {
		seg = string(runes[:255])
	}
	return seg
}

func isReservedName(seg string) bool {
	base := seg
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToUpper(strings.TrimSpace(base))
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		c := base[3]
		return c >= '1' && c <= '9'
	}
	return false
}

func isPathInsideOrEqual(parent, child string) bool {
	p, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	c, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(p, c)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
