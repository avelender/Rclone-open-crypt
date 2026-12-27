package vfs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/avelender/Rclone-open-crypt/internal/crypt"
)

var (
	base32NameRe    = regexp.MustCompile(`^[0-9a-v]+$`)
	base64NameRe    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	obfuscateNameRe = regexp.MustCompile(`^(\d+|!)\.`)
)

// DetectNameSettings makes a best-effort guess of the rclone crypt name
// settings from the encrypted names in rootPath. Password and salt are left
// empty. The result is only a hint; the user can override it in the UI.
func DetectNameSettings(rootPath string) crypt.Options {
	opts := crypt.DefaultOptions()

	info, err := os.Stat(rootPath)
	if err != nil {
		return opts
	}

	var fileNames, dirNames []string
	if info.IsDir() {
		des, err := os.ReadDir(rootPath)
		if err != nil {
			return opts
		}
		for _, de := range des {
			if de.IsDir() {
				dirNames = append(dirNames, de.Name())
			} else {
				fileNames = append(fileNames, de.Name())
			}
		}
	} else {
		fileNames = append(fileNames, filepath.Base(rootPath))
	}

	sample := fileNames
	if len(sample) == 0 {
		sample = dirNames
	}
	if len(sample) == 0 {
		return opts
	}

	if allNames(sample, func(n string) bool {
		return strings.HasSuffix(strings.ToLower(n), ".bin")
	}) {
		opts.FilenameEncryption = "off"
		opts.Suffix = ".bin"
		opts.DirectoryNameEncryption = false
		return opts
	}

	if allNames(sample, func(n string) bool { return obfuscateNameRe.MatchString(n) }) {
		opts.FilenameEncryption = "obfuscate"
		opts.DirectoryNameEncryption = detectDirEncryption(dirNames, "obfuscate")
		return opts
	}

	if allNames(sample, func(n string) bool { return len(n) >= 8 && base32NameRe.MatchString(n) }) {
		opts.FilenameEncryption = "standard"
		opts.FilenameEncoding = "base32"
		opts.DirectoryNameEncryption = detectDirEncryption(dirNames, "base32")
		return opts
	}

	if allNames(sample, func(n string) bool { return len(n) >= 8 && base64NameRe.MatchString(n) }) {
		opts.FilenameEncryption = "standard"
		opts.FilenameEncoding = "base64"
		opts.DirectoryNameEncryption = detectDirEncryption(dirNames, "base64")
		return opts
	}

	if allNames(sample, hasNonASCII) {
		opts.FilenameEncryption = "standard"
		opts.FilenameEncoding = "base32768"
		opts.DirectoryNameEncryption = detectDirEncryption(dirNames, "base32768")
		return opts
	}

	return opts
}

func allNames(names []string, pred func(string) bool) bool {
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		if !pred(n) {
			return false
		}
	}
	return true
}

func hasNonASCII(s string) bool {
	for _, r := range s {
		if r > 127 {
			return true
		}
	}
	return false
}

func detectDirEncryption(dirNames []string, encoding string) bool {
	if len(dirNames) == 0 {
		return true
	}
	switch encoding {
	case "base32":
		return allNames(dirNames, func(n string) bool { return len(n) >= 8 && base32NameRe.MatchString(n) })
	case "base64":
		return allNames(dirNames, func(n string) bool { return len(n) >= 8 && base64NameRe.MatchString(n) })
	case "base32768":
		return allNames(dirNames, hasNonASCII)
	case "obfuscate":
		return allNames(dirNames, func(n string) bool { return obfuscateNameRe.MatchString(n) })
	default:
		return true
	}
}
