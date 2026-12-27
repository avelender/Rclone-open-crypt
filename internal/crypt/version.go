package crypt

import (
	"path"
	"regexp"
	"strings"
	"time"
)

// Versioned file name support, ported from rclone's lib/version package.
// rclone leaves a version suffix such as "-v2024-01-02-150405-123" in plain
// text at the end of an encrypted file name so that versioned files can be
// found. Local encrypted trees normally do not use this, but supporting it
// keeps us compatible with rclone.

const versionFormat = "-v2006-01-02-150405.000"

var versionRegexp = regexp.MustCompile(`-v\d{4}-\d{2}-\d{2}-\d{6}-\d{3}$`)

func versionSplitExt(fileName string) (base, ext string) {
	ext = path.Ext(fileName)
	base = fileName[:len(fileName)-len(ext)]
	if ext != "" && base == "" {
		base, ext = ext, base
	}
	return base, ext
}

func versionAdd(fileName string, t time.Time) string {
	base, ext := versionSplitExt(fileName)
	s := t.Format(versionFormat)
	s = strings.ReplaceAll(s, ".", "-")
	return base + s + ext
}

func versionRemove(fileName string) (t time.Time, fileNameWithoutVersion string) {
	fileNameWithoutVersion = fileName
	base, ext := versionSplitExt(fileName)
	if len(base) < len(versionFormat) {
		return
	}
	versionStart := len(base) - len(versionFormat)
	if base[len(base)-4] != '-' {
		return
	}
	base = base[:len(base)-4] + "." + base[len(base)-3:]
	newT, err := time.Parse(versionFormat, base[versionStart:])
	if err != nil {
		return
	}
	return newT, base[:versionStart] + ext
}

func versionMatch(fileName string) bool {
	base, _ := versionSplitExt(fileName)
	return versionRegexp.MatchString(base)
}
