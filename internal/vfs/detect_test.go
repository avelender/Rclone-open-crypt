package vfs

import (
	"path/filepath"
	"testing"
)

func TestDetectNameSettings(t *testing.T) {
	cases := []struct {
		mode       string
		encryption string
		encoding   string
		dirEncrypt bool
	}{
		{"standard_base32", "standard", "base32", true},
		{"standard_base64", "standard", "base64", true},
		{"standard_base32768", "standard", "base32768", true},
		{"obfuscate", "obfuscate", "base32", true},
		{"off", "off", "base32", false},
		{"dirs_plain", "standard", "base32", false},
		{"no_data_encryption", "standard", "base32", true},
		{"no_salt", "standard", "base32", true},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			opts := DetectNameSettings(filepath.Join(testdataDir(t), "fixtures", tc.mode))
			if opts.FilenameEncryption != tc.encryption {
				t.Errorf("encryption = %q, want %q", opts.FilenameEncryption, tc.encryption)
			}
			if opts.FilenameEncoding != tc.encoding {
				t.Errorf("encoding = %q, want %q", opts.FilenameEncoding, tc.encoding)
			}
			if opts.DirectoryNameEncryption != tc.dirEncrypt {
				t.Errorf("dir encryption = %v, want %v", opts.DirectoryNameEncryption, tc.dirEncrypt)
			}
		})
	}
}
