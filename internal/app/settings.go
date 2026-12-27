//go:build windows

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Settings are stored next to the executable (portable mode). Passwords are
// never stored.
type Settings struct {
	WindowWidth             int    `json:"window_width,omitempty"`
	WindowHeight            int    `json:"window_height,omitempty"`
	LastOpenDir             string `json:"last_open_dir,omitempty"`
	LastExtractDir          string `json:"last_extract_dir,omitempty"`
	FilenameEncryption      string `json:"filename_encryption,omitempty"`
	DirectoryNameEncryption *bool  `json:"directory_name_encryption,omitempty"`
	FilenameEncoding        string `json:"filename_encoding,omitempty"`
	Suffix                  string `json:"suffix,omitempty"`
	NoDataEncryption        bool   `json:"no_data_encryption,omitempty"`
	SortColumn              int    `json:"sort_column,omitempty"`
	SortAsc                 bool   `json:"sort_asc,omitempty"`
}

func defaultSettings() Settings {
	dirEnc := true
	return Settings{
		WindowWidth:             980,
		WindowHeight:            680,
		FilenameEncryption:      "standard",
		DirectoryNameEncryption: &dirEnc,
		FilenameEncoding:        "base32",
		Suffix:                  ".bin",
		SortColumn:              0,
		SortAsc:                 true,
	}
}

func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func portableSettingsPath() string {
	return filepath.Join(exeDir(), "settings.json")
}

func fallbackSettingsPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "RcloneOpenCrypt", "settings.json")
}

func loadSettings() Settings {
	s := defaultSettings()
	for _, path := range []string{portableSettingsPath(), fallbackSettingsPath()} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if err := json.Unmarshal(data, &s); err != nil {
			continue
		}
		break
	}
	if s.WindowWidth <= 0 {
		s.WindowWidth = 980
	}
	if s.WindowHeight <= 0 {
		s.WindowHeight = 680
	}
	if s.FilenameEncryption == "" {
		s.FilenameEncryption = "standard"
	}
	if s.FilenameEncoding == "" {
		s.FilenameEncoding = "base32"
	}
	if s.Suffix == "" {
		s.Suffix = ".bin"
	}
	if s.DirectoryNameEncryption == nil {
		v := true
		s.DirectoryNameEncryption = &v
	}
	return s
}

func saveSettings(s Settings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	if err := os.WriteFile(portableSettingsPath(), data, 0o600); err == nil {
		return nil
	}

	path := fallbackSettingsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}
