package crypt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ErrConfigEncrypted is returned when rclone.conf is protected by a
// configuration password. Version 1 of this utility does not support that.
var ErrConfigEncrypted = errors.New("rclone config is encrypted with a configuration password; this is not supported yet")

// ConfRemote is a crypt remote parsed from rclone.conf.
type ConfRemote struct {
	Name    string
	Remote  string
	Options Options
}

// LoadRcloneConf reads and parses an rclone.conf file.
func LoadRcloneConf(path string) ([]ConfRemote, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseRcloneConf(data)
}

// ParseRcloneConf parses the contents of an rclone.conf file and returns all
// remotes whose type is "crypt".
func ParseRcloneConf(data []byte) ([]ConfRemote, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var remotes []ConfRemote
	var currentName string
	current := map[string]string{}

	flush := func() error {
		if currentName == "" {
			return nil
		}
		if strings.EqualFold(strings.TrimSpace(current["type"]), "crypt") {
			opts, err := optionsFromConf(current)
			if err != nil {
				return fmt.Errorf("remote %q: %w", currentName, err)
			}
			remotes = append(remotes, ConfRemote{
				Name:    currentName,
				Remote:  current["remote"],
				Options: opts,
			})
		}
		currentName = ""
		current = map[string]string{}
		return nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if err := flush(); err != nil {
				return nil, err
			}
			currentName = strings.TrimSpace(line[1 : len(line)-1])
			current = map[string]string{}
			continue
		}
		if currentName == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = unquoteConfValue(strings.TrimSpace(val))
		current[key] = val
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return remotes, nil
}

func unquoteConfValue(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func optionsFromConf(m map[string]string) (Options, error) {
	opts := DefaultOptions()

	if v := m["password"]; v != "" {
		if strings.Contains(v, "ENCRYPTED") {
			return opts, ErrConfigEncrypted
		}
		revealed, err := Reveal(v)
		if err != nil {
			return opts, fmt.Errorf("failed to reveal password: %w", err)
		}
		opts.Password = revealed
	}
	if v := m["password2"]; v != "" {
		if strings.Contains(v, "ENCRYPTED") {
			return opts, ErrConfigEncrypted
		}
		revealed, err := Reveal(v)
		if err != nil {
			return opts, fmt.Errorf("failed to reveal password2: %w", err)
		}
		opts.Salt = revealed
	}
	if v := m["filename_encryption"]; v != "" {
		opts.FilenameEncryption = v
	}
	if v := m["directory_name_encryption"]; v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return opts, fmt.Errorf("directory_name_encryption: %w", err)
		}
		opts.DirectoryNameEncryption = b
	}
	if v := m["filename_encoding"]; v != "" {
		opts.FilenameEncoding = v
	}
	if v := m["suffix"]; v != "" {
		opts.Suffix = v
	}
	if v := m["no_data_encryption"]; v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return opts, fmt.Errorf("no_data_encryption: %w", err)
		}
		opts.NoDataEncryption = b
	}
	return opts, nil
}
