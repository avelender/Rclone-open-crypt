package crypt

import (
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/Max-Sum/base32768"
)

// FileNameEncoding is the interface for the encoding methods dealing with
// encrypted file names.
type FileNameEncoding interface {
	EncodeToString(src []byte) string
	DecodeString(s string) ([]byte, error)
}

// caseInsensitiveBase32Encoding is rclone's modified base32 encoding:
// RFC 4648 base32hex, lower case, without padding.
type caseInsensitiveBase32Encoding struct{}

func (caseInsensitiveBase32Encoding) EncodeToString(src []byte) string {
	encoded := base32.HexEncoding.EncodeToString(src)
	encoded = strings.TrimRight(encoded, "=")
	return strings.ToLower(encoded)
}

func (caseInsensitiveBase32Encoding) DecodeString(s string) ([]byte, error) {
	if strings.HasSuffix(s, "=") {
		return nil, ErrorBadBase32Encoding
	}
	roundUpToMultipleOf8 := (len(s) + 7) &^ 7
	equals := roundUpToMultipleOf8 - len(s)
	s = strings.ToUpper(s) + "========"[:equals]
	return base32.HexEncoding.DecodeString(s)
}

// NewNameEncoding creates a FileNameEncoding from a rclone config value.
func NewNameEncoding(s string) (FileNameEncoding, error) {
	s = strings.ToLower(s)
	switch s {
	case "base32":
		return caseInsensitiveBase32Encoding{}, nil
	case "base64":
		return base64.RawURLEncoding, nil
	case "base32768":
		return base32768.SafeEncoding, nil
	default:
		return nil, fmt.Errorf("unknown file name encoding mode %q", s)
	}
}
