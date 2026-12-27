// Package crypt implements the rclone crypt file format.
//
// The crypto primitives and file format are ported from rclone's crypt
// backend (https://github.com/rclone/rclone, MIT License, Copyright (c)
// Nick Craig-Wood and contributors). Keeping the implementation close to
// rclone's makes the resulting files byte-for-byte compatible.
package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rfjakob/eme"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/scrypt"
)

const (
	nameCipherBlockSize = aes.BlockSize
	fileMagic           = "RCLONE\x00\x00"
	fileMagicSize       = len(fileMagic)
	fileNonceSize       = 24
	fileHeaderSize      = fileMagicSize + fileNonceSize
	blockHeaderSize     = secretbox.Overhead
	blockDataSize       = 64 * 1024
	blockSize           = blockHeaderSize + blockDataSize
)

// defaultSalt is rclone's built-in salt used when password2 is empty.
var defaultSalt = []byte{
	0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08,
	0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
}

const obfuscQuoteRune = '!'

// NameEncryptionMode is the type of file name encryption in use.
type NameEncryptionMode int

// NameEncryptionMode levels.
const (
	NameEncryptionOff NameEncryptionMode = iota
	NameEncryptionStandard
	NameEncryptionObfuscated
)

// NewNameEncryptionMode turns a string into a NameEncryptionMode.
func NewNameEncryptionMode(s string) (NameEncryptionMode, error) {
	s = strings.ToLower(s)
	switch s {
	case "off":
		return NameEncryptionOff, nil
	case "standard":
		return NameEncryptionStandard, nil
	case "obfuscate":
		return NameEncryptionObfuscated, nil
	default:
		return 0, fmt.Errorf("unknown file name encryption mode %q", s)
	}
}

// String turns mode into a human-readable string.
func (mode NameEncryptionMode) String() string {
	switch mode {
	case NameEncryptionOff:
		return "off"
	case NameEncryptionStandard:
		return "standard"
	case NameEncryptionObfuscated:
		return "obfuscate"
	default:
		return fmt.Sprintf("Unknown mode #%d", mode)
	}
}

// Options configures a Cipher. Use DefaultOptions and override fields.
type Options struct {
	Password                string
	Salt                    string // rclone password2; empty means built-in salt
	FilenameEncryption      string // standard, obfuscate, off
	DirectoryNameEncryption bool
	FilenameEncoding        string // base32, base64, base32768
	Suffix                  string // default ".bin"
	NoDataEncryption        bool
}

// DefaultOptions returns rclone's default crypt settings.
func DefaultOptions() Options {
	return Options{
		FilenameEncryption:      "standard",
		DirectoryNameEncryption: true,
		FilenameEncoding:        "base32",
		Suffix:                  ".bin",
	}
}

// Cipher encrypts and decrypts rclone crypt names and file contents.
type Cipher struct {
	dataKey          [32]byte
	nameKey          [32]byte
	nameTweak        [nameCipherBlockSize]byte
	block            cipher.Block
	mode             NameEncryptionMode
	fileNameEnc      FileNameEncoding
	dirNameEncrypt   bool
	encryptedSuffix  string
	noDataEncryption bool
}

// NewCipher constructs a Cipher from options. If FilenameEncryption is empty,
// rclone defaults are applied (including directory name encryption = true).
func NewCipher(opts Options) (*Cipher, error) {
	if opts.FilenameEncryption == "" {
		opts.FilenameEncryption = "standard"
		opts.DirectoryNameEncryption = true
	}
	if opts.FilenameEncoding == "" {
		opts.FilenameEncoding = "base32"
	}
	if opts.Suffix == "" {
		opts.Suffix = ".bin"
	}

	mode, err := NewNameEncryptionMode(opts.FilenameEncryption)
	if err != nil {
		return nil, err
	}
	enc, err := NewNameEncoding(opts.FilenameEncoding)
	if err != nil {
		return nil, err
	}

	c := &Cipher{
		mode:             mode,
		fileNameEnc:      enc,
		dirNameEncrypt:   opts.DirectoryNameEncryption,
		encryptedSuffix:  ".bin",
		noDataEncryption: opts.NoDataEncryption,
	}
	c.setEncryptedSuffix(opts.Suffix)
	if err := c.Key(opts.Password, opts.Salt); err != nil {
		return nil, err
	}
	return c, nil
}

// setEncryptedSuffix sets the suffix used when filename encryption is off.
func (c *Cipher) setEncryptedSuffix(suffix string) {
	if strings.EqualFold(suffix, "none") {
		c.encryptedSuffix = ""
		return
	}
	if !strings.HasPrefix(suffix, ".") {
		suffix = "." + suffix
	}
	c.encryptedSuffix = suffix
}

// Key derives the internal keys from the password and salt using scrypt.
// An empty password produces all-zero keys, matching rclone's test behavior.
func (c *Cipher) Key(password, salt string) error {
	const keySize = len(c.dataKey) + len(c.nameKey) + len(c.nameTweak)
	saltBytes := defaultSalt
	if salt != "" {
		saltBytes = []byte(salt)
	}
	var key []byte
	var err error
	if password == "" {
		key = make([]byte, keySize)
	} else {
		key, err = scrypt.Key([]byte(password), saltBytes, 16384, 8, 1, keySize)
		if err != nil {
			return err
		}
	}
	copy(c.dataKey[:], key)
	copy(c.nameKey[:], key[len(c.dataKey):])
	copy(c.nameTweak[:], key[len(c.dataKey)+len(c.nameKey):])
	c.block, err = aes.NewCipher(c.nameKey[:])
	return err
}

// encryptSegment encrypts a single path segment with AES-EME.
func (c *Cipher) encryptSegment(plaintext string) string {
	if plaintext == "" {
		return ""
	}
	paddedPlaintext := pkcs7Pad(nameCipherBlockSize, []byte(plaintext))
	ciphertext := eme.Transform(c.block, c.nameTweak[:], paddedPlaintext, eme.DirectionEncrypt)
	return c.fileNameEnc.EncodeToString(ciphertext)
}

// decryptSegment decrypts a single path segment with AES-EME.
func (c *Cipher) decryptSegment(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	rawCiphertext, err := c.fileNameEnc.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	if len(rawCiphertext)%nameCipherBlockSize != 0 {
		return "", ErrorNotAMultipleOfBlocksize
	}
	if len(rawCiphertext) == 0 {
		return "", ErrorTooShortAfterDecode
	}
	if len(rawCiphertext) > 2048 {
		return "", ErrorTooLongAfterDecode
	}
	paddedPlaintext := eme.Transform(c.block, c.nameTweak[:], rawCiphertext, eme.DirectionDecrypt)
	plaintext, err := pkcs7Unpad(nameCipherBlockSize, paddedPlaintext)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

// obfuscateSegment implements rclone's simple filename obfuscation.
func (c *Cipher) obfuscateSegment(plaintext string) string {
	if plaintext == "" {
		return ""
	}
	if !utf8.ValidString(plaintext) {
		return "!." + plaintext
	}

	var dir int
	for _, runeValue := range plaintext {
		dir += int(runeValue)
	}
	dir %= 256

	var result bytes.Buffer
	result.WriteString(strconv.Itoa(dir) + ".")

	for i := 0; i < len(c.nameKey); i++ {
		dir += int(c.nameKey[i])
	}

	for _, runeValue := range plaintext {
		switch {
		case runeValue == obfuscQuoteRune:
			result.WriteRune(obfuscQuoteRune)
			result.WriteRune(obfuscQuoteRune)

		case runeValue >= '0' && runeValue <= '9':
			thisdir := (dir % 9) + 1
			newRune := '0' + (int(runeValue)-'0'+thisdir)%10
			result.WriteRune(rune(newRune))

		case (runeValue >= 'A' && runeValue <= 'Z') ||
			(runeValue >= 'a' && runeValue <= 'z'):
			thisdir := dir%25 + 1
			pos := int(runeValue - 'A')
			if pos >= 26 {
				pos -= 6
			}
			pos = (pos + thisdir) % 52
			if pos >= 26 {
				pos += 6
			}
			result.WriteRune(rune('A' + pos))

		case runeValue >= 0xA0 && runeValue <= 0xFF:
			thisdir := (dir % 95) + 1
			newRune := 0xA0 + (int(runeValue)-0xA0+thisdir)%96
			result.WriteRune(rune(newRune))

		case runeValue >= 0x100:
			thisdir := (dir % 127) + 1
			base := int(runeValue - runeValue%256)
			newRune := rune(base + (int(runeValue)-base+thisdir)%256)
			if !utf8.ValidRune(newRune) {
				result.WriteRune(obfuscQuoteRune)
				result.WriteRune(runeValue)
			} else {
				result.WriteRune(newRune)
			}

		default:
			result.WriteRune(runeValue)
		}
	}
	return result.String()
}

// deobfuscateSegment reverses rclone's filename obfuscation.
func (c *Cipher) deobfuscateSegment(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	before, after, ok := strings.Cut(ciphertext, ".")
	if !ok {
		return "", ErrorNotAnEncryptedFile
	}
	if before == "!" {
		return after, nil
	}
	dir, err := strconv.Atoi(before)
	if err != nil {
		return "", ErrorNotAnEncryptedFile
	}

	for i := 0; i < len(c.nameKey); i++ {
		dir += int(c.nameKey[i])
	}

	var result bytes.Buffer
	inQuote := false
	for _, runeValue := range after {
		switch {
		case inQuote:
			result.WriteRune(runeValue)
			inQuote = false

		case runeValue == obfuscQuoteRune:
			inQuote = true

		case runeValue >= '0' && runeValue <= '9':
			thisdir := (dir % 9) + 1
			newRune := '0' + int(runeValue) - '0' - thisdir
			if newRune < '0' {
				newRune += 10
			}
			result.WriteRune(rune(newRune))

		case (runeValue >= 'A' && runeValue <= 'Z') ||
			(runeValue >= 'a' && runeValue <= 'z'):
			thisdir := dir%25 + 1
			pos := int(runeValue - 'A')
			if pos >= 26 {
				pos -= 6
			}
			pos -= thisdir
			if pos < 0 {
				pos += 52
			}
			if pos >= 26 {
				pos += 6
			}
			result.WriteRune(rune('A' + pos))

		case runeValue >= 0xA0 && runeValue <= 0xFF:
			thisdir := (dir % 95) + 1
			newRune := 0xA0 + int(runeValue) - 0xA0 - thisdir
			if newRune < 0xA0 {
				newRune += 96
			}
			result.WriteRune(rune(newRune))

		case runeValue >= 0x100:
			thisdir := (dir % 127) + 1
			base := int(runeValue - runeValue%256)
			newRune := rune(base + (int(runeValue) - base - thisdir))
			if int(newRune) < base {
				newRune += 256
			}
			result.WriteRune(newRune)

		default:
			result.WriteRune(runeValue)
		}
	}
	return result.String(), nil
}

// encryptFileName encrypts a file path. If stripVersion is set, a version
// string on the last segment is kept in plain text.
func (c *Cipher) encryptFileName(in string, stripVersion bool) string {
	segments := strings.Split(in, "/")
	for i := range segments {
		if !c.dirNameEncrypt && i != (len(segments)-1) {
			continue
		}

		hasVersion := false
		var t time.Time
		if stripVersion && i == (len(segments)-1) && versionMatch(segments[i]) {
			var s string
			t, s = versionRemove(segments[i])
			if s != segments[i] {
				segments[i] = s
				hasVersion = true
			}
		}

		if c.mode == NameEncryptionStandard {
			segments[i] = c.encryptSegment(segments[i])
		} else {
			segments[i] = c.obfuscateSegment(segments[i])
		}

		if hasVersion {
			segments[i] = versionAdd(segments[i], t)
		}
	}
	return strings.Join(segments, "/")
}

// EncryptFileName encrypts a file path.
func (c *Cipher) EncryptFileName(in string) string {
	if c.mode == NameEncryptionOff {
		return in + c.encryptedSuffix
	}
	return c.encryptFileName(in, true)
}

// EncryptDirName encrypts a directory path.
func (c *Cipher) EncryptDirName(in string) string {
	if c.mode == NameEncryptionOff || !c.dirNameEncrypt {
		return in
	}
	return c.encryptFileName(in, false)
}

// decryptFileName decrypts a file path.
func (c *Cipher) decryptFileName(in string, stripVersion bool) (string, error) {
	segments := strings.Split(in, "/")
	for i := range segments {
		var err error
		if !c.dirNameEncrypt && i != (len(segments)-1) {
			continue
		}

		hasVersion := false
		var t time.Time
		if stripVersion && i == (len(segments)-1) && versionMatch(segments[i]) {
			var s string
			t, s = versionRemove(segments[i])
			if s != segments[i] {
				segments[i] = s
				hasVersion = true
			}
		}

		if c.mode == NameEncryptionStandard {
			segments[i], err = c.decryptSegment(segments[i])
		} else {
			segments[i], err = c.deobfuscateSegment(segments[i])
		}
		if err != nil {
			return "", err
		}

		if hasVersion {
			segments[i] = versionAdd(segments[i], t)
		}
	}
	return strings.Join(segments, "/"), nil
}

// DecryptFileName decrypts a file path.
func (c *Cipher) DecryptFileName(in string) (string, error) {
	if c.mode == NameEncryptionOff {
		remainingLength := len(in) - len(c.encryptedSuffix)
		if remainingLength == 0 || !strings.HasSuffix(in, c.encryptedSuffix) {
			return "", ErrorNotAnEncryptedFile
		}
		decrypted := in[:remainingLength]
		if versionMatch(decrypted) {
			_, unversioned := versionRemove(decrypted)
			if unversioned == "" {
				return "", ErrorNotAnEncryptedFile
			}
		}
		return decrypted, nil
	}
	return c.decryptFileName(in, true)
}

// DecryptDirName decrypts a directory path.
func (c *Cipher) DecryptDirName(in string) (string, error) {
	if c.mode == NameEncryptionOff || !c.dirNameEncrypt {
		return in, nil
	}
	out, err := c.decryptFileName(in, false)
	if err != nil && versionMatch(path.Base(in)) {
		var legacyErr error
		out, legacyErr = c.decryptFileName(in, true)
		if legacyErr == nil {
			return out, nil
		}
	}
	return out, err
}

// NameEncryptionMode returns the encryption mode in use for names.
func (c *Cipher) NameEncryptionMode() NameEncryptionMode {
	return c.mode
}

// NoDataEncryption reports whether file contents are stored unencrypted.
func (c *Cipher) NoDataEncryption() bool {
	return c.noDataEncryption
}

// nonce is an NaCl secretbox nonce.
type nonce [fileNonceSize]byte

func (n *nonce) pointer() *[fileNonceSize]byte {
	return (*[fileNonceSize]byte)(n)
}

func (n *nonce) fromBuf(buf []byte) {
	copy(n[:], buf)
}

func (n *nonce) carry(i int) {
	for ; i < len(*n); i++ {
		digit := (*n)[i]
		newDigit := digit + 1
		(*n)[i] = newDigit
		if newDigit >= digit {
			break
		}
	}
}

func (n *nonce) increment() {
	n.carry(0)
}

func (n *nonce) add(x uint64) {
	carry := uint16(0)
	for i := 0; i < 8; i++ {
		digit := (*n)[i]
		xDigit := byte(x)
		x >>= 8
		carry += uint16(digit) + uint16(xDigit)
		(*n)[i] = byte(carry)
		carry >>= 8
	}
	if carry != 0 {
		n.carry(8)
	}
}

// decrypter decrypts an rclone crypt stream on the fly.
type decrypter struct {
	rc       io.ReadCloser
	nonce    nonce
	c        *Cipher
	buf      [blockSize]byte
	readBuf  [blockSize]byte
	bufIndex int
	bufSize  int
	err      error
}

func (c *Cipher) newDecrypter(rc io.ReadCloser) (*decrypter, error) {
	fh := &decrypter{rc: rc, c: c}
	n, err := readFill(fh.rc, fh.readBuf[:fileHeaderSize])
	if n < fileHeaderSize {
		_ = rc.Close()
		if err != nil && err != io.EOF {
			return nil, err
		}
		return nil, ErrorEncryptedFileTooShort
	}
	if err != nil && err != io.EOF {
		_ = rc.Close()
		return nil, err
	}
	if !bytes.Equal(fh.readBuf[:fileMagicSize], []byte(fileMagic)) {
		_ = rc.Close()
		return nil, ErrorEncryptedBadMagic
	}
	fh.nonce.fromBuf(fh.readBuf[fileMagicSize:fileHeaderSize])
	return fh, nil
}

func (fh *decrypter) fillBuffer() error {
	n, err := readFill(fh.rc, fh.readBuf[:])
	if n == 0 {
		return err
	}
	if n <= blockHeaderSize {
		if err != nil && err != io.EOF {
			return err
		}
		return ErrorEncryptedFileBadHeader
	}
	_, ok := secretbox.Open(fh.buf[:0], fh.readBuf[:n], fh.nonce.pointer(), &fh.c.dataKey)
	if !ok {
		if err != nil && err != io.EOF {
			return err
		}
		return ErrorEncryptedBadBlock
	}
	fh.bufIndex = 0
	fh.bufSize = n - blockHeaderSize
	fh.nonce.increment()
	return nil
}

func (fh *decrypter) Read(p []byte) (int, error) {
	if fh.err != nil {
		return 0, fh.err
	}
	if fh.bufIndex >= fh.bufSize {
		if err := fh.fillBuffer(); err != nil {
			fh.err = err
			return 0, err
		}
	}
	n := copy(p, fh.buf[fh.bufIndex:fh.bufSize])
	fh.bufIndex += n
	return n, nil
}

func (fh *decrypter) Close() error {
	if fh.rc == nil {
		return nil
	}
	err := fh.rc.Close()
	fh.rc = nil
	return err
}

// DecryptData wraps rc with a streaming rclone crypt decrypter.
func (c *Cipher) DecryptData(rc io.ReadCloser) (io.ReadCloser, error) {
	if c.noDataEncryption {
		return rc, nil
	}
	return c.newDecrypter(rc)
}

// DecryptedSize calculates the plaintext size from an encrypted file size.
func (c *Cipher) DecryptedSize(size int64) (int64, error) {
	if c.noDataEncryption {
		return size, nil
	}
	size -= int64(fileHeaderSize)
	if size < 0 {
		return 0, ErrorEncryptedFileTooShort
	}
	blocks, residue := size/blockSize, size%blockSize
	decryptedSize := blocks * blockDataSize
	if residue != 0 {
		residue -= blockHeaderSize
		if residue <= 0 {
			return 0, ErrorEncryptedFileBadHeader
		}
	}
	decryptedSize += residue
	return decryptedSize, nil
}

// EncryptedSize calculates the encrypted size from a plaintext size.
func (c *Cipher) EncryptedSize(size int64) int64 {
	if c.noDataEncryption {
		return size
	}
	blocks, residue := size/blockDataSize, size%blockDataSize
	encryptedSize := int64(fileHeaderSize) + blocks*(blockHeaderSize+blockDataSize)
	if residue != 0 {
		encryptedSize += blockHeaderSize + residue
	}
	return encryptedSize
}

// readFill reads until buf is full or the reader returns an error. It returns
// io.EOF when the stream ends before buf is full.
func readFill(r io.Reader, buf []byte) (n int, err error) {
	for n < len(buf) {
		var nn int
		nn, err = r.Read(buf[n:])
		n += nn
		if err != nil {
			if err == io.EOF && n == len(buf) {
				err = nil
			}
			return n, err
		}
	}
	return n, nil
}
