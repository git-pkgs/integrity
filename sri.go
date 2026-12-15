package integrity

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// SRI is a Subresource Integrity metadata list.
type SRI []Digest

// ParseSRI parses a whitespace-separated Subresource Integrity metadata list.
// It accepts standard and URL-safe base64 with optional padding and ignores
// options, which SRI currently leaves undefined.
func ParseSRI(value string) (SRI, error) {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return nil, fmt.Errorf("parse SRI: empty metadata")
	}

	digests := make(SRI, 0, len(fields))
	for index, field := range fields {
		expression, _, _ := strings.Cut(field, "?")
		name, encoded, ok := strings.Cut(expression, "-")
		if !ok {
			return nil, fmt.Errorf("parse SRI entry %d: missing algorithm prefix", index+1)
		}
		algorithm, err := parseSRIAlgorithm(name)
		if err != nil {
			return nil, fmt.Errorf("parse SRI entry %d: %w", index+1, err)
		}
		raw, err := decodeBase64Digest(algorithm, encoded)
		if err != nil {
			return nil, fmt.Errorf("parse SRI entry %d: %w", index+1, err)
		}
		digest, err := newDigest(algorithm, raw)
		if err != nil {
			return nil, fmt.Errorf("parse SRI entry %d: %w", index+1, err)
		}
		digests = append(digests, digest)
	}
	return digests, nil
}

func decodeBase64Digest(algorithm Algorithm, encoded string) ([]byte, error) {
	want, err := digestSize(algorithm)
	if err != nil {
		return nil, err
	}

	paddedLength := base64.StdEncoding.EncodedLen(want)
	rawLength := base64.RawStdEncoding.EncodedLen(want)
	encoding := base64.StdEncoding
	if len(encoded) == rawLength && rawLength != paddedLength {
		encoding = base64.RawStdEncoding
	} else if len(encoded) != paddedLength {
		return nil, fmt.Errorf("%s digest encoding has %d bytes, incompatible with %d-byte digest", algorithm, len(encoded), want)
	}

	encoded = strings.ReplaceAll(encoded, "-", "+")
	encoded = strings.ReplaceAll(encoded, "_", "/")
	return encoding.DecodeString(encoded)
}

// FormatSRI formats a metadata list with lower-case algorithm names, padded
// standard base64, and one space between entries. MD5 and SHA-1 digests have
// no SRI encoding and are left out.
func FormatSRI(sri SRI) string {
	size := 0
	for _, digest := range sri {
		if digest.algorithm.sri() {
			size += len(digest.algorithm.String()) + 1 + base64.StdEncoding.EncodedLen(len(digest.bytes))
		}
	}
	buf := make([]byte, size+len(sri)) // len(sri) bounds the separators
	pos := 0
	for _, digest := range sri {
		if !digest.algorithm.sri() {
			continue
		}
		if pos > 0 {
			buf[pos] = ' '
			pos++
		}
		n := copy(buf[pos:], digest.algorithm.String())
		buf[pos+n] = '-'
		base64.StdEncoding.Encode(buf[pos+n+1:], digest.bytes)
		pos += n + 1 + base64.StdEncoding.EncodedLen(len(digest.bytes))
	}
	return string(buf[:pos])
}

func strongestAlgorithm(sri SRI) (Algorithm, error) {
	if len(sri) == 0 {
		return 0, fmt.Errorf("verify integrity: no expected digests")
	}
	strongest := sri[0].Algorithm()
	for _, digest := range sri {
		algorithm := digest.Algorithm()
		if !algorithm.sri() {
			return 0, fmt.Errorf("verify integrity: %s is not a Subresource Integrity algorithm", algorithm)
		}
		if algorithm.strength() > strongest.strength() {
			strongest = algorithm
		}
	}
	return strongest, nil
}
