package asn1

import (
	"fmt"
	"unicode/utf16"
)

// ValidateIA5String enforces IA5String character constraints: 7-bit ASCII.
func ValidateIA5String(s string) error {
	for _, r := range s {
		if r > 0x7F {
			return fmt.Errorf("asn1: IA5String contains non-ASCII character: U+%04X", r)
		}
	}
	return nil
}

// ValidatePrintableString enforces X.680 PrintableString character set.
func ValidatePrintableString(s string) error {
	for _, r := range s {
		if !isPrintableStringRune(r) {
			return fmt.Errorf("asn1: PrintableString contains invalid character: U+%04X", r)
		}
	}
	return nil
}

// ValidateBMPString enforces BMPString constraints: characters must be within BMP (<= U+FFFF)
// and encodable as UCS-2 (surrogates disallowed).
func ValidateBMPString(s string) error {
	for _, r := range s {
		if r > 0xFFFF {
			return fmt.Errorf("asn1: BMPString contains non-BMP character: U+%06X", r)
		}
		// Disallow surrogate code points (U+D800–U+DFFF)
		if r >= 0xD800 && r <= 0xDFFF {
			return fmt.Errorf("asn1: BMPString contains surrogate code point: U+%04X", r)
		}
	}
	return nil
}

// EncodeBMPStringUCS2BE converts a Go string into UCS-2 big-endian bytes (BMPString payload).
func EncodeBMPStringUCS2BE(s string) ([]byte, error) {
	if err := ValidateBMPString(s); err != nil {
		return nil, err
	}

	// Go strings are UTF-8; iterate runes and encode as UCS-2 (uint16) BE.
	out := make([]byte, 0, len(s)*2)

	// Using utf16 for correctness even though we disallow surrogates above.
	for _, r := range s {
		u := uint16(r)
		// Be explicit in case any future call site feeds unexpected values:
		if utf16.IsSurrogate(r) {
			return nil, fmt.Errorf("asn1: BMPString surrogate not allowed: U+%04X", r)
		}
		out = append(out, byte(u>>8), byte(u))
	}

	return out, nil
}

func isPrintableStringRune(r rune) bool {
	// ALPHA
	if r >= 'A' && r <= 'Z' {
		return true
	}
	if r >= 'a' && r <= 'z' {
		return true
	}

	// DIGIT
	if r >= '0' && r <= '9' {
		return true
	}

	// Space
	if r == ' ' {
		return true
	}

	// Allowed punctuation
	switch r {
	case '\'', '(', ')', '+', ',', '-', '.', '/', ':', '=', '?':
		return true
	default:
		return false
	}
}
