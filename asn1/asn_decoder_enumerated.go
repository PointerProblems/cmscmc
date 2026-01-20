package asn1

import "math/big"

// ReadEnumeratedBytes returns the raw content octets of ENUMERATED.
func ReadEnumeratedBytes(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) ([]byte, int, error) {
	tag := GetEnumerated()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getEnumeratedContents(source, ruleSet, tag)
	if err != nil {
		return nil, 0, err
	}
	return contents, consumed, nil
}

// ReadEnumerated reads ENUMERATED as signed big.Int (two’s complement big-endian).
func ReadEnumerated(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (*big.Int, int, error) {
	contents, consumed, err := ReadEnumeratedBytes(source, ruleSet, expectedTag)
	if err != nil {
		return nil, 0, err
	}
	return bigIntFromTwosComplementBE(contents), consumed, nil
}

// TryReadEnumeratedInt32 attempts to read ENUMERATED as int32.
func TryReadEnumeratedInt32(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value int32, bytesConsumed int, ok bool, err error) {
	v64, consumed, ok2, err := tryReadSignedEnumerated(source, ruleSet, 4, expectedTag)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok2 {
		return 0, 0, false, nil
	}
	return int32(v64), consumed, true, nil
}

// TryReadEnumeratedInt64 attempts to read ENUMERATED as int64.
func TryReadEnumeratedInt64(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value int64, bytesConsumed int, ok bool, err error) {
	v, consumed, ok2, err := tryReadSignedEnumerated(source, ruleSet, 8, expectedTag)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok2 {
		return 0, 0, false, nil
	}
	return v, consumed, true, nil
}

// ---- internal helpers ----

func getEnumeratedContents(source []byte, ruleSet AsnEncodingRules, expectedTag Asn1Tag) ([]byte, int, error) {
	actualTag, contentOffset, contentLen, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if err := checkExpectedTag(actualTag, expectedTag, UniversalTagNumberEnumerated); err != nil {
		return nil, 0, err
	}

	if actualTag.IsConstructed() {
		return nil, 0, newAsnContentError("")
	}

	contents := source[contentOffset : contentOffset+contentLen]

	// Must be non-empty
	if len(contents) == 0 {
		return nil, 0, newAsnContentError("")
	}

	// No redundant leading octets (same rule as INTEGER)
	if len(contents) >= 2 {
		first := uint16(contents[0])<<8 | uint16(contents[1])
		const redundancyMask uint16 = 0xFF80
		masked := first & redundancyMask
		if masked == 0 || masked == redundancyMask {
			return nil, 0, newAsnContentError("")
		}
	}

	dup := make([]byte, len(contents))
	copy(dup, contents)
	return dup, consumed, nil
}

func tryReadSignedEnumerated(source []byte, ruleSet AsnEncodingRules, sizeLimit int, expectedTag *Asn1Tag) (int64, int, bool, error) {
	tag := GetEnumerated()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getEnumeratedContents(source, ruleSet, tag)
	if err != nil {
		return 0, 0, false, err
	}

	if len(contents) > sizeLimit {
		return 0, 0, false, nil
	}

	isNegative := (contents[0] & 0x80) != 0
	var accum int64
	if isNegative {
		accum = -1
	}

	for i := 0; i < len(contents); i++ {
		accum <<= 8
		accum |= int64(contents[i])
	}

	return accum, consumed, true, nil
}
