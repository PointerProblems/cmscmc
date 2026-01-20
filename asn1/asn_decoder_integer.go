package asn1

import (
	"math/big"
)

// ReadIntegerBytes reads an INTEGER value and returns the raw content octets
// (signed big-endian, two’s complement), plus total bytes consumed.
//
// Port of AsnDecoder.ReadIntegerBytes.
func ReadIntegerBytes(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (contents []byte, bytesConsumed int, err error) {
	tag := GetInteger() // default UNIVERSAL INTEGER (primitive)
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, bytesConsumed, err = getIntegerContents(source, ruleSet, tag, UniversalTagNumberInteger)
	if err != nil {
		return nil, 0, err
	}
	return contents, bytesConsumed, nil
}

// ReadInteger reads an INTEGER value and returns it as a big.Int interpreted as
// signed big-endian two’s complement.
//
// Port of AsnDecoder.ReadInteger (BigInteger).
func ReadInteger(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (*big.Int, int, error) {
	contents, consumed, err := ReadIntegerBytes(source, ruleSet, expectedTag)
	if err != nil {
		return nil, 0, err
	}

	v := bigIntFromTwosComplementBE(contents)
	return v, consumed, nil
}

// TryReadInt32 attempts to read an INTEGER as int32.
// It returns ok=false when the value does not fit, but still validates ASN.1 content
// and returns an error for malformed/tag-mismatch inputs.
//
// Port of AsnDecoder.TryReadInt32.
func TryReadInt32(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value int32, bytesConsumed int, ok bool, err error) {
	v64, consumed, ok64, err := tryReadSignedInteger(source, ruleSet, 4, expectedTag, UniversalTagNumberInteger)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok64 {
		return 0, 0, false, nil
	}
	return int32(v64), consumed, true, nil
}

// TryReadUInt32 attempts to read an INTEGER as uint32.
// Port of AsnDecoder.TryReadUInt32.
func TryReadUInt32(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value uint32, bytesConsumed int, ok bool, err error) {
	v64, consumed, ok64, err := tryReadUnsignedInteger(source, ruleSet, 4, expectedTag, UniversalTagNumberInteger)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok64 {
		return 0, 0, false, nil
	}
	return uint32(v64), consumed, true, nil
}

// TryReadInt64 attempts to read an INTEGER as int64.
// Port of AsnDecoder.TryReadInt64.
func TryReadInt64(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value int64, bytesConsumed int, ok bool, err error) {
	v, consumed, ok2, err := tryReadSignedInteger(source, ruleSet, 8, expectedTag, UniversalTagNumberInteger)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok2 {
		return 0, 0, false, nil
	}
	return v, consumed, true, nil
}

// TryReadUInt64 attempts to read an INTEGER as uint64.
// Port of AsnDecoder.TryReadUInt64.
func TryReadUInt64(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value uint64, bytesConsumed int, ok bool, err error) {
	v, consumed, ok2, err := tryReadUnsignedInteger(source, ruleSet, 8, expectedTag, UniversalTagNumberInteger)
	if err != nil {
		return 0, 0, false, err
	}
	if !ok2 {
		return 0, 0, false, nil
	}
	return v, consumed, true, nil
}

// ---- Private helpers (ports of GetIntegerContents / TryReadSignedInteger / TryReadUnsignedInteger) ----

func getIntegerContents(source []byte, ruleSet AsnEncodingRules, expectedTag Asn1Tag, tagNumber UniversalTagNumber) ([]byte, int, error) {
	// Equivalent to GetPrimitiveContentSpan + INTEGER-specific validation.
	contents, consumed, err := getPrimitiveContentSpan(source, ruleSet, expectedTag, tagNumber)
	if err != nil {
		return nil, 0, err
	}

	// X.690 8.3.1: INTEGER contents must be non-empty.
	if len(contents) == 0 {
		return nil, 0, newAsnContentError("")
	}

	// X.690 8.3.2: no redundant leading octets.
	// .NET check: if at least 2 bytes, test if first 9 bits are all 0 or all 1.
	if len(contents) >= 2 {
		first := uint16(contents[0])<<8 | uint16(contents[1])
		const redundancyMask uint16 = 0xFF80 // 11111111 10000000
		masked := first & redundancyMask
		if masked == 0 || masked == redundancyMask {
			return nil, 0, newAsnContentError("")
		}
	}

	return contents, consumed, nil
}

func tryReadSignedInteger(
	source []byte,
	ruleSet AsnEncodingRules,
	sizeLimit int, // in bytes (<= 8)
	expectedTag *Asn1Tag,
	tagNumber UniversalTagNumber,
) (value int64, bytesConsumed int, ok bool, err error) {
	tag := GetInteger()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getIntegerContents(source, ruleSet, tag, tagNumber)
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
	} else {
		accum = 0
	}

	for i := 0; i < len(contents); i++ {
		accum <<= 8
		accum |= int64(contents[i])
	}

	return accum, consumed, true, nil
}

func tryReadUnsignedInteger(
	source []byte,
	ruleSet AsnEncodingRules,
	sizeLimit int, // in bytes (<= 8)
	expectedTag *Asn1Tag,
	tagNumber UniversalTagNumber,
) (value uint64, bytesConsumed int, ok bool, err error) {
	tag := GetInteger()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getIntegerContents(source, ruleSet, tag, tagNumber)
	if err != nil {
		return 0, 0, false, err
	}

	// Negative is not allowed for unsigned reads.
	if (contents[0] & 0x80) != 0 {
		return 0, 0, false, nil
	}

	// Ignore any padding zeros (same as .NET).
	if len(contents) > 1 && contents[0] == 0x00 {
		contents = contents[1:]
	}

	if len(contents) > sizeLimit {
		return 0, 0, false, nil
	}

	var accum uint64
	for i := 0; i < len(contents); i++ {
		accum <<= 8
		accum |= uint64(contents[i])
	}

	return accum, consumed, true, nil
}

// bigIntFromTwosComplementBE interprets a signed big-endian two’s complement integer
// into *big.Int, matching .NET BigInteger(contents, isBigEndian:true).
func bigIntFromTwosComplementBE(contents []byte) *big.Int {
	// Positive
	if len(contents) == 0 || (contents[0]&0x80) == 0 {
		z := new(big.Int)
		z.SetBytes(contents)
		return z
	}

	// Negative: value = -((~x)+1)
	// Work on a copy so we don't mutate input.
	inv := make([]byte, len(contents))
	for i := 0; i < len(contents); i++ {
		inv[i] = ^contents[i]
	}

	// Add 1 to inv (big-endian)
	for i := len(inv) - 1; i >= 0; i-- {
		inv[i]++
		if inv[i] != 0 {
			break
		}
	}

	mag := new(big.Int).SetBytes(inv)
	return mag.Neg(mag)
}
