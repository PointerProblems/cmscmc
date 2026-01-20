package asn1

import (
	"unicode/utf8"
)

// ReadIA5String decodes an IA5String (ASCII only).
func ReadIA5String(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (string, int, error) {
	bytes, consumed, err := readCharacterString(
		source, ruleSet, expectedTag, UniversalTagNumberIA5String)
	if err != nil {
		return "", 0, err
	}

	for _, b := range bytes {
		if b > 0x7F {
			return "", 0, newAsnContentError("")
		}
	}
	return string(bytes), consumed, nil
}

// ReadPrintableString decodes a PrintableString.
func ReadPrintableString(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (string, int, error) {
	bytes, consumed, err := readCharacterString(
		source, ruleSet, expectedTag, UniversalTagNumberPrintableString)
	if err != nil {
		return "", 0, err
	}

	for _, b := range bytes {
		if !isPrintableStringChar(b) {
			return "", 0, newAsnContentError("")
		}
	}
	return string(bytes), consumed, nil
}

// ReadUTF8String decodes a UTF8String.
func ReadUTF8String(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (string, int, error) {
	bytes, consumed, err := readCharacterString(
		source, ruleSet, expectedTag, UniversalTagNumberUTF8String)
	if err != nil {
		return "", 0, err
	}

	if !utf8.Valid(bytes) {
		return "", 0, newAsnContentError("")
	}
	return string(bytes), consumed, nil
}

// ReadBMPString decodes a BMPString (UTF-16BE without surrogates).
func ReadBMPString(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (string, int, error) {
	bytes, consumed, err := readCharacterString(
		source, ruleSet, expectedTag, UniversalTagNumberBMPString)
	if err != nil {
		return "", 0, err
	}

	if len(bytes)%2 != 0 {
		return "", 0, newAsnContentError("")
	}

	runes := make([]rune, 0, len(bytes)/2)
	for i := 0; i < len(bytes); i += 2 {
		v := rune(bytes[i])<<8 | rune(bytes[i+1])
		if v >= 0xD800 && v <= 0xDFFF {
			return "", 0, newAsnContentError("")
		}
		runes = append(runes, v)
	}
	return string(runes), consumed, nil
}

// ---- shared helper ----

func readCharacterString(
	source []byte,
	ruleSet AsnEncodingRules,
	expectedTag *Asn1Tag,
	universalTag UniversalTagNumber,
) ([]byte, int, error) {

	tag, err := NewAsn1TagUniversal(universalTag, false)
	if err != nil {
		return nil, 0, err
	}
	if expectedTag != nil {
		tag = *expectedTag
	}

	actualTag, offset, length, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if err := checkExpectedTag(actualTag, tag, universalTag); err != nil {
		return nil, 0, err
	}

	contents := source[offset : offset+length]

	if !actualTag.IsConstructed() {
		out := make([]byte, len(contents))
		copy(out, contents)
		return out, consumed, nil
	}

	if ruleSet == AsnEncodingRulesDER {
		return nil, 0, newAsnContentError("")
	}
	// consumedWithin is how much of `contents` was parsed; for definite-length it should end == len(contents).
	bytes, consumedWithin, err := parseConstructedCharacterString(contents, ruleSet)
	if err != nil {
		return nil, 0, err
	}
	// We already consumed the outer TLV via ReadEncodedValue, so return the outer consumed count.
	// (This mirrors your primitive branch behavior.)
	_ = consumedWithin
	return bytes, consumed, nil
	//return parseConstructedCharacterString(contents, ruleSet)
}

func parseConstructedCharacterString(contents []byte, ruleSet AsnEncodingRules) ([]byte, int, error) {
	var out []byte
	remain := contents
	consumedTotal := 0

	for len(remain) > 0 {
		// NOTE: This EOC handling is permissive unless we plumb “outer isIndefinite”.
		if len(remain) >= 2 && remain[0] == 0x00 && remain[1] == 0x00 {
			remain = remain[2:]
			consumedTotal += 2
			break
		}

		tag, off, ln, consumed, err := ReadEncodedValue(remain, ruleSet)
		if err != nil {
			return nil, 0, err
		}
		if tag.IsConstructed() {
			return nil, 0, newAsnContentError("")
		}

		part := remain[off : off+ln]
		out = append(out, part...)
		remain = remain[consumed:]
		consumedTotal += consumed
	}

	dup := make([]byte, len(out))
	copy(dup, out)
	return dup, consumedTotal, nil
}
