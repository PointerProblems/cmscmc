package asn1

import "bytes"

// ReadSetOf reads a SET OF and returns (contents, bytesConsumed).
// Under DER/CER it validates that the elements are sorted by their full encoded TLV bytes.
func ReadSetOf(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) ([]byte, int, error) {
	tag := GetSetOf()
	if expectedTag != nil {
		tag = *expectedTag
	}

	actualTag, contentOffset, contentLen, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if err := checkExpectedTag(actualTag, tag, UniversalTagNumberSetOf); err != nil {
		return nil, 0, err
	}

	if !actualTag.IsConstructed() {
		return nil, 0, newAsnContentError("")
	}

	contents := source[contentOffset : contentOffset+contentLen]

	// DER/CER require SET OF elements to be sorted by their *encoded* form (full TLV).
	if ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER {
		if err := validateSetOfSortOrder(contents, ruleSet); err != nil {
			return nil, 0, err
		}
	}

	out := make([]byte, len(contents))
	copy(out, contents)
	return out, consumed, nil
}

func validateSetOfSortOrder(contents []byte, ruleSet AsnEncodingRules) error {
	remain := contents
	var prev []byte

	for len(remain) > 0 {
		// End-of-contents only appears in indefinite-length encodings.
		// If ReadEncodedValue handed us a contents slice that still includes EOC,
		// we must tolerate and stop at it.
		if len(remain) >= 2 && remain[0] == 0x00 && remain[1] == 0x00 {
			remain = remain[2:]
			break
		}

		_, _, _, childConsumed, err := ReadEncodedValue(remain, ruleSet)
		if err != nil {
			return err
		}
		if childConsumed <= 0 || childConsumed > len(remain) {
			return newAsnContentError("")
		}

		cur := remain[:childConsumed]

		if prev != nil && bytes.Compare(prev, cur) > 0 {
			return newAsnContentError("")
		}

		// Copy prev because remain will advance; we need stable bytes.
		prev = make([]byte, len(cur))
		copy(prev, cur)

		remain = remain[childConsumed:]
	}

	if len(remain) != 0 {
		// Trailing garbage after EOC or element parsing
		return newAsnContentError("")
	}

	return nil
}

// TryReadSetOf is an optional Try-pattern convenience.
func TryReadSetOf(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (contents []byte, bytesConsumed int, ok bool, err error) {
	c, n, err := ReadSetOf(source, ruleSet, expectedTag)
	if err != nil {
		return nil, 0, false, err
	}
	return c, n, true, nil
}
