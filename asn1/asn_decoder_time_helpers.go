package asn1

// getVisibleStringContents mirrors the runtime behavior for time types:
// - Tag is IMPLICIT VisibleString => BER may be constructed.
// - DER/CER must be primitive for these.
// - For BER constructed: concatenate primitive segments, reject nested constructed.
func getVisibleStringContents(source []byte, ruleSet AsnEncodingRules, expectedTag Asn1Tag, universal UniversalTagNumber) ([]byte, int, error) {
	actualTag, offset, length, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if err := checkExpectedTag(actualTag, expectedTag, universal); err != nil {
		return nil, 0, err
	}

	contents := source[offset : offset+length]

	if !actualTag.IsConstructed() {
		dup := make([]byte, len(contents))
		copy(dup, contents)
		return dup, consumed, nil
	}

	// Constructed forms invalid under DER/CER
	if ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER {
		return nil, 0, newAsnContentError("")
	}

	// BER constructed: concatenate primitive segments
	out := make([]byte, 0, len(contents))
	remain := contents

	for len(remain) > 0 {
		// EOC
		if len(remain) >= 2 && remain[0] == 0x00 && remain[1] == 0x00 {
			remain = remain[2:]
			break
		}

		t, off, ln, segConsumed, e := ReadEncodedValue(remain, ruleSet)
		if e != nil {
			return nil, 0, e
		}
		if t.IsConstructed() {
			return nil, 0, newAsnContentError("")
		}

		part := remain[off : off+ln]
		out = append(out, part...)
		remain = remain[segConsumed:]
	}

	if len(remain) != 0 {
		return nil, 0, newAsnContentError("")
	}

	return out, consumed, nil
}

func parseNonNegativeIntAndSlice(rest *[]byte, digits int) (int, error) {
	b := *rest
	if len(b) < digits {
		return 0, newAsnContentError("")
	}
	v := 0
	for i := 0; i < digits; i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, newAsnContentError("")
		}
		v = v*10 + int(c-'0')
	}
	*rest = b[digits:]
	return v, nil
}

// parseUintPrefix parses up to maxDigits of leading ASCII digits from b.
// Returns (value, digitsConsumed, err). digitsConsumed may be 0.
func parseUintPrefix(b []byte, maxDigits int) (uint64, int, error) {
	n := 0
	var v uint64
	limit := maxDigits
	if len(b) < limit {
		limit = len(b)
	}

	for n < limit {
		c := b[n]
		if c < '0' || c > '9' {
			break
		}
		v = v*10 + uint64(c-'0')
		n++
	}
	return v, n, nil
}
