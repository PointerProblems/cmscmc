package asn1

// ReadOctetString reads an OCTET STRING and returns its bytes plus bytesConsumed.
// Supports primitive and constructed encodings under BER/CER.
// Port of AsnDecoder OCTET STRING helpers from AsnDecoder.OctetString.cs.
func ReadOctetString(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value []byte, bytesConsumed int, err error) {
	tag := GetOctetString()
	if expectedTag != nil {
		tag = *expectedTag
	}

	actualTag, contentOffset, contentLen, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if err := checkExpectedTag(actualTag, tag, UniversalTagNumberOctetString); err != nil {
		return nil, 0, err
	}

	contents := source[contentOffset : contentOffset+contentLen]

	if !actualTag.IsConstructed() {
		// Primitive: contents are the value.
		// DER/CER validation is handled by outer length/tag checks; OCTET STRING has no inner constraints.
		dup := make([]byte, len(contents))
		copy(dup, contents)
		return dup, consumed, nil
	}

	// Constructed: only valid for BER/CER, not DER.
	if ruleSet == AsnEncodingRulesDER {
		return nil, 0, newAsnContentError("")
	}

	merged, err := parseConstructedOctetStringContents(contents, ruleSet)
	if err != nil {
		return nil, 0, err
	}
	return merged, consumed, nil
}

func parseConstructedOctetStringContents(contents []byte, ruleSet AsnEncodingRules) ([]byte, error) {
	var out []byte
	remain := contents

	for len(remain) > 0 {
		// EOC for indefinite-length containers
		if len(remain) >= 2 && remain[0] == 0x00 && remain[1] == 0x00 {
			remain = remain[2:]
			break
		}

		childTag, childContentOffset, childContentLen, childConsumed, err := ReadEncodedValue(remain, ruleSet)
		if err != nil {
			return nil, err
		}

		// Segments must be primitive UNIVERSAL OCTET STRING.
		if childTag.IsConstructed() {
			return nil, newAsnContentError("")
		}
		if childTag.TagClass() != TagClassUniversal || childTag.TagValue != int(UniversalTagNumberOctetString) {
			return nil, newAsnContentError("")
		}

		part := remain[childContentOffset : childContentOffset+childContentLen]
		out = append(out, part...)
		remain = remain[childConsumed:]
	}

	dup := make([]byte, len(out))
	copy(dup, out)
	return dup, nil
}
