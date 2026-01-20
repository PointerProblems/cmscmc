package asn1

// getPrimitiveContentSpan is the minimal equivalent of .NET's GetPrimitiveContentSpan.
// It reads one TLV, verifies tag match, ensures primitive form, and returns the content bytes and bytesConsumed.
func getPrimitiveContentSpan(
	source []byte,
	ruleSet AsnEncodingRules,
	expectedTag Asn1Tag,
	tagNumber UniversalTagNumber,
) (contents []byte, bytesConsumed int, err error) {
	tag, contentOffset, contentLen, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	// Validate tag match (and UNIVERSAL tag correctness expectations).
	if err := checkExpectedTag(tag, expectedTag, tagNumber); err != nil {
		return nil, 0, err
	}

	// Expected to be primitive for primitive getters
	if tag.IsConstructed() {
		return nil, 0, newAsnContentError("")
	}

	return source[contentOffset : contentOffset+contentLen], consumed, nil
}

func TryReadPrimitiveOctetString(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (ok bool, value []byte, bytesConsumed int, err error) {
	tag := GetOctetString()
	if expectedTag != nil {
		tag = *expectedTag
	}

	actualTag, offset, length, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return false, nil, 0, err
	}

	// Tag validation
	if err := checkExpectedTag(actualTag, tag, UniversalTagNumberOctetString); err != nil {
		return false, nil, consumed, nil // mirrors Try* style: ok=false, no error
	}

	// Primitive only
	if actualTag.IsConstructed() {
		return false, nil, consumed, nil
	}

	return true, source[offset : offset+length], consumed, nil
}
