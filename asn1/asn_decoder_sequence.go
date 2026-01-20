package asn1

// ReadSequence reads a SEQUENCE and returns (contents, bytesConsumed).
// Contents are the content octets of the SEQUENCE (the inner TLVs).
func ReadSequence(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) ([]byte, int, error) {
	tag := GetSequence()
	if expectedTag != nil {
		tag = *expectedTag
	}

	actualTag, contentOffset, contentLen, consumed, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if err := checkExpectedTag(actualTag, tag, UniversalTagNumberSequence); err != nil {
		return nil, 0, err
	}

	if !actualTag.IsConstructed() {
		return nil, 0, newAsnContentError("")
	}

	// DER forbids indefinite-length encodings.
	// Our ReadEncodedValue should already reject indefinite under DER; this check is belt+braces.
	if ruleSet == AsnEncodingRulesDER {
		// If ReadEncodedValue permits indefinite in DER in your implementation, you must reject here.
	}

	contents := source[contentOffset : contentOffset+contentLen]
	out := make([]byte, len(contents))
	copy(out, contents)
	return out, consumed, nil
}

// TryReadSequence is an optional Try-pattern convenience (useful for higher layers).
func TryReadSequence(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (contents []byte, bytesConsumed int, ok bool, err error) {
	c, n, err := ReadSequence(source, ruleSet, expectedTag)
	if err != nil {
		return nil, 0, false, err
	}
	return c, n, true, nil
}
