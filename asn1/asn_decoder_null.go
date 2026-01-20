package asn1

// ReadNull reads a NULL value and returns bytesConsumed.
func ReadNull(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (int, error) {
	tag := GetNull()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getPrimitiveContentSpan(source, ruleSet, tag, UniversalTagNumberNull)
	if err != nil {
		return 0, err
	}

	if len(contents) != 0 {
		return 0, newAsnContentError("")
	}

	return consumed, nil
}

// TryReadNull is the Try-pattern equivalent (optional; parity convenience).
func TryReadNull(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (bytesConsumed int, ok bool, err error) {
	c, err := ReadNull(source, ruleSet, expectedTag)
	if err != nil {
		return 0, false, err
	}
	return c, true, nil
}
