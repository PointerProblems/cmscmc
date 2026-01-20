package asn1

// ReadBoolean reads a BOOLEAN value and returns (value, bytesConsumed).
func ReadBoolean(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (bool, int, error) {
	tag := GetBoolean()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getPrimitiveContentSpan(source, ruleSet, tag, UniversalTagNumberBoolean)
	if err != nil {
		return false, 0, err
	}

	if len(contents) != 1 {
		return false, 0, newAsnContentError("")
	}

	b := contents[0]
	if ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER {
		// DER/CER require 0x00 for FALSE and 0xFF for TRUE.
		if b != 0x00 && b != 0xFF {
			return false, 0, newAsnContentError("")
		}
	}

	return b != 0x00, consumed, nil
}

// TryReadBoolean is the Try-pattern equivalent (optional; parity convenience).
func TryReadBoolean(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (value bool, bytesConsumed int, ok bool, err error) {
	v, c, err := ReadBoolean(source, ruleSet, expectedTag)
	if err != nil {
		return false, 0, false, err
	}
	return v, c, true, nil
}
