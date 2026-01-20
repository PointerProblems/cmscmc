package asn1

// ReadSetOfWithOptions is a parity helper: it matches AsnDecoder.ReadSetOf(... skipSortOrderValidation ...).
func ReadSetOfWithOptions(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag, skipSortOrderValidation bool) ([]byte, int, error) {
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

	if !skipSortOrderValidation && (ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER) {
		if err := validateSetOfSortOrder(contents, ruleSet); err != nil {
			return nil, 0, err
		}
	}

	out := make([]byte, len(contents))
	copy(out, contents)
	return out, consumed, nil
}
