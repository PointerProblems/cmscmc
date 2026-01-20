package asn1

// Slice is an exported wrapper over the internal sliceLen helper.
func Slice(source []byte, offset, length int) []byte {
	b, err := sliceLen(source, offset, length)
	if err != nil {
		// parsing code generally treats this as "content error"
		panic(err)
	}
	return b
}

// ReadTagAndLength is an exported wrapper over readTagAndLength.
func ReadTagAndLength(source []byte, ruleSet AsnEncodingRules) (tag Asn1Tag, length *int, headerLen int, err error) {
	return readTagAndLength(source, ruleSet)
}

// ValidateEndOfContents is an exported wrapper over validateEndOfContents.
func ValidateEndOfContents(tag Asn1Tag, length *int, headerLen int) error {
	return validateEndOfContents(tag, length, headerLen)
}

// SeekEndOfContents is an exported wrapper over seekEndOfContents.
// Returns the number of bytes in the contents area (not including the EOC itself).
func SeekEndOfContents(source []byte, ruleSet AsnEncodingRules) int {
	return seekEndOfContents(source, ruleSet)
}

// EndOfContentsTag returns the canonical EOC tag.
func EndOfContentsTag() Asn1Tag {
	return endOfContentsTag
}
