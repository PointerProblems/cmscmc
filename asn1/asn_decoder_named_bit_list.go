package asn1

// ReadNamedBitListBits reads a BIT STRING as a NamedBitList and returns:
// - bits where bit 0 corresponds to the *first byte MSB* (ASN.1 NamedBitList numbering)
// - bytesConsumed
//
// This matches the semantics described in the C# remarks for ReadNamedBitList.
func ReadNamedBitListBits(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) ([]bool, int, error) {
	// We over-allocate buffer: contentLength is at least 1 (unused-bit byte) and at most contentLength-1 data bytes.
	_, _, contentLen, _, err := ReadEncodedValue(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}
	if contentLen < 1 {
		return nil, 0, newAsnContentError("")
	}

	tmp := make([]byte, contentLen) // safe upper bound for TryReadBitString
	ok, unused, consumed, written, err := TryReadBitString(source, tmp, ruleSet, expectedTag)
	if err != nil {
		return nil, 0, err
	}

	if !ok {
		return nil, 0, newAsnContentError("")
	}

	validBits := written*8 - unused
	if validBits < 0 {
		return nil, 0, newAsnContentError("")
	}

	value := tmp[:written]
	reverseBitsPerByte(value) // match .NET ReverseBitsPerByte before BitArray construction

	bits := make([]bool, validBits)
	for i := 0; i < validBits; i++ {
		byteIdx := i / 8
		bitIdx := uint(i % 8)
		// after reverseBitsPerByte, bit 0 is LSB within each byte
		bits[i] = (value[byteIdx] & (1 << bitIdx)) != 0
	}

	return bits, consumed, nil
}

// ReadNamedBitListValueReversedUint64 matches .NET InterpretNamedBitListReversed for the enum mapping logic:
//
// - Interprets the MSB of the first byte as the least significant bit of the result,
//   then proceeds toward LSB, then next byte MSB, etc.
//
// This is the mapping used by ReadNamedBitListValue(Type) / ReadNamedBitListValue<TEnum>.
func ReadNamedBitListValueReversedUint64(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (uint64, int, error) {
	// Limit to 8 bytes of BIT STRING data (like their ulong-sized stack span in common cases).
	tmp := make([]byte, 8)

	ok, unused, consumed, written, err := TryReadBitString(source, tmp, ruleSet, expectedTag)
	if err != nil {
		return 0, 0, err
	}

	if !ok {
		// In .NET this would be "too big to fit in enum backing type".
		return 0, 0, newAsnContentError("")
	}

	if written == 0 {
		return 0, consumed, nil
	}

	value := tmp[:written]

	// DER/CER canonical check: last "used" bit must be 1 (per runtime)
	if ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER {
		last := value[written-1]
		testBit := byte(1 << uint(unused))
		if (last & testBit) == 0 {
			return 0, 0, newAsnContentError("")
		}
	}

	return interpretNamedBitListReversedUint64(value), consumed, nil
}

func interpretNamedBitListReversedUint64(value []byte) uint64 {
	var accum uint64
	var currentBit uint64 = 1

	for _, b := range value {
		for bitIndex := 7; bitIndex >= 0; bitIndex-- {
			test := byte(1 << uint(bitIndex))
			if (b & test) != 0 {
				accum |= currentBit
			}
			currentBit <<= 1
		}
	}
	return accum
}

// reverseBitsPerByte matches dotnet's "ReverseBitsPerByte" bit-trick.
func reverseBitsPerByte(value []byte) {
	for i := 0; i < len(value); i++ {
		v := uint64(value[i])
		value[i] = byte((v * 0x0202020202 & 0x010884422010) % 1023)
	}
}
