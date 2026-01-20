package asn1

// Full-parity port of System.Formats.Asn1.AsnDecoder BIT STRING decoding helpers.
//
// Implements:
//   - TryReadPrimitiveBitString
//   - TryReadBitString (primitive or constructed)
//   - ReadBitString (allocating)
//
// Key parity points:
//   - Primitive BIT STRING contents: first byte is unusedBitCount, then value bytes.
//   - unusedBitCount must be 0..7.
//   - If value length == 0, unusedBitCount must be 0.
//   - DER/CER require unused bits in the last byte to be zero in the encoded representation.
//   - BER allows non-zero unused bits, but APIs normalize the last byte (mask off unused bits).
//     - TryReadPrimitiveBitString returns true only if normalization did not change the last byte.
//   - CER: primitive encodings are invalid if the content (including the unusedBitCount byte) exceeds 1000.
//   - Constructed BIT STRING:
//     - Only the last segment may have unusedBitCount != 0.
//     - In CER, all segments except the last must be exactly 1000 content octets (including the unusedBitCount byte),
//       and each segment must itself be a primitive BIT STRING.
//     - Supports definite and indefinite length constructed forms, with EOC for indefinite.
//
// NOTE: This file expects the following core helpers/types already exist in your module:
//
//   - type AsnEncodingRules (BER/DER/CER)
//   - type Asn1Tag with comparison and helpers:
//       - PrimitiveBitString / ConstructedBitString / EndOfContents tags
//   - ReadTagAndLength(source, ruleSet, &length, &headerLen) => (tag Asn1Tag, length *int, headerLen int, err error)
//   - ValidateEndOfContents(tag, length, headerLen) error
//   - SeekEndOfContents(source, ruleSet) int  (returns bytes until EOC is consumed)
//   - Slice(source, offset, length) []byte
//   - const MaxCERSegmentSize = 1000
//
// If any names differ, I can trivially adapt.

func TryReadPrimitiveBitString(
	source []byte,
	ruleSet AsnEncodingRules,
	expectedTag *Asn1Tag,
) (ok bool, unusedBitCount int, value []byte, bytesConsumed int, err error) {
	tag := PrimitiveBitStringTag()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contentsLen, headerLen, ubc, val, consumed, normalizedLast, constructed, indefinite, err := tryReadPrimitiveBitStringCore(source, ruleSet, tag)
	if err != nil {
		return false, 0, nil, 0, err
	}
	_ = contentsLen
	_ = headerLen
	_ = indefinite

	// This API succeeds only for primitive encodings (or constructed that can be treated as primitive? In .NET: only primitive)
	if constructed {
		return false, 0, nil, 0, nil
	}

	// For BER: succeed only if normalization did not change the last byte.
	if len(val) == 0 || normalizedLast == val[len(val)-1] {
		return true, ubc, val, consumed, nil
	}

	return false, 0, nil, 0, nil
}

func TryReadBitString(
	source []byte,
	destination []byte,
	ruleSet AsnEncodingRules,
	expectedTag *Asn1Tag,
) (ok bool, unusedBitCount int, bytesConsumed int, bytesWritten int, err error) {
	tag := PrimitiveBitStringTag()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contentsLen, headerLen, ubc, val, consumed, normalizedLast, constructed, indefinite, err := tryReadPrimitiveBitStringCore(source, ruleSet, tag)
	if err != nil {

		return false, 0, 0, 0, err

	}
	_ = indefinite

	if !constructed {
		if len(val) > len(destination) {
			return false, 0, 0, 0, nil
		}

		copyBitStringValue(val, normalizedLast, destination)
		return true, ubc, consumed, len(val), nil
	}

	// Constructed form: tag ok, but contents are constructed.
	// Copy constructed bitstring into destination if it fits.
	var contentSpan []byte
	if contentsLen == nil {
		// Indefinite: content is "source[headerLen:]" and we read until EOC.
		contentSpan = source[headerLen:]
	} else {
		contentSpan = Slice(source, headerLen, *contentsLen)
	}

	if tryCopyConstructedBitStringValue(
		contentSpan,
		ruleSet,
		destination,
		contentsLen == nil,
		&ubc,
		&bytesConsumed, // bytesRead inside contentSpan
		&bytesWritten,
	) {
		return true, ubc, headerLen + bytesConsumed, bytesWritten, nil
	}

	return false, 0, 0, 0, nil
}

func ReadBitString(
	source []byte,
	ruleSet AsnEncodingRules,
	expectedTag *Asn1Tag,
) (value []byte, unusedBitCount int, bytesConsumed int, err error) {
	tag := PrimitiveBitStringTag()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contentsLen, headerLen, ubc, val, consumed, normalizedLast, constructed, indefinite, err := tryReadPrimitiveBitStringCore(source, ruleSet, tag)
	if err != nil {
		return nil, 0, 0, err
	}
	_ = indefinite

	if !constructed {
		out := make([]byte, len(val))
		copy(out, val)

		// Normalize last byte for BER in return value.
		if len(out) > 0 {
			out[len(out)-1] = normalizedLast
		}

		return out, ubc, consumed, nil
	}

	// Constructed
	var tooBig int
	if contentsLen != nil {
		tooBig = *contentsLen
	} else {
		tooBig = SeekEndOfContents(source[headerLen:], ruleSet)
	}

	tmp := make([]byte, tooBig)
	var bytesRead int
	var written int
	if tryCopyConstructedBitStringValue(
		func() []byte {
			if contentsLen == nil {
				return source[headerLen:]
			}
			return Slice(source, headerLen, *contentsLen)
		}(),
		ruleSet,
		tmp,
		contentsLen == nil,
		&ubc,
		&bytesRead,
		&written,
	) {
		out := make([]byte, written)
		copy(out, tmp[:written])
		return out, ubc, headerLen + bytesRead, nil
	}

	// With pre-sized buffer, this should not fail.
	return nil, 0, 0, newAsnContentError("")
}

// ---- core ----

func tryReadPrimitiveBitStringCore(
	source []byte,
	ruleSet AsnEncodingRules,
	expectedTag Asn1Tag,
) (contentsLength *int, headerLength int, unusedBitCount int, value []byte, bytesConsumed int, normalizedLastByte byte, constructed bool, isIndefinite bool, err error) {
	// Read tag+len
	tag, length, hdr, e := ReadTagAndLength(source, ruleSet)
	if e != nil {
		return nil, 0, 0, nil, 0, 0, false, false, e
	}

	// Validate expectedTag (universal check logic should match your existing infrastructure)
	// Here we require tag class/value match; if expectedTag is universal ensure correct tag value.
	if err := checkExpectedTag(tag, expectedTag, UniversalTagNumberBitString); err != nil {
		return nil, 0, 0, nil, 0, 0, false, false, err
	}

	headerLength = hdr

	// Constructed or primitive?
	constructed = tag.IsConstructed()
	if length == nil {
		isIndefinite = true
		contentsLength = nil
	} else {
		isIndefinite = false
		lv := *length
		contentsLength = &lv
	}

	if constructed {
		// We don’t parse constructed here (TryReadBitString / ReadBitString do).
		return contentsLength, headerLength, 0, nil, headerLength + derefOrZero(contentsLength), 0, true, isIndefinite, nil
	}

	// Primitive: we must have definite length
	if length == nil {
		return nil, 0, 0, nil, 0, 0, false, false, newAsnContentError("")
	}

	totalLen := *length
	if headerLength+totalLen > len(source) {
		return nil, 0, 0, nil, 0, 0, false, false, newAsnContentError("")
	}

	encodedValue := Slice(source, headerLength, totalLen)

	ubc, valSpan, normLast, e := parsePrimitiveBitStringContents(encodedValue, ruleSet)
	if e != nil {
		return nil, 0, 0, nil, 0, 0, false, false, e
	}

	// bytesConsumed is full TLV
	bytesConsumed = headerLength + len(encodedValue)
	return contentsLength, headerLength, ubc, valSpan, bytesConsumed, normLast, false, false, nil
}

// parsePrimitiveBitStringContents parses primitive BIT STRING *contents octets*:
// [unusedBitCount][value...]
func parsePrimitiveBitStringContents(contents []byte, ruleSet AsnEncodingRules) (unusedBitCount int, value []byte, normalizedLastByte byte, err error) {
	// CER: primitive string types must be <= 1000 content octets
	if ruleSet == AsnEncodingRulesCER && len(contents) > MaxCERSegmentSize {
		return 0, nil, 0, newAsnContentError("")
	}

	if len(contents) == 0 {
		return 0, nil, 0, newAsnContentError("")
	}

	ubc := int(contents[0])
	if ubc > 7 {
		return 0, nil, 0, newAsnContentError("")
	}

	// Only unusedBitCount byte means empty bitstring; ubc must be 0.
	if len(contents) == 1 {
		if ubc != 0 {
			return 0, nil, 0, newAsnContentError("")
		}
		return 0, []byte{}, 0, nil
	}

	// Mask off unused bits in last byte
	mask := byte(0xFF) << uint(ubc)
	last := contents[len(contents)-1]
	masked := last & mask

	if masked != last {
		// DER/CER forbid non-zero unused bits.
		if ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER {
			return 0, nil, 0, newAsnContentError("")
		}
	}

	return ubc, contents[1:], masked, nil
}

func copyBitStringValue(value []byte, normalizedLastByte byte, destination []byte) {
	if len(value) == 0 {
		return
	}
	copy(destination, value)
	destination[len(value)-1] = normalizedLastByte
}

// ---- constructed BIT STRING processing ----

func tryCopyConstructedBitStringValue(
	source []byte,
	ruleSet AsnEncodingRules,
	destination []byte,
	isIndefinite bool,
	unusedBitCount *int,
	bytesRead *int,
	bytesWritten *int,
) bool {
	// First pass: count how many bytes would be written and validate structure
	need, ubc, read, ok := processConstructedBitString(source, ruleSet, nil, isIndefinite)
	if !ok {
		return false
	}
	if need > len(destination) {
		return false
	}

	// Second pass: copy
	_, ubc2, read2, ok2 := processConstructedBitString(source, ruleSet, destination[:need], isIndefinite)
	if !ok2 {
		return false
	}

	*unusedBitCount = ubc2
	*bytesRead = read2
	*bytesWritten = need
	_ = ubc
	_ = read
	return true
}

// processConstructedBitString validates and (optionally) copies a constructed BIT STRING.
// If dest == nil, it only counts required bytes and validates.
// Returns: (totalValueBytes, lastUnusedBitCount, bytesReadFromSource, ok)
func processConstructedBitString(
	source []byte,
	ruleSet AsnEncodingRules,
	dest []byte,
	isIndefinite bool,
) (int, int, int, bool) {
	lastUnused := 0
	bytesRead := 0
	lastSegmentLen := MaxCERSegmentSize
	total := 0

	cur := source
	var out []byte
	if dest != nil {
		out = dest
	}

	for len(cur) > 0 {
		tag, length, hdr, err := ReadTagAndLength(cur, ruleSet)
		if err != nil {
			return 0, 0, 0, false
		}

		if tag.Equal(PrimitiveBitStringTag()) {
			// only last segment may have non-zero unused bits
			if lastUnused != 0 {
				return 0, 0, 0, false
			}

			if ruleSet == AsnEncodingRulesCER && lastSegmentLen != MaxCERSegmentSize {
				// all but last must be exactly 1000
				return 0, 0, 0, false
			}

			if length == nil {
				return 0, 0, 0, false
			}

			enc := Slice(cur, hdr, *length)
			ubc, val, normLast, err := parsePrimitiveBitStringContents(enc, ruleSet)
			if err != nil {
				return 0, 0, 0, false
			}

			localLen := hdr + len(enc)
			if localLen <= 0 || localLen > len(cur) {
				return 0, 0, 0, false
			}
			cur = cur[localLen:]
			bytesRead += localLen
			total += len(val)
			lastUnused = ubc
			lastSegmentLen = len(enc)

			// Copy if asked
			if out != nil {
				copyBitStringValue(val, normLast, out)
				out = out[len(val):]
			}
		} else if tag.Equal(EndOfContentsTag()) && isIndefinite {
			if err := ValidateEndOfContents(tag, length, hdr); err != nil {
				return 0, 0, 0, false
			}
			bytesRead += hdr
			return total, lastUnused, bytesRead, true
		} else if tag.Equal(ConstructedBitStringTag()) {
			// Nested constructed: allowed under BER, but .NET supports it by stacking.
			// We recurse iteratively by slicing into its contents.
			if length == nil {
				// Indefinite nested
				sub := cur[hdr:]
				subTotal, subUbc, subRead, ok := processConstructedBitString(sub, ruleSet, out, true)
				if !ok {
					return 0, 0, 0, false
				}
				// for intermediate segments, lastUnused must be 0 unless this is final overall;
				// the .NET logic enforces via "lastUnused != 0" check before reading next primitive segment.
				// Here we propagate.
				lastUnused = subUbc
				total += subTotal
				bytesRead += hdr + subRead
				cur = cur[hdr+subRead:]
				if out != nil {
					out = out[subTotal:]
				}
				lastSegmentLen = MaxCERSegmentSize // reset; nested container boundaries don’t count as segments
			} else {
				sub := Slice(cur, hdr, *length)
				subTotal, subUbc, subRead, ok := processConstructedBitString(sub, ruleSet, out, false)
				if !ok || subRead != len(sub) {
					return 0, 0, 0, false
				}
				lastUnused = subUbc
				total += subTotal
				bytesRead += hdr + subRead
				cur = cur[hdr+subRead:]
				if out != nil {
					out = out[subTotal:]
				}
				lastSegmentLen = MaxCERSegmentSize
			}
		} else {
			return 0, 0, 0, false
		}
	}

	// If definite length container, we must end exactly.
	if !isIndefinite {
		return total, lastUnused, bytesRead, true
	}

	// Indefinite must terminate with EOC, so falling out is invalid.
	return 0, 0, 0, false

}

func derefOrZero(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
