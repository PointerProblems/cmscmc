package asn1

// WriteBitString writes a BIT STRING value.
// The BIT STRING contents are: [unusedBitCount (1 byte)] [data bytes...]
//
// Parity notes:
// - unusedBitCount must be 0..7
// - if len(value)==0 then unusedBitCount must be 0
// - DER/CER require unused bits in the last byte to be zeroed
// - CER requires constructed form when contents length > 1000 (MaxCERSegmentSize)
//   For BIT STRING, "contents length" includes the unused-bit-count byte.
func (w *AsnWriter) WriteBitString(value []byte, unusedBitCount int, tag *Asn1Tag) error {
	// Tag selection / validation
	t := GetBitString() // UNIVERSAL 3, primitive
	if tag != nil {
		t = *tag
	}
	if t.TagClass() == TagClassUniversal {
		if t.TagValue != int(UniversalTagNumberBitString) {
			return newAsnContentError("")
		}
	}
	if t.IsConstructed() {
		// This API writes a primitive value; constructed tags are rejected like .NET does.
		return newAsnContentError("")
	}

	// Validate unusedBitCount and payload constraints
	if unusedBitCount < 0 || unusedBitCount > 7 {
		return newAsnContentError("")
	}
	if len(value) == 0 && unusedBitCount != 0 {
		return newAsnContentError("")
	}

	// DER/CER: ensure unused bits are zero in the last byte
	if w.ruleSet == AsnEncodingRulesDER || w.ruleSet == AsnEncodingRulesCER {
		if len(value) > 0 {
			last := value[len(value)-1]
			mask := byte((1 << uint(unusedBitCount)) - 1) // low unusedBitCount bits must be 0
			if (last & mask) != 0 {
				return newAsnContentError("")
			}
		}
	}

	// CER constructed rule for primitive string types when contents length > 1000.
	// For BIT STRING, contents length = 1 + len(value)
	contentLen := 1 + len(value)

	if w.ruleSet == AsnEncodingRulesCER && contentLen > MaxCERSegmentSize {
		constructed := t.AsConstructed()
		return w.writeConstructedCerBitString(constructed, value, unusedBitCount)
	}

	// Primitive encoding
	if err := w.writeTag(t); err != nil {
		return err
	}
	if err := w.writeLength(contentLen); err != nil {
		return err
	}

	// Write unused-bit-count byte
	if err := w.ensureWriteCapacity(contentLen); err != nil {
		return err
	}
	w.buf[w.offset] = byte(unusedBitCount)
	w.offset++

	// Write data
	if len(value) > 0 {
		copy(w.buf[w.offset:w.offset+len(value)], value)
		w.offset += len(value)
	}

	return nil
}

// WriteBitStringDefault writes a BIT STRING with unusedBitCount=0.
// (Convenience overload pattern present in .NET.)
func (w *AsnWriter) WriteBitStringDefault(value []byte, tag *Asn1Tag) error {
	return w.WriteBitString(value, 0, tag)
}

// CER constructed BIT STRING: constructed tag + indefinite length,
// then primitive BIT STRING segments, then EOC.
//
// Segmenting rule:
// - Each primitive segment's *contents* length must be <= 1000.
// - A primitive BIT STRING segment contents = 1 (unused-bit-count byte) + N data bytes.
// - Therefore each segment carries up to 999 data bytes.
// - All segments except the last must have unusedBitCount=0.
// - The last segment uses the caller-provided unusedBitCount.
//
// This matches how CER constructed encodings are typically emitted (and how dotnet/runtime does it).
func (w *AsnWriter) writeConstructedCerBitString(tag Asn1Tag, value []byte, unusedBitCount int) error {
	if !tag.IsConstructed() {
		return newAsnContentError("")
	}

	// Constructed BIT STRING tag + indefinite length
	if err := w.writeTag(tag); err != nil {
		return err
	}
	if err := w.writeLength(-1); err != nil {
		return err
	}

	// Primitive segment tag
	primTag := tag.AsPrimitive()

	// Each segment max data payload is 999 bytes (since 1 byte is for unusedBitCount).
	const maxSegmentData = MaxCERSegmentSize - 1

	remaining := value
	for len(remaining) > maxSegmentData {
		seg := remaining[:maxSegmentData]
		remaining = remaining[maxSegmentData:]

		// Segment: unusedBitCount must be 0 for non-final segments
		if err := w.writeTag(primTag); err != nil {
			return err
		}
		if err := w.writeLength(1 + len(seg)); err != nil {
			return err
		}
		if err := w.ensureWriteCapacity(1 + len(seg)); err != nil {
			return err
		}
		w.buf[w.offset] = 0 // unused bits for intermediate segments
		w.offset++
		copy(w.buf[w.offset:w.offset+len(seg)], seg)
		w.offset += len(seg)
	}

	// Final segment (may be empty if value was exact multiple, but CER requires at least one segment;
	// in that exact-multiple case remaining==0, we emit a 0-length final segment with the real unusedBitCount=0).
	finalUnused := unusedBitCount
	finalSeg := remaining

	if err := w.writeTag(primTag); err != nil {
		return err
	}
	if err := w.writeLength(1 + len(finalSeg)); err != nil {
		return err
	}
	if err := w.ensureWriteCapacity(1 + len(finalSeg)); err != nil {
		return err
	}
	w.buf[w.offset] = byte(finalUnused)
	w.offset++
	if len(finalSeg) > 0 {
		copy(w.buf[w.offset:w.offset+len(finalSeg)], finalSeg)
		w.offset += len(finalSeg)
	}

	// End-of-contents
	return w.writeEndOfContents()
}
