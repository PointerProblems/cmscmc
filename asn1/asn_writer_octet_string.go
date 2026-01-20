package asn1

// WriteOctetString writes an OCTET STRING value.
// Port of System.Formats.Asn1.AsnWriter.WriteOctetString(ReadOnlySpan<byte>, Asn1Tag?).
func (w *AsnWriter) WriteOctetString(value []byte, tag *Asn1Tag) error {
	t := GetOctetString() // UNIVERSAL 4, primitive
	if tag != nil {
		t = *tag
	}

	// If UNIVERSAL, enforce correct tag value.
	if t.TagClass() == TagClassUniversal {
		if t.TagValue != int(UniversalTagNumberOctetString) {
			return newAsnContentError("")
		}
	}

	// Caller might provide a constructed tag (context-specific wrapper). For OCTET STRING,
	// the writer API corresponds to the primitive value. .NET rejects constructed here.
	if t.IsConstructed() {
		return newAsnContentError("")
	}

	// CER requires constructed form for primitive string types when length > 1000.
	// For OCTET STRING, this means a constructed, indefinite-length wrapper with primitive segments.
	if w.ruleSet == AsnEncodingRulesCER && len(value) > MaxCERSegmentSize {
		constructed := t.AsConstructed()
		return w.writeConstructedCerOctetString(constructed, value)
	}

	// Primitive form (BER/DER always; CER when <= 1000).
	if err := w.writeTag(t); err != nil {
		return err
	}
	if err := w.writeLength(len(value)); err != nil {
		return err
	}
	if len(value) == 0 {
		return nil
	}

	if err := w.ensureWriteCapacity(len(value)); err != nil {
		return err
	}
	copy(w.buf[w.offset:w.offset+len(value)], value)
	w.offset += len(value)
	return nil
}

// WriteOctetStringEncodedValue writes an OCTET STRING whose contents are already encoded bytes.
// This is a convenience commonly used in CMS/CMC layering.
func (w *AsnWriter) WriteOctetStringEncodedValue(encoded []byte, tag *Asn1Tag) error {
	// This is equivalent to WriteOctetString, since OCTET STRING contents are raw octets.
	return w.WriteOctetString(encoded, tag)
}
