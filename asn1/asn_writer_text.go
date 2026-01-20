package asn1

import (
	"unicode/utf16"
	"unicode/utf8"
)

// ---- Public writer APIs ----

func (w *AsnWriter) WriteIA5String(s string, tag *Asn1Tag) error {
	// IA5String is 7-bit ASCII only.
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7F {
			return newAsnContentError("")
		}
	}
	t := GetIA5String()
	if tag != nil {
		t = *tag
	}
	return w.writeCharacterStringEncoded(t, []byte(s), splitNone)
}

func (w *AsnWriter) WritePrintableString(s string, tag *Asn1Tag) error {
	// X.680 PrintableString character set
	for i := 0; i < len(s); i++ {
		if !isPrintableStringChar(s[i]) {
			return newAsnContentError("")
		}
	}
	t := GetPrintableString()
	if tag != nil {
		t = *tag
	}
	return w.writeCharacterStringEncoded(t, []byte(s), splitNone)
}

func (w *AsnWriter) WriteUTF8String(s string, tag *Asn1Tag) error {
	// Ensure it's valid UTF-8 (Go strings are UTF-8, but can be ill-formed if constructed unsafely).
	if !utf8.ValidString(s) {
		return newAsnContentError("")
	}
	t := GetUTF8String()
	if tag != nil {
		t = *tag
	}
	enc := []byte(s)
	return w.writeCharacterStringEncoded(t, enc, splitUTF8)
}

func (w *AsnWriter) WriteBMPString(s string, tag *Asn1Tag) error {
	// BMPString: UCS-2/UTF-16BE without surrogate pairs.
	// .NET rejects surrogate code points.
	// Encode each rune; reject >0xFFFF or surrogate range.
	runes := []rune(s)

	// Preflight: reject invalid
	for _, r := range runes {
		if r > 0xFFFF {
			return newAsnContentError("")
		}
		if r >= 0xD800 && r <= 0xDFFF {
			return newAsnContentError("")
		}
	}

	// Encode to UTF-16BE bytes.
	enc := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		u := uint16(r)
		enc = append(enc, byte(u>>8), byte(u))
	}

	t := GetBMPString()
	if tag != nil {
		t = *tag
	}
	return w.writeCharacterStringEncoded(t, enc, splitBMP)
}

// ---- Internal: generic character string write w/ CER handling ----

type splitMode int

const (
	splitNone splitMode = iota
	splitUTF8
	splitBMP
)

func (w *AsnWriter) writeCharacterStringEncoded(tag Asn1Tag, encoded []byte, mode splitMode) error {
	// Tag validation for universal class
	if tag.TagClass() == TagClassUniversal {
		// Must be one of the known string universal tags; in .NET this is enforced by choosing the right Asn1Tag factory.
		// We'll just require primitive (and let tag value pass through).
	}
	if tag.IsConstructed() {
		// API writes primitive value; constructed tag not allowed here.
		return newAsnContentError("")
	}

	// CER rule: primitive string types must be constructed if > 1000 bytes (contents length).
	if w.ruleSet == AsnEncodingRulesCER && len(encoded) > MaxCERSegmentSize {
		constructed := tag.AsConstructed()
		return w.writeConstructedCerCharacterString(constructed, tag.AsPrimitive(), encoded, mode)
	}

	// Primitive
	if err := w.writeTag(tag); err != nil {
		return err
	}
	if err := w.writeLength(len(encoded)); err != nil {
		return err
	}
	if len(encoded) == 0 {
		return nil
	}
	if err := w.ensureWriteCapacity(len(encoded)); err != nil {
		return err
	}
	copy(w.buf[w.offset:w.offset+len(encoded)], encoded)
	w.offset += len(encoded)
	return nil
}

func (w *AsnWriter) writeConstructedCerCharacterString(constructed Asn1Tag, primitive Asn1Tag, encoded []byte, mode splitMode) error {
	if !constructed.IsConstructed() {
		return newAsnContentError("")
	}

	// Outer: constructed + indefinite length
	if err := w.writeTag(constructed); err != nil {
		return err
	}
	if err := w.writeLength(-1); err != nil {
		return err
	}

	// Segment size: <= 1000 content octets each
	remain := encoded

	for len(remain) > 0 {
		chunk := remain
		if len(chunk) > MaxCERSegmentSize {
			chunk = remain[:MaxCERSegmentSize]
		}

		// Adjust chunk boundaries for UTF8/BMP so we don't split in invalid positions.
		switch mode {
		case splitUTF8:
			chunk = adjustUTF8Chunk(remain, MaxCERSegmentSize)
		case splitBMP:
			chunk = adjustBMPChunk(remain, MaxCERSegmentSize)
		default:
			// splitNone: leave as-is
		}

		// Primitive segment TLV
		if err := w.writeTag(primitive); err != nil {
			return err
		}
		if err := w.writeLength(len(chunk)); err != nil {
			return err
		}
		if err := w.ensureWriteCapacity(len(chunk)); err != nil {
			return err
		}
		copy(w.buf[w.offset:w.offset+len(chunk)], chunk)
		w.offset += len(chunk)

		remain = remain[len(chunk):]
	}

	// End-of-contents
	return w.writeEndOfContents()
}

// ---- Validation helpers ----

func isPrintableStringChar(b byte) bool {
	// PrintableString allowed:
	// A-Z a-z 0-9 SPACE ' ( ) + , - . / : = ?
	switch {
	case b >= 'A' && b <= 'Z':
		return true
	case b >= 'a' && b <= 'z':
		return true
	case b >= '0' && b <= '9':
		return true
	}
	switch b {
	case ' ', '\'', '(', ')', '+', ',', '-', '.', '/', ':', '=', '?':
		return true
	default:
		return false
	}
}

// ---- Chunk adjusters for CER segmentation ----

func adjustUTF8Chunk(data []byte, max int) []byte {
	if len(data) <= max {
		return data
	}
	// Back up from max until we’re at a valid rune boundary.
	// utf8.FullRune requires enough bytes; we’ll just find a boundary that makes prefix valid UTF-8.
	n := max
	for n > 0 && (data[n]&0xC0) == 0x80 {
		n--
	}
	if n == 0 {
		// Worst case: emit a single byte and let downstream fail; but we prefer to be conservative.
		return data[:1]
	}
	// Ensure prefix is valid; if not, shrink further.
	for n > 0 && !utf8.Valid(data[:n]) {
		n--
		for n > 0 && (data[n]&0xC0) == 0x80 {
			n--
		}
	}
	if n == 0 {
		return data[:1]
	}
	return data[:n]
}

func adjustBMPChunk(data []byte, max int) []byte {
	if len(data) <= max {
		return data
	}
	// BMPString is 2-byte units; never split odd.
	n := max
	if n%2 == 1 {
		n--
	}
	if n == 0 {
		// must emit at least one unit (2 bytes)
		return data[:2]
	}
	return data[:n]
}

// (placeholder to silence unused import if you later extend BMP logic)
var _ = utf16.Encode
