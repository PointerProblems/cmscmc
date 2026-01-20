package asn1

import (
	"bytes"
	"errors"
	"fmt"
)

// AsnWriter is a writer for BER/CER/DER ASN.1 data.
// Port of System.Formats.Asn1.AsnWriter (core file: AsnWriter.cs).
type AsnWriter struct {
	ruleSet AsnEncodingRules

	buf    []byte
	offset int

	stack []stackFrame

	// .NET 9+ encode callback safety gate; kept for parity.
	encodeDepth int
}

// NewAsnWriter creates a new writer with a given encoding ruleset.
func NewAsnWriter(ruleSet AsnEncodingRules) (*AsnWriter, error) {
	if ruleSet != AsnEncodingRulesBER && ruleSet != AsnEncodingRulesCER && ruleSet != AsnEncodingRulesDER {
		return nil, fmt.Errorf("asn1: invalid ruleset: %v", ruleSet)
	}

	return &AsnWriter{ruleSet: ruleSet}, nil
}

// NewAsnWriterWithCapacity creates a new writer with ruleset and initial capacity.
func NewAsnWriterWithCapacity(ruleSet AsnEncodingRules, initialCapacity int) (*AsnWriter, error) {
	w, err := NewAsnWriter(ruleSet)
	if err != nil {
		return nil, err
	}
	if initialCapacity < 0 {
		return nil, fmt.Errorf("asn1: initialCapacity must be non-negative")
	}
	if initialCapacity > 0 {
		w.buf = make([]byte, initialCapacity)
	}
	return w, nil
}

// RuleSet returns the encoding rules in use by this writer.
func (w *AsnWriter) RuleSet() AsnEncodingRules { return w.ruleSet }

// Reset clears data without releasing the buffer.
func (w *AsnWriter) Reset() error {
	if w.encodeDepth != 0 {
		return errors.New("asn1: modifying while encoding")
	}
	if w.offset > 0 && w.buf != nil {
		for i := 0; i < w.offset; i++ {
			w.buf[i] = 0
		}
		w.offset = 0
		w.stack = w.stack[:0]
	}
	return nil
}

// GetEncodedLength returns the number of bytes that would be written by TryEncode/Encode.
func (w *AsnWriter) GetEncodedLength() (int, error) {
	if len(w.stack) != 0 {
		return 0, errors.New("asn1: encode unbalanced stack")
	}
	return w.offset, nil
}

// TryEncode writes the encoded data to destination if it fits.
func (w *AsnWriter) TryEncode(destination []byte) (int, bool, error) {
	if len(w.stack) != 0 {
		return 0, false, errors.New("asn1: encode unbalanced stack")
	}

	if len(destination) < w.offset {
		return 0, false, nil
	}
	if w.offset == 0 {
		return 0, true, nil
	}

	copy(destination, w.buf[:w.offset])
	return w.offset, true, nil
}

// EncodeTo writes into destination or returns an error if too small.
func (w *AsnWriter) EncodeTo(destination []byte) (int, error) {
	n, ok, err := w.TryEncode(destination)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("asn1: destination too short")
	}
	return n, nil
}

// Encode returns a precisely-sized copy of the encoded output.
func (w *AsnWriter) Encode() ([]byte, error) {
	if len(w.stack) != 0 {
		return nil, errors.New("asn1: encode unbalanced stack")
	}
	if w.offset == 0 {
		return []byte{}, nil
	}
	out := make([]byte, w.offset)
	copy(out, w.buf[:w.offset])
	return out, nil
}

func (w *AsnWriter) encodeAsSlice() ([]byte, error) {
	if len(w.stack) != 0 {
		return nil, errors.New("asn1: encode unbalanced stack")
	}
	if w.offset == 0 {
		return []byte{}, nil
	}
	return w.buf[:w.offset], nil
}

// EncodedValueEquals compares the pending encoded output with other.
func (w *AsnWriter) EncodedValueEquals(other []byte) (bool, error) {
	enc, err := w.encodeAsSlice()
	if err != nil {
		return false, err
	}
	return bytes.Equal(enc, other), nil
}

// EncodedValueEqualsWriter compares this writer output with another writer.
func (w *AsnWriter) EncodedValueEqualsWriter(other *AsnWriter) (bool, error) {
	if other == nil {
		return false, errors.New("asn1: other is nil")
	}
	a, err := w.encodeAsSlice()
	if err != nil {
		return false, err
	}
	b, err := other.encodeAsSlice()
	if err != nil {
		return false, err
	}
	return bytes.Equal(a, b), nil
}

func (w *AsnWriter) ensureWriteCapacity(pendingCount int) error {
	if pendingCount < 0 {
		return errors.New("asn1: overflow")
	}
	if w.encodeDepth != 0 {
		return errors.New("asn1: modifying while encoding")
	}

	if w.buf == nil || (len(w.buf)-w.offset) < pendingCount {
		const blockSize = 1024
		need := w.offset + pendingCount
		blocks := (need + (blockSize - 1)) / blockSize
		newLen := blockSize * blocks

		old := w.buf
		w.buf = make([]byte, newLen)
		if old != nil && w.offset > 0 {
			copy(w.buf[:w.offset], old[:w.offset])
			// Clear old data like .NET does (for pooling safety); Go GC makes this less critical.
			for i := 0; i < w.offset; i++ {
				old[i] = 0
			}
		}
	}
	return nil
}

func (w *AsnWriter) writeTag(tag Asn1Tag) error {
	spaceRequired := tag.CalculateEncodedSize()
	if err := w.ensureWriteCapacity(spaceRequired); err != nil {
		return err
	}

	tmp := w.buf[w.offset : w.offset+spaceRequired]
	n, ok := tag.TryEncode(tmp)
	if !ok || n != spaceRequired {
		return errors.New("asn1: tag encoding failed")
	}

	w.offset += spaceRequired
	return nil
}

// T-REC-X.690 sec 8.1.3
func (w *AsnWriter) writeLength(length int) error {
	const multiByteMarker = 0x80

	// Indefinite form (8.1.3.6)
	if length == -1 {
		if err := w.ensureWriteCapacity(1); err != nil {
			return err
		}
		w.buf[w.offset] = multiByteMarker
		w.offset++
		return nil
	}

	if length < 0 {
		return errors.New("asn1: negative length")
	}

	// Short form (8.1.3.3 / 8.1.3.4)
	if length < multiByteMarker {
		if err := w.ensureWriteCapacity(1 + length); err != nil {
			return err
		}
		w.buf[w.offset] = byte(length)
		w.offset++
		return nil
	}

	// Long form (8.1.3.5)
	lengthLength := getEncodedLengthSubsequentByteCount(length)

	if err := w.ensureWriteCapacity(lengthLength + 1 + length); err != nil {
		return err
	}

	w.buf[w.offset] = byte(multiByteMarker | lengthLength)

	idx := w.offset + lengthLength
	remaining := length

	for {
		w.buf[idx] = byte(remaining)
		remaining >>= 8
		idx--
		if remaining <= 0 {
			break
		}
	}

	// idx == w.offset
	w.offset += lengthLength + 1
	return nil
}

// T-REC-X.690 sec 8.1.3.5
func getEncodedLengthSubsequentByteCount(length int) int {
	if length < 0 {
		panic("overflow")
	}
	if length <= 0x7F {
		return 0
	}
	if length <= 0xFF {
		return 1
	}
	if length <= 0xFFFF {
		return 2
	}
	if length <= 0x00FFFFFF {
		return 3
	}
	return 4
}

// CopyTo writes this writer's single top-level value into destination (as encoded value).
func (w *AsnWriter) CopyTo(destination *AsnWriter) error {
	if destination == nil {
		return errors.New("asn1: destination is nil")
	}

	enc, err := w.encodeAsSlice()
	if err != nil {
		return err
	}

	if err := destination.WriteEncodedValue(enc); err != nil {
		// .NET wraps ArgumentException into InvalidOperationException; Go just returns a typed error.
		return fmt.Errorf("asn1: copy failed: %w", err)
	}
	return nil
}

// WriteEncodedValue writes a single already-encoded value, validating it under the current ruleset.
func (w *AsnWriter) WriteEncodedValue(value []byte) error {
	consumed, ok := tryReadEncodedValue(value, w.ruleSet)
	if !ok || consumed != len(value) {
		return fmt.Errorf("asn1: encoded value must contain exactly one value")
	}

	if err := w.ensureWriteCapacity(len(value)); err != nil {
		return err
	}
	copy(w.buf[w.offset:], value)
	w.offset += len(value)
	return nil
}

// T-REC-X.690 sec 8.1.5
func (w *AsnWriter) writeEndOfContents() error {
	if err := w.ensureWriteCapacity(2); err != nil {
		return err
	}
	w.buf[w.offset] = 0
	w.buf[w.offset+1] = 0
	w.offset += 2
	return nil
}

// ---- Push/Pop infrastructure (core) ----

func (w *AsnWriter) pushTag(tag Asn1Tag, tagType UniversalTagNumber) (Scope, error) {
	if !tag.IsConstructed() {
		return Scope{}, errors.New("asn1: pushTag requires constructed tag")
	}

	if err := w.writeTag(tag); err != nil {
		return Scope{}, err
	}

	frame := stackFrame{Tag: tag, Offset: w.offset, ItemType: tagType}
	w.stack = append(w.stack, frame)

	// Indefinite length placeholder; fixed in popTag (or left indefinite for CER constructed).
	if err := w.writeLength(-1); err != nil {
		return Scope{}, err
	}

	return Scope{writer: w, frame: frame, depth: len(w.stack)}, nil
}

func (w *AsnWriter) popTag(tag Asn1Tag, tagType UniversalTagNumber, sortContents bool) error {
	if len(w.stack) == 0 {
		return errors.New("asn1: pop wrong tag")
	}

	top := w.stack[len(w.stack)-1]
	if !tag.IsConstructed() {
		return errors.New("asn1: popTag requires constructed tag")
	}
	if !top.Tag.Equals(tag) || top.ItemType != tagType {
		return errors.New("asn1: pop wrong tag")
	}

	// Pop
	w.stack = w.stack[:len(w.stack)-1]

	lenOffset := top.Offset // points to where length byte begins (immediately after tag)
	if sortContents {
		// Only for SetOf
		sortContentsInPlace(w.buf, lenOffset+1, w.offset)
	}

	// CER: constructed types use indefinite (except OCTET STRING special handling)
	if w.ruleSet == AsnEncodingRulesCER && tagType != UniversalTagNumberOctetString {
		return w.writeEndOfContents()
	}

	containedLength := w.offset - 1 - lenOffset
	if containedLength < 0 {
		return errors.New("asn1: invalid contained length")
	}
	start := lenOffset + 1

	// OCTET STRING special case (CER constructed segments)
	if tagType == UniversalTagNumberOctetString {
		if w.ruleSet != AsnEncodingRulesCER || containedLength <= MaxCERSegmentSize {
			// Replace tag with primitive (overwrite the tag bytes; length encoding unchanged by P/C).
			tagLen := tag.CalculateEncodedSize()
			primitive := tag.AsPrimitive()
			tmp := make([]byte, tagLen)
			if n, ok := primitive.TryEncode(tmp); !ok || n != tagLen {
				return errors.New("asn1: failed to encode primitive octetstring tag")
			}
			copy(w.buf[lenOffset-tagLen:lenOffset], tmp)
			// Continue with definite length fixup below.
		} else {
			fullSegments := containedLength / MaxCERSegmentSize
			lastSegmentSize := containedLength % MaxCERSegmentSize

			requiredPadding :=
				4*fullSegments +
					(2 + getEncodedLengthSubsequentByteCount(lastSegmentSize))

			// Ensure space for padding + end-of-contents.
			if err := w.ensureWriteCapacity(requiredPadding + 2); err != nil {
				return err
			}

			// Shift content forward to make room for segment headers.
			src := w.buf[start : start+containedLength]
			destStart := start + requiredPadding
			copy(w.buf[destStart:destStart+containedLength], src)

			expectedEnd := start + containedLength + requiredPadding + 2

			// Reset offset to before the tag, then rewrite constructed CER octet string.
			w.offset = lenOffset - tag.CalculateEncodedSize()
			if err := w.writeConstructedCerOctetString(tag, w.buf[destStart:destStart+containedLength]); err != nil {
				return err
			}
			if w.offset != expectedEnd {
				return errors.New("asn1: constructed CER octet string length mismatch")
			}
			return nil
		}
	}

	shiftSize := getEncodedLengthSubsequentByteCount(containedLength)

	// Best case: one-byte definite length
	if shiftSize == 0 {
		w.buf[lenOffset] = byte(containedLength)
		return nil
	}

	// Need to shift content forward to make room for extra length bytes.
	if err := w.ensureWriteCapacity(shiftSize); err != nil {
		return err
	}

	// Forward-overlapped safe copy (Go copy handles overlap correctly for slices).
	copy(w.buf[start+shiftSize:start+shiftSize+containedLength], w.buf[start:start+containedLength])

	// Write length at lenOffset, with w.offset temporarily set like .NET.
	tmpEnd := w.offset
	w.offset = lenOffset
	if err := w.writeLength(containedLength); err != nil {
		return err
	}
	// Restore end, adjusted by shiftSize.
	w.offset = tmpEnd + shiftSize
	return nil
}

// writeConstructedCerOctetString writes a constructed OCTET STRING with CER segmentation.
func (w *AsnWriter) writeConstructedCerOctetString(tag Asn1Tag, content []byte) error {
	if !tag.IsConstructed() {
		return errors.New("asn1: CER octet string requires constructed tag")
	}

	// Constructed OCTET STRING tag, indefinite length
	if err := w.writeTag(tag); err != nil {
		return err
	}
	if err := w.writeLength(-1); err != nil {
		return err
	}

	// Write primitive octet-string segments (each definite length <= 1000).
	primTag := tag.AsPrimitive()

	for len(content) > 0 {
		n := MaxCERSegmentSize
		if len(content) < n {
			n = len(content)
		}
		if err := w.writeTag(primTag); err != nil {
			return err
		}
		if err := w.writeLength(n); err != nil {
			return err
		}
		if err := w.ensureWriteCapacity(n); err != nil {
			return err
		}
		copy(w.buf[w.offset:w.offset+n], content[:n])
		w.offset += n
		content = content[n:]
	}

	return w.writeEndOfContents()
}

// ---- Public Push/Pop for the core types referenced by Scope ----

func (w *AsnWriter) PushSequence(tag Asn1Tag) (Scope, error) {
	// If caller wants default UNIVERSAL SEQUENCE, they can pass GetSequence().
	return w.pushTag(tag, UniversalTagNumberSequence)
}

func (w *AsnWriter) PopSequence(tag Asn1Tag) error {
	return w.popTag(tag, UniversalTagNumberSequence, false)
}

func (w *AsnWriter) PushSetOf(tag Asn1Tag) (Scope, error) {
	return w.pushTag(tag, UniversalTagNumberSetOf)
}

func (w *AsnWriter) PopSetOf(tag Asn1Tag) error {
	// sortContents is required for DER/CER; .NET sorts unconditionally for SetOf upon pop.
	return w.popTag(tag, UniversalTagNumberSetOf, true)
}

func (w *AsnWriter) PushOctetString(tag Asn1Tag) (Scope, error) {
	return w.pushTag(tag, UniversalTagNumberOctetString)
}

func (w *AsnWriter) PopOctetString(tag Asn1Tag) error {
	return w.popTag(tag, UniversalTagNumberOctetString, false)
}

// ---- Scope (Dispose auto-pop) ----

// Scope represents a pushed ASN.1 scope.
// Disposing auto-pops the corresponding Push* (Sequence/SetOf/OctetString).
type Scope struct {
	writer *AsnWriter
	frame  stackFrame
	depth  int
}

func (s Scope) Dispose() error {
	if s.writer == nil || len(s.writer.stack) == 0 {
		return nil
	}

	// If the top is exactly the frame captured, pop it.
	top := s.writer.stack[len(s.writer.stack)-1]
	if top.Equals(s.frame) {
		switch s.frame.ItemType {
		case UniversalTagNumberSetOf:
			return s.writer.PopSetOf(s.frame.Tag)
		case UniversalTagNumberSequence:
			return s.writer.PopSequence(s.frame.Tag)
		case UniversalTagNumberOctetString:
			return s.writer.PopOctetString(s.frame.Tag)
		default:
			return errors.New("asn1: scope has unsupported item type")
		}
	}

	// If more frames were pushed under this scope and not popped, report imbalance like .NET.
	if len(s.writer.stack) > s.depth {
		for _, f := range s.writer.stack {
			if f.Equals(s.frame) {
				return errors.New("asn1: pop wrong tag")
			}
		}
	}

	return nil
}

type stackFrame struct {
	Tag      Asn1Tag
	Offset   int
	ItemType UniversalTagNumber
}

func (f stackFrame) Equals(o stackFrame) bool {
	return f.Tag.Equals(o.Tag) && f.Offset == o.Offset && f.ItemType == o.ItemType
}

// ---- SET OF sorting (DER/CER canonical order) ----

// sortContentsInPlace sorts BER-encoded values in buffer[start:end] by their encoded bytes.
// Stable by original position for equal values (same as .NET "lowest index wins").
func sortContentsInPlace(buffer []byte, start, end int) {
	if end < start {
		return
	}
	ln := end - start
	if ln == 0 {
		return
	}

	// Identify encoded value boundaries by reading tag+length and skipping value content.
	type seg struct {
		off int
		len int
	}
	var segs []seg

	pos := start
	for pos < end {
		n, ok := tryReadEncodedValue(buffer[pos:end], AsnEncodingRulesBER)
		if !ok || n <= 0 || pos+n > end {
			// If this happens, caller produced invalid contents; keep behavior conservative.
			return
		}
		segs = append(segs, seg{off: pos, len: n})
		pos += n
	}

	if len(segs) <= 1 {
		return
	}

	// Sort by lexicographic compare of encoded bytes, stable by original offset.
	less := func(i, j int) bool {
		a := buffer[segs[i].off : segs[i].off+segs[i].len]
		b := buffer[segs[j].off : segs[j].off+segs[j].len]
		cmp := bytes.Compare(a, b)
		if cmp == 0 {
			return segs[i].off < segs[j].off
		}
		return cmp < 0
	}

	// Simple stable insertion sort (small N typical). Replace with sort.SliceStable if you want.
	for i := 1; i < len(segs); i++ {
		for j := i; j > 0 && less(j, j-1); j-- {
			segs[j], segs[j-1] = segs[j-1], segs[j]
		}
	}

	tmp := make([]byte, ln)
	writePos := 0
	for _, s := range segs {
		copy(tmp[writePos:writePos+s.len], buffer[s.off:s.off+s.len])
		writePos += s.len
	}
	copy(buffer[start:end], tmp)
}

// ---- Encoded value validation used by WriteEncodedValue ----

// tryReadEncodedValue validates and returns the number of bytes consumed for exactly one encoded value.
// It checks tag+length syntax and that the value bytes are present.
// This is a minimal equivalent to AsnDecoder.TryReadEncodedValue for writer-side validation.
func tryReadEncodedValue(input []byte, ruleSet AsnEncodingRules) (consumed int, ok bool) {
	if len(input) == 0 {
		return 0, false
	}

	// Tag
	_, tagLen, err := DecodeAsn1Tag(input)
	if err != nil || tagLen <= 0 {
		return 0, false
	}
	if tagLen > len(input) {
		return 0, false
	}

	// Length
	if tagLen == len(input) {
		return 0, false
	}

	decoded, lenLen, ok := TryDecodeLength(input[tagLen:], ruleSet)
	if !ok {
		return 0, false
	}

	totalHeader := tagLen + lenLen

	var length int
	indefinite := false
	if decoded == nil {
		indefinite = true
		length = 0
	} else {
		length = *decoded
	}

	if !indefinite {
		if length < 0 {
			return 0, false
		}
		if totalHeader+length > len(input) {
			return 0, false
		}
		return totalHeader + length, true
	}

	// Indefinite: scan for end-of-contents (00 00) after full sub-values (constructed types),
	// but for writer validation we only need syntactic correctness.
	// We require at least EOC present.
	pos := totalHeader
	for {
		if pos+2 <= len(input) && input[pos] == 0x00 && input[pos+1] == 0x00 {
			return pos + 2, true
		}
		n, ok2 := tryReadEncodedValue(input[pos:], AsnEncodingRulesBER)
		if !ok2 || n <= 0 {
			return 0, false
		}
		pos += n
		if pos > len(input) {
			return 0, false
		}
	}
}

// removed duplicate decodeLength; writer now uses TryDecodeLength in asn_decoder.go
