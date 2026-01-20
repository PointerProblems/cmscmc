package asn1

import (
	"math/big"
)

// WriteEnumerated writes an ENUMERATED value from a signed int64.
// ASN.1 ENUMERATED uses INTEGER encoding rules but a different UNIVERSAL tag (10).
func (w *AsnWriter) WriteEnumerated(value int64, tag *Asn1Tag) error {
	var buf [9]byte
	n := encodeInt64TwosComplement(value, buf[:])
	return w.writeEnumeratedBytes(buf[9-n:], tag)
}

// WriteEnumeratedUint64 writes an ENUMERATED value from an unsigned uint64.
// Note: ENUMERATED is conceptually non-negative in most schemas; encoding is still INTEGER-style.
// This encodes as a non-negative INTEGER with required 0x00 padding when MSB would be set.
func (w *AsnWriter) WriteEnumeratedUint64(value uint64, tag *Asn1Tag) error {
	var buf [9]byte
	n := encodeUint64TwosComplement(value, buf[:])
	return w.writeEnumeratedBytes(buf[9-n:], tag)
}

// WriteEnumeratedBigInt writes an ENUMERATED value from big.Int.
// Matches .NET behavior: content is minimal two’s complement big-endian, tag is UNIVERSAL 10 (or overridden).
func (w *AsnWriter) WriteEnumeratedBigInt(value *big.Int, tag *Asn1Tag) error {
	if value == nil {
		return newAsnContentError("")
	}

	var contents []byte

	if value.Sign() >= 0 {
		mag := value.Bytes()
		if len(mag) == 0 {
			contents = []byte{0}
		} else if mag[0]&0x80 != 0 {
			contents = make([]byte, len(mag)+1)
			copy(contents[1:], mag)
		} else {
			contents = mag
		}
	} else {
		contents = twosComplementBigInt(value)
	}

	return w.writeEnumeratedBytes(contents, tag)
}

// ---- internal ----

func (w *AsnWriter) writeEnumeratedBytes(contents []byte, tag *Asn1Tag) error {
	if len(contents) == 0 {
		return newAsnContentError("")
	}

	// Default tag: UNIVERSAL ENUMERATED (10), primitive.
	t := GetEnumerated()
	if tag != nil {
		t = *tag
	}

	// Enforce correct UNIVERSAL tag if universal class.
	if t.TagClass() == TagClassUniversal {
		if t.TagValue != int(UniversalTagNumberEnumerated) {
			return newAsnContentError("")
		}
	}
	if t.IsConstructed() {
		return newAsnContentError("")
	}

	if err := w.writeTag(t); err != nil {
		return err
	}
	if err := w.writeLength(len(contents)); err != nil {
		return err
	}
	if err := w.ensureWriteCapacity(len(contents)); err != nil {
		return err
	}

	copy(w.buf[w.offset:w.offset+len(contents)], contents)
	w.offset += len(contents)
	return nil
}
