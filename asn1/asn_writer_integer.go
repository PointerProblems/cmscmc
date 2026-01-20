package asn1

import (
	"math/big"
)

// WriteInteger writes a signed INTEGER value (int64).
func (w *AsnWriter) WriteInteger(value int64, tag *Asn1Tag) error {
	var buf [9]byte
	n := encodeInt64TwosComplement(value, buf[:])

	return w.writeIntegerBytes(buf[9-n:], tag)
}

// WriteIntegerUint64 writes an unsigned INTEGER value (uint64).
// Note: ASN.1 INTEGER is signed; this encodes the value as non-negative.
func (w *AsnWriter) WriteIntegerUint64(value uint64, tag *Asn1Tag) error {
	var buf [9]byte
	n := encodeUint64TwosComplement(value, buf[:])

	return w.writeIntegerBytes(buf[9-n:], tag)
}

// WriteBigInteger writes a signed INTEGER value from big.Int.
func (w *AsnWriter) WriteBigInteger(value *big.Int, tag *Asn1Tag) error {
	if value == nil {
		return newAsnContentError("")
	}

	// big.Int.Bytes() returns the absolute value in big-endian form.
	mag := value.Bytes()

	var contents []byte

	if value.Sign() >= 0 {
		// Positive: ensure MSB is not interpreted as negative
		if len(mag) == 0 {
			contents = []byte{0}
		} else if mag[0]&0x80 != 0 {
			contents = make([]byte, len(mag)+1)
			copy(contents[1:], mag)
		} else {
			contents = mag
		}
	} else {
		// Negative: two’s complement
		contents = twosComplementBigInt(value)
	}

	return w.writeIntegerBytes(contents, tag)
}

// ---- Internal helpers ----

func (w *AsnWriter) writeIntegerBytes(contents []byte, tag *Asn1Tag) error {
	if len(contents) == 0 {
		return newAsnContentError("")
	}

	t := GetInteger()
	if tag != nil {
		t = *tag
	}

	// UNIVERSAL INTEGER must be primitive and tag value 2
	if t.TagClass() == TagClassUniversal {
		if t.TagValue != int(UniversalTagNumberInteger) {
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

// ---- Encoding primitives ----

// encodeInt64TwosComplement encodes a signed int64 into minimal two’s-complement big-endian form.
// Returns number of bytes written at the end of dst.
func encodeInt64TwosComplement(v int64, dst []byte) int {
	u := uint64(v)
	neg := v < 0

	for i := 8; i >= 1; i-- {
		dst[i] = byte(u)
		u >>= 8
	}

	// Minimal length: remove redundant sign-extension bytes
	start := 1
	for start < 8 {
		if neg {
			if dst[start] != 0xFF || (dst[start+1]&0x80) == 0 {
				break
			}
		} else {
			if dst[start] != 0x00 || (dst[start+1]&0x80) != 0 {
				break
			}
		}
		start++
	}

	return 9 - start
}

// encodeUint64TwosComplement encodes a uint64 into minimal ASN.1 INTEGER form.
// Adds a leading 0x00 if the MSB would otherwise imply a negative value.
func encodeUint64TwosComplement(v uint64, dst []byte) int {
	for i := 8; i >= 1; i-- {
		dst[i] = byte(v)
		v >>= 8
	}

	start := 1
	for start < 8 && dst[start] == 0 {
		start++
	}

	// If MSB is set, prepend 0x00
	if dst[start]&0x80 != 0 {
		dst[start-1] = 0
		start--
	}

	return 9 - start
}

// twosComplementBigInt computes minimal two’s-complement encoding of a negative big.Int.
func twosComplementBigInt(v *big.Int) []byte {
	// abs(v)
	mag := new(big.Int).Neg(v).Bytes()

	// Invert bits
	for i := range mag {
		mag[i] = ^mag[i]
	}

	// Add 1
	for i := len(mag) - 1; i >= 0; i-- {
		mag[i]++
		if mag[i] != 0 {
			break
		}
	}

	// Ensure MSB indicates negative
	if mag[0]&0x80 == 0 {
		out := make([]byte, len(mag)+1)
		out[0] = 0xFF
		copy(out[1:], mag)
		return out
	}

	return mag
}
