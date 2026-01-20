package asn1

import (
	"errors"
	"math/big"
)

const (
	oidMaxArcs        = 64
	oidMaxAllowedBits = 128
)

// WriteObjectIdentifier writes an OBJECT IDENTIFIER value.
// Port of System.Formats.Asn1.AsnWriter.WriteObjectIdentifier(string, Asn1Tag?).
func (w *AsnWriter) WriteObjectIdentifier(oid string, tag *Asn1Tag) error {
	if oid == "" {
		return errors.New("asn1: oid is empty")
	}

	t := GetObjectIdentifier()
	if tag != nil {
		t = *tag
	}

	// Tag must match expected UNIVERSAL rules if universal class (same check pattern as decoder).
	// For writer, we allow non-universal tags (e.g., context-specific) when explicitly provided.
	if t.TagClass() == TagClassUniversal && t.TagValue != int(UniversalTagNumberObjectIdentifier) {
		return errors.New("asn1: invalid universal tag for OBJECT IDENTIFIER")
	}
	if t.IsConstructed() {
		return newAsnContentError("")
	}

	encoded, err := encodeOidFromString(oid)
	if err != nil {
		return err
	}

	if err := w.writeTag(t); err != nil {
		return err
	}
	if err := w.writeLength(len(encoded)); err != nil {
		return err
	}

	if err := w.ensureWriteCapacity(len(encoded)); err != nil {
		return err
	}
	copy(w.buf[w.offset:w.offset+len(encoded)], encoded)
	w.offset += len(encoded)
	return nil
}

func encodeOidFromString(oid string) ([]byte, error) {
	// Parse dotted decimal arcs without strconv split allocations.
	// We build arcs as big.Int to support very large values, but enforce the same bounds as .NET.
	arcs, err := parseOidArcs(oid)
	if err != nil {
		return nil, err
	}

	if len(arcs) < 2 {
		return nil, newAsnContentError("")
	}
	if len(arcs) > oidMaxArcs {
		return nil, newAsnContentError("oid too big")
	}

	// Validate first arc: 0..2
	if arcs[0].Sign() < 0 {
		return nil, newAsnContentError("")
	}
	if arcs[0].Cmp(big.NewInt(2)) > 0 {
		return nil, newAsnContentError("")
	}

	// Validate second arc: 0..39 if first < 2, else any non-negative
	if arcs[1].Sign() < 0 {
		return nil, newAsnContentError("")
	}
	if arcs[0].Cmp(big.NewInt(2)) < 0 && arcs[1].Cmp(big.NewInt(39)) > 0 {
		return nil, newAsnContentError("")
	}

	// Fold first two arcs: (first*40 + second)
	firstSubID := new(big.Int).Mul(arcs[0], big.NewInt(40))
	firstSubID.Add(firstSubID, arcs[1])

	// Encode into base-128 subidentifiers
	// Minimum overall length is 1 in X.690; with 2 arcs we will have at least 1 byte.
	out := make([]byte, 0, len(oid)) // heuristic
	if err := appendBase128(out, firstSubID, &out); err != nil {
		return nil, err
	}

	for i := 2; i < len(arcs); i++ {
		if arcs[i].Sign() < 0 {
			return nil, newAsnContentError("")
		}
		if err := appendBase128(out, arcs[i], &out); err != nil {
			return nil, err
		}
	}

	// Final sanity
	if len(out) == 0 {
		return nil, newAsnContentError("")
	}
	return out, nil
}

func parseOidArcs(s string) ([]*big.Int, error) {
	// Accept only digits and dots, no spaces, no leading/trailing dot, no empty segments.
	if s == "" {
		return nil, newAsnContentError("")
	}

	arcs := make([]*big.Int, 0, 8)
	start := 0

	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if i == start {
				return nil, newAsnContentError("") // empty segment
			}

			seg := s[start:i]
			n, err := parseDecimalBigInt(seg)
			if err != nil {
				return nil, newAsnContentError("")
			}

			// Enforce the .NET “bit ceiling” concept (MaxAllowedBits=128).
			// This matches writer-side guardrails to prevent pathological arcs.
			if n.BitLen() > oidMaxAllowedBits {
				return nil, newAsnContentError("oid too big")
			}

			arcs = append(arcs, n)
			start = i + 1
		}
	}

	// If string ends with '.', start == len(s)+1 would have been caught by empty segment.
	if len(arcs) == 0 {
		return nil, newAsnContentError("")
	}

	return arcs, nil
}

func parseDecimalBigInt(seg string) (*big.Int, error) {
	// Reject leading '+'/'-' and non-digits.
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < '0' || c > '9' {
			return nil, errors.New("non-digit")
		}
	}
	// Reject leading zeros? .NET generally permits "0" and "00" as numeric, but OID strings are usually normalized.
	// We'll allow them (parity-friendly), since encoding normalizes anyway.

	n := new(big.Int)
	_, ok := n.SetString(seg, 10)
	if !ok {
		return nil, errors.New("bad int")
	}
	return n, nil
}

func appendBase128(_ []byte, value *big.Int, out *[]byte) error {
	// X.690 base-128 with continuation bits; minimal encoding.
	// Reject subidentifier that would start with 0x80 (i.e., value has no 7-bit payload?) is a decode rule.
	// For encoding, we just produce minimal form.
	if value.Sign() < 0 {
		return newAsnContentError("")
	}

	// Fast path: fits in uint64.
	if value.BitLen() <= 63 {
		v := value.Uint64()
		var tmp [10]byte
		n := 0

		tmp[n] = byte(v & 0x7F)
		n++
		v >>= 7
		for v != 0 {
			tmp[n] = byte(v & 0x7F)
			n++
			v >>= 7
		}

		// Write reversed with continuation bits.
		for i := n - 1; i >= 0; i-- {
			b := tmp[i]
			if i != 0 {
				b |= 0x80
			}
			*out = append(*out, b)
		}
		return nil
	}

	// Big path: repeated div/mod by 128.
	// This is minimal and deterministic.
	q := new(big.Int).Set(value)
	mod := new(big.Int)
	div := big.NewInt(128)

	// Gather 7-bit chunks in reverse.
	chunks := make([]byte, 0, (q.BitLen()+6)/7)
	for q.Sign() != 0 {
		q.DivMod(q, div, mod)
		chunks = append(chunks, byte(mod.Int64()&0x7F))
	}

	if len(chunks) == 0 {
		chunks = append(chunks, 0)
	}

	// Continuation bits except last byte.
	for i := len(chunks) - 1; i >= 0; i-- {
		b := chunks[i]
		if i != 0 {
			b |= 0x80
		}
		*out = append(*out, b)
	}
	return nil
}
