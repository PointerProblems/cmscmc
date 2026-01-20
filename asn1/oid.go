package asn1

import (
	"fmt"
)

// ObjectIdentifier is a minimal OID representation for writer purposes.
type ObjectIdentifier []int

func (oid ObjectIdentifier) Validate() error {
	if len(oid) < 2 {
		return fmt.Errorf("asn1: oid must have at least 2 arcs")
	}
	if oid[0] < 0 || oid[0] > 2 {
		return fmt.Errorf("asn1: oid arc0 must be 0..2")
	}
	if oid[1] < 0 {
		return fmt.Errorf("asn1: oid arc1 must be >= 0")
	}
	if oid[0] < 2 && oid[1] > 39 {
		return fmt.Errorf("asn1: oid arc1 must be <= 39 when arc0 is 0 or 1")
	}
	for i := 2; i < len(oid); i++ {
		if oid[i] < 0 {
			return fmt.Errorf("asn1: oid arc%d must be >= 0", i)
		}
	}
	return nil
}

// encodeBase128 appends base-128 encoding of v to dst.
func encodeBase128(dst []byte, v int) ([]byte, error) {
	if v < 0 {
		return nil, fmt.Errorf("asn1: base128 value must be non-negative")
	}
	// At least one byte.
	var tmp [10]byte
	i := len(tmp)

	tmp[i-1] = byte(v & 0x7F)
	i--
	v >>= 7

	for v > 0 {
		tmp[i-1] = byte((v & 0x7F) | 0x80)
		i--
		v >>= 7
	}

	return append(dst, tmp[i:]...), nil
}

func (oid ObjectIdentifier) EncodeDER() ([]byte, error) {
	if err := oid.Validate(); err != nil {
		return nil, err
	}

	// First byte: (arc0 * 40) + arc1
	first := oid[0]*40 + oid[1]
	out := make([]byte, 0, 8)
	var err error
	out, err = encodeBase128(out, first)
	if err != nil {
		return nil, err
	}

	for i := 2; i < len(oid); i++ {
		out, err = encodeBase128(out, oid[i])
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
