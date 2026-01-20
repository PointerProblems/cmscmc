package asn1

import (
	"math/big"
)

// ReadObjectIdentifier reads an OBJECT IDENTIFIER value from source under ruleSet,
// validating expectedTag if provided, and returns dotted-decimal string plus bytes consumed.
//
// Port of System.Formats.Asn1.AsnDecoder.ReadObjectIdentifier.
func ReadObjectIdentifier(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (string, int, error) {
	tag := GetObjectIdentifier() // UNIVERSAL 6, primitive
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getPrimitiveContentSpan(source, ruleSet, tag, UniversalTagNumberObjectIdentifier)
	if err != nil {
		return "", 0, err
	}

	// Optional well-known OID lookup (matches the #if NET fast-path)
	// Wire this up later (e.g., from a generated map).
	if s, ok := wellKnownOidLookup(contents); ok {
		return s, consumed, nil
	}

	s, err := readObjectIdentifierContents(contents)
	if err != nil {
		return "", 0, err
	}
	return s, consumed, nil
}

// ---- Internal: well-known OID lookup hook ----
//
// In dotnet/runtime this is WellKnownOids.GetValue(contents) under #if NET.
// Keep it as an overridable hook to avoid forcing a large map here.
func wellKnownOidLookup(_ []byte) (string, bool) { return "", false }

// readObjectIdentifierContents corresponds to private static string ReadObjectIdentifier(ReadOnlySpan<byte> contents)
func readObjectIdentifierContents(contents []byte) (string, error) {
	// X.690 sec 8.19.2 minimum length is 1
	if len(contents) < 1 {
		return "", newAsnContentError("")
	}

	// .NET pre-allocates StringBuilder with up to len(contents)*4 (byte-cast) – not needed in Go.
	// We'll build incrementally.
	var out []byte
	out = append(out, make([]byte, 0, len(contents)*4)...)

	// Read first subidentifier, which encodes the first two arcs.
	bytesRead, small, large, err := readSubIdentifier(contents)
	if err != nil {
		return "", err
	}

	// Decode first arc and second arc from (X*40)+Y (X in {0,1,2})
	var firstArc byte
	if large == nil {
		firstIdentifier := *small

		if firstIdentifier < 40 {
			firstArc = 0
		} else if firstIdentifier < 80 {
			firstArc = 1
			firstIdentifier -= 40
		} else {
			firstArc = 2
			firstIdentifier -= 80
		}

		out = appendDecimalByte(out, firstArc)
		out = append(out, '.')
		out = appendDecimalInt64(out, firstIdentifier)
	} else {
		// Only here because it didn't fit in long in .NET.
		// That implies it's definitely arc 2.
		firstArc = 2
		firstIdentifier := new(big.Int).Set(large)
		firstIdentifier.Sub(firstIdentifier, big.NewInt(80))

		out = appendDecimalByte(out, firstArc)
		out = append(out, '.')
		out = appendBigInt(out, firstIdentifier)
	}

	contents = contents[bytesRead:]

	const MaxArcs = 64
	remainingArcs := MaxArcs - 2

	for len(contents) != 0 {
		if remainingArcs <= 0 {
			return "", newAsnContentError("oid too big")
		}
		remainingArcs--

		br, small2, large2, err := readSubIdentifier(contents)
		if err != nil {
			return "", err
		}

		out = append(out, '.')
		if large2 == nil {
			out = appendDecimalInt64(out, *small2)
		} else {
			out = appendBigInt(out, large2)
		}

		contents = contents[br:]
	}

	return string(out), nil
}

// readSubIdentifier corresponds to private static void ReadSubIdentifier(...)
// Returns:
// - bytesRead: length of this subidentifier segment
// - smallValue: non-nil if fits in signed int64
// - largeValue: non-nil otherwise (non-negative integer)
func readSubIdentifier(source []byte) (bytesRead int, smallValue *int64, largeValue *big.Int, err error) {
	if len(source) == 0 {
		return 0, nil, nil, newAsnContentError("")
	}

	// X.690 sec 8.19.2 (last sentence)
	if source[0] == 0x80 {
		return 0, nil, nil, newAsnContentError("")
	}

	// This table is copied for parity. It's used only for "semanticBits" accounting.
	// semanticBits starts as ([real semantic bits] - 7), so after the first loop +7 it becomes real.
	semanticBits := 0
	switch {
	case source[0] >= 0b1100_0000:
		semanticBits = 0
	case source[0] >= 0b1010_0000:
		semanticBits = -1
	case source[0] >= 0b1001_0000:
		semanticBits = -2
	case source[0] >= 0b1000_1000:
		semanticBits = -3
	case source[0] >= 0b1000_0100:
		semanticBits = -4
	case source[0] >= 0b1000_0010:
		semanticBits = -5
	case source[0] >= 0b1000_0001:
		semanticBits = -6
	default:
		semanticBits = 0
	}

	// .NET bit ceiling (see comments in source): 128 bits
	const MaxAllowedBits = 128

	// Find segment end: last byte has high bit clear.
	end := -1
	for i := 0; i < len(source); i++ {
		semanticBits += 7
		if semanticBits > MaxAllowedBits {
			return 0, nil, nil, newAsnContentError("oid too big")
		}

		if (source[i] & 0x80) == 0 {
			end = i
			break
		}
	}

	if end < 0 {
		return 0, nil, nil, newAsnContentError("")
	}

	bytesRead = end + 1

	// Fast path: 9 or fewer bytes => fits in signed int64 (63 bits max payload)
	if bytesRead <= 9 {
		var accum int64
		for i := 0; i < bytesRead; i++ {
			accum <<= 7
			accum |= int64(source[i] & 0x7F)
		}
		return bytesRead, &accum, nil, nil
	}

	// Slow path: parse base-128 into big.Int.
	// (The .NET implementation uses a little-endian packing trick to feed BigInteger; we can parse directly.)
	acc := new(big.Int)
	for i := 0; i < bytesRead; i++ {
		acc.Lsh(acc, 7)
		acc.Or(acc, big.NewInt(int64(source[i]&0x7F)))
	}

	return bytesRead, nil, acc, nil
}

// ---- Formatting helpers (no fmt.Sprintf allocations) ----

func appendDecimalByte(dst []byte, b byte) []byte {
	return appendDecimalInt64(dst, int64(b))
}

func appendDecimalInt64(dst []byte, v int64) []byte {
	if v == 0 {
		return append(dst, '0')
	}

	if v < 0 {
		dst = append(dst, '-')
		v = -v
	}

	// Max int64 has 19 digits; allocate fixed buffer.
	var buf [20]byte
	i := len(buf)

	for v > 0 {
		i--
		buf[i] = byte('0' + (v % 10))
		v /= 10
	}

	return append(dst, buf[i:]...)
}

func appendBigInt(dst []byte, v *big.Int) []byte {
	// big.Int.String allocates; acceptable here because OIDs are small.
	// If you want ultra-parity perf, we can implement a non-alloc decimal formatter later.
	return append(dst, v.String()...)
}
