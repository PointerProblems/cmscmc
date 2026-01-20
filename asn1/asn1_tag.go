package asn1

import (
	"errors"
	"fmt"
)

const (
	asn1ClassMask       byte = 0b1100_0000
	asn1ConstructedMask byte = 0b0010_0000
	asn1ControlMask     byte = asn1ClassMask | asn1ConstructedMask
	asn1TagNumberMask   byte = 0b0001_1111
)

// Asn1Tag represents an ASN.1 tag (X.680 / X.690 8.1.2).
// This mirrors System.Formats.Asn1.Asn1Tag semantics.
type Asn1Tag struct {
	controlFlags byte // includes class + constructed (masked)
	TagValue     int  // numeric value
}

// TagClass returns the tag class.
func (t Asn1Tag) TagClass() TagClass {
	return TagClass(t.controlFlags & asn1ClassMask)
}

// IsConstructed indicates whether the tag is constructed (true) or primitive (false).
func (t Asn1Tag) IsConstructed() bool {
	return (t.controlFlags & asn1ConstructedMask) != 0
}

func (t Asn1Tag) Equal(other Asn1Tag) bool {
	return t.TagValue == other.TagValue && t.controlFlags == other.controlFlags
}

// NewAsn1TagUniversal creates a UNIVERSAL tag from a UniversalTagNumber.
// Matches the range validation in .NET (including reserved 15).
func NewAsn1TagUniversal(universalTagNumber UniversalTagNumber, isConstructed bool) (Asn1Tag, error) {
	// Reserved index is 15 in .NET implementation.
	const reservedIndex UniversalTagNumber = 15

	if universalTagNumber < UniversalTagNumberEndOfContents ||
		universalTagNumber > UniversalTagNumberRelativeObjectIdentifierIRI ||
		universalTagNumber == reservedIndex {
		return Asn1Tag{}, fmt.Errorf("asn1: universal tag number out of range: %d", universalTagNumber)
	}

	var flags byte
	if isConstructed {
		flags = asn1ConstructedMask
	}

	return Asn1Tag{
		controlFlags: flags & asn1ControlMask,
		TagValue:     int(universalTagNumber),
	}, nil
}

// NewAsn1Tag creates a tag for a class/value/constructed combination.
// This allows undefined UNIVERSAL class tags, like .NET.
func NewAsn1Tag(tagClass TagClass, tagValue int, isConstructed bool) (Asn1Tag, error) {
	switch tagClass {
	case TagClassUniversal, TagClassContextSpecific, TagClassApplication, TagClassPrivate:
		// ok
	default:
		return Asn1Tag{}, fmt.Errorf("asn1: invalid tag class: %d", tagClass)
	}

	if tagValue < 0 {
		return Asn1Tag{}, fmt.Errorf("asn1: tagValue < 0: %d", tagValue)
	}

	flags := byte(tagClass)
	if isConstructed {
		flags |= asn1ConstructedMask
	}

	return Asn1Tag{
		controlFlags: flags & asn1ControlMask,
		TagValue:     tagValue,
	}, nil
}

// AsConstructed returns the same tag but marked constructed.
func (t Asn1Tag) AsConstructed() Asn1Tag {
	return Asn1Tag{
		controlFlags: (t.controlFlags | asn1ConstructedMask) & asn1ControlMask,
		TagValue:     t.TagValue,
	}
}

// AsPrimitive returns the same tag but marked primitive.
func (t Asn1Tag) AsPrimitive() Asn1Tag {
	return Asn1Tag{
		controlFlags: (t.controlFlags &^ asn1ConstructedMask) & asn1ControlMask,
		TagValue:     t.TagValue,
	}
}

// TryDecode attempts to read a BER-encoded tag at the start of source.
// Returns (tag, bytesConsumed, ok).
func TryDecodeAsn1Tag(source []byte) (Asn1Tag, int, bool) {
	if len(source) == 0 {
		return Asn1Tag{}, 0, false
	}

	bytesConsumed := 0
	first := source[bytesConsumed]
	bytesConsumed++

	tagValue := uint32(first & asn1TagNumberMask)

	if tagValue == uint32(asn1TagNumberMask) {
		// Multi-byte encoding (X.690 8.1.2.4)
		const continuationFlag byte = 0x80
		const valueMask byte = continuationFlag - 1

		tagValue = 0
		var current byte

		for {
			if len(source) <= bytesConsumed {
				return Asn1Tag{}, 0, false
			}

			current = source[bytesConsumed]
			currentValue := uint32(current & valueMask)
			bytesConsumed++

			// TooBigToShift constant from .NET:
			// If shifted left 7, the content bit shifts out.
			const tooBigToShift uint32 = 0b00000010_00000000_00000000_00000000

			if tagValue >= tooBigToShift {
				return Asn1Tag{}, 0, false
			}

			tagValue <<= 7
			tagValue |= currentValue

			// The first byte cannot have the value 0 (X.690 8.1.2.4.2.c)
			if tagValue == 0 {
				return Asn1Tag{}, 0, false
			}

			if (current & continuationFlag) == 0 {
				break
			}
		}

		// Long form only valid for values > 30 (X.690 8.1.2.3, 8.1.2.4)
		if tagValue <= 30 {
			return Asn1Tag{}, 0, false
		}

		// Prevent negative numbers; .NET rejects > int.MaxValue
		if tagValue > uint32(^uint32(0)>>1) { // int32 max
			return Asn1Tag{}, 0, false
		}
	}

	tag := Asn1Tag{
		controlFlags: first & asn1ControlMask,
		TagValue:     int(tagValue),
	}
	return tag, bytesConsumed, true
}

// Decode reads a BER-encoded tag or returns an error if invalid.
func DecodeAsn1Tag(source []byte) (Asn1Tag, int, error) {
	tag, n, ok := TryDecodeAsn1Tag(source)
	if ok {
		return tag, n, nil
	}
	return Asn1Tag{}, 0, errors.New("asn1: invalid tag encoding")
}

// CalculateEncodedSize reports the number of bytes required for BER encoding of this tag.
// Matches .NET logic exactly.
func (t Asn1Tag) CalculateEncodedSize() int {
	const (
		sevenBits       = 0b0111_1111
		fourteenBits    = 0b0011_1111_1111_1111
		twentyOneBits   = 0b0001_1111_1111_1111_1111_1111
		twentyEightBits = 0b0000_1111_1111_1111_1111_1111_1111_1111
	)

	if t.TagValue < int(asn1TagNumberMask) {
		return 1
	}
	if t.TagValue <= sevenBits {
		return 2
	}
	if t.TagValue <= fourteenBits {
		return 3
	}
	if t.TagValue <= twentyOneBits {
		return 4
	}
	if t.TagValue <= twentyEightBits {
		return 5
	}
	return 6
}

// TryEncode writes the BER encoding of this tag to destination.
// Returns (bytesWritten, ok).
func (t Asn1Tag) TryEncode(destination []byte) (int, bool) {
	spaceRequired := t.CalculateEncodedSize()

	if len(destination) < spaceRequired {
		return 0, false
	}

	if spaceRequired == 1 {
		destination[0] = (t.controlFlags & asn1ControlMask) | byte(t.TagValue)
		return 1, true
	}

	// First byte with 0x1F marker.
	destination[0] = (t.controlFlags & asn1ControlMask) | asn1TagNumberMask

	remaining := t.TagValue
	idx := spaceRequired - 1

	for remaining > 0 {
		segment := remaining & 0x7F

		// The last byte doesn't get the marker, which we write first.
		if remaining != t.TagValue {
			segment |= 0x80
		}

		destination[idx] = byte(segment)
		remaining >>= 7
		idx--
	}

	// idx should end at 0
	return spaceRequired, true
}

// Encode writes the BER encoding of this tag to destination or returns an error.
func (t Asn1Tag) Encode(destination []byte) (int, error) {
	n, ok := t.TryEncode(destination)
	if ok {
		return n, nil
	}
	return 0, fmt.Errorf("asn1: destination too short (need %d)", t.CalculateEncodedSize())
}

// Equals reports whether two tags have identical BER encoding.
func (t Asn1Tag) Equals(other Asn1Tag) bool {
	return t.controlFlags == other.controlFlags && t.TagValue == other.TagValue
}

// HasSameClassAndValue ignores constructed bit, compares only class+value.
func (t Asn1Tag) HasSameClassAndValue(other Asn1Tag) bool {
	return t.TagValue == other.TagValue && t.TagClass() == other.TagClass()
}

func (t Asn1Tag) String() string {
	classAndValue := ""
	if t.TagClass() == TagClassUniversal {
		classAndValue = UniversalTagNumber(t.TagValue).String()
	} else {
		classAndValue = fmt.Sprintf("%v-%d", t.TagClass(), t.TagValue)
	}

	if t.IsConstructed() {
		return "Constructed " + classAndValue
	}
	return classAndValue
}
