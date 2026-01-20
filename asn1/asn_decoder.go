package asn1

import (
	"errors"
	"fmt"
)

// MaxCERSegmentSize matches System.Formats.Asn1.AsnDecoder.MaxCERSegmentSize.
const MaxCERSegmentSize = 1000

// EndOfContentsEncodedLength matches X.690 sec 8.1.5 (00 00 only).
const EndOfContentsEncodedLength = 2

// AsnContentError mirrors System.Formats.Asn1.AsnContentException as a typed error.
type AsnContentError struct {
	msg string
}

func (e AsnContentError) Error() string {
	if e.msg == "" {
		return "asn1: content error"
	}
	return "asn1: " + e.msg
}

func newAsnContentError(msg string) error { return AsnContentError{msg: msg} }

// endOfContentsTag mirrors Asn1Tag.EndOfContents in .NET.
var endOfContentsTag = Asn1Tag{
	controlFlags: 0, // UNIVERSAL + primitive
	TagValue:     int(UniversalTagNumberEndOfContents),
}

type lengthDecodeStatus int

const (
	lengthNeedMoreData lengthDecodeStatus = iota
	lengthDerIndefinite
	lengthReservedValue
	lengthTooBig
	lengthLaxEncodingProhibited
	lengthSuccess
)

type lengthValidity int

const (
	validityCerRequiresIndefinite lengthValidity = iota
	validityPrimitiveRequiresDefinite
	validityLengthExceedsInput
	validityValid
)

// CheckEncodingRules matches AsnDecoder.CheckEncodingRules.
func CheckEncodingRules(ruleSet AsnEncodingRules) {
	if ruleSet != AsnEncodingRulesBER &&
		ruleSet != AsnEncodingRulesCER &&
		ruleSet != AsnEncodingRulesDER {
		panic("asn1: invalid ruleset") // keep parity with ArgumentOutOfRangeException usage
	}
}

// TryReadEncodedValue is the port of AsnDecoder.TryReadEncodedValue.
func TryReadEncodedValue(
	source []byte,
	ruleSet AsnEncodingRules,
) (tag Asn1Tag, contentOffset int, contentLength int, bytesConsumed int, ok bool) {
	CheckEncodingRules(ruleSet)

	localTag, tagLen, okTag := TryDecodeAsn1Tag(source)
	if !okTag {
		return Asn1Tag{}, 0, 0, 0, false
	}

	encodedLen, lenLen, okLen := tryReadLength(slice(source, tagLen), ruleSet)
	if !okLen {
		return Asn1Tag{}, 0, 0, 0, false
	}

	headerLen := tagLen + lenLen

	validity, actualLen, consumed := validateLength(
		slice(source, headerLen),
		ruleSet,
		localTag,
		encodedLen,
	)

	if validity != validityValid {
		return Asn1Tag{}, 0, 0, 0, false
	}

	return localTag, headerLen, actualLen, headerLen + consumed, true
}

// ReadEncodedValue is the port of AsnDecoder.ReadEncodedValue.
func ReadEncodedValue(
	source []byte,
	ruleSet AsnEncodingRules,
) (tag Asn1Tag, contentOffset int, contentLength int, bytesConsumed int, err error) {
	CheckEncodingRules(ruleSet)

	localTag, tagLen, err := DecodeAsn1Tag(source)
	if err != nil {
		return Asn1Tag{}, 0, 0, 0, newAsnContentError("")
	}

	encLen, lenLen, err := readLength(slice(source, tagLen), ruleSet)
	if err != nil {
		return Asn1Tag{}, 0, 0, 0, err
	}

	headerLen := tagLen + lenLen

	validity, actualLen, consumed := validateLength(
		slice(source, headerLen),
		ruleSet,
		localTag,
		encLen,
	)

	if validity != validityValid {
		return Asn1Tag{}, 0, 0, 0, getValidityError(validity)
	}

	return localTag, headerLen, actualLen, headerLen + consumed, nil
}

// DecodeLength is the port of AsnDecoder.DecodeLength (public).
func DecodeLength(source []byte, ruleSet AsnEncodingRules) (decoded *int, bytesConsumed int, err error) {
	CheckEncodingRules(ruleSet)

	length, read, err := readLength(source, ruleSet)
	if err != nil {
		return nil, 0, err
	}

	if length == nil {
		return nil, read, nil
	}

	v := *length
	return &v, read, nil
}

// TryDecodeLength is the port of AsnDecoder.TryDecodeLength (public).
func TryDecodeLength(source []byte, ruleSet AsnEncodingRules) (decoded *int, bytesConsumed int, ok bool) {
	CheckEncodingRules(ruleSet)

	length, read, ok2 := tryReadLength(source, ruleSet)
	if !ok2 {
		return nil, 0, false
	}

	if length == nil {
		return nil, read, true
	}

	v := *length
	return &v, read, true
}

// ---- Internal length decoding (port of DecodeLength / ReadLength / TryReadLength) ----

func tryReadLength(source []byte, ruleSet AsnEncodingRules) (length *int, bytesRead int, ok bool) {
	status, lengthOut, bytesOut := decodeLength(source, ruleSet)
	if status != lengthSuccess {
		return nil, 0, false
	}
	return lengthOut, bytesOut, true
}

func readLength(source []byte, ruleSet AsnEncodingRules) (*int, int, error) {
	status, lengthOut, bytesOut := decodeLength(source, ruleSet)
	switch status {
	case lengthSuccess:
		return lengthOut, bytesOut, nil
	case lengthTooBig:
		return nil, 0, newAsnContentError("length too big")
	case lengthLaxEncodingProhibited, lengthDerIndefinite:
		return nil, 0, newAsnContentError("length violates ruleset")
	case lengthNeedMoreData, lengthReservedValue:
		return nil, 0, newAsnContentError("")
	default:
		return nil, 0, newAsnContentError("")
	}
}

func decodeLength(source []byte, ruleSet AsnEncodingRules) (status lengthDecodeStatus, length *int, bytesRead int) {
	CheckEncodingRules(ruleSet)

	if len(source) == 0 {
		return lengthNeedMoreData, nil, 0
	}

	const multiByteMarker byte = 0x80

	lengthOrLengthLength := source[0]
	bytesRead = 1

	// 0x80 => indefinite (BER/CER), forbidden in DER
	if lengthOrLengthLength == multiByteMarker {
		if ruleSet == AsnEncodingRulesDER {
			return lengthDerIndefinite, nil, 0
		}
		return lengthSuccess, nil, 1 // nil => indefinite
	}

	// short form (0x00..0x7F)
	if lengthOrLengthLength < multiByteMarker {
		v := int(lengthOrLengthLength)
		return lengthSuccess, &v, 1
	}

	// 0xFF forbidden
	if lengthOrLengthLength == 0xFF {
		return lengthReservedValue, nil, 0
	}

	lengthLength := int(lengthOrLengthLength &^ multiByteMarker)

	if 1+lengthLength > len(source) {
		return lengthNeedMoreData, nil, 0
	}

	minimal := (ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER)

	// .NET bounds: Span length is int32, so >4 bytes in DER/CER is too big
	if minimal && lengthLength > 4 {
		return lengthTooBig, nil, 0
	}

	var parsed uint32
	for i := 0; i < lengthLength; i++ {
		current := source[bytesRead]
		bytesRead++

		if parsed == 0 {
			if minimal && current == 0 {
				return lengthLaxEncodingProhibited, nil, 0
			}

			if !minimal && current != 0 {
				// BER allows leading zeros, but once first nonzero byte appears,
				// must fit within 4 bytes to remain addressable as int32.
				if (lengthLength - i) > 4 {
					return lengthTooBig, nil, 0
				}
			}
		}

		parsed <<= 8
		parsed |= uint32(current)
	}

	if parsed > 0x7FFFFFFF {
		return lengthTooBig, nil, 0
	}

	if minimal && parsed < uint32(multiByteMarker) {
		return lengthLaxEncodingProhibited, nil, 0
	}

	v := int(parsed)
	return lengthSuccess, &v, bytesRead
}

// ---- Length validation (port of ValidateLength, ReadTagAndLength, ValidateEndOfContents, SeekEndOfContents) ----

func readTagAndLength(source []byte, ruleSet AsnEncodingRules) (tag Asn1Tag, contentsLength *int, bytesRead int, err error) {
	tag, tagBytes, err := DecodeAsn1Tag(source)
	if err != nil {
		return Asn1Tag{}, nil, 0, newAsnContentError("")
	}

	length, lengthBytes, err := readLength(slice(source, tagBytes), ruleSet)
	if err != nil {
		return Asn1Tag{}, nil, 0, err
	}

	allBytes := tagBytes + lengthBytes

	if tag.IsConstructed() {
		if ruleSet == AsnEncodingRulesCER && length != nil {
			return Asn1Tag{}, nil, 0, getValidityError(validityCerRequiresIndefinite)
		}
	} else if length == nil {
		return Asn1Tag{}, nil, 0, getValidityError(validityPrimitiveRequiresDefinite)
	}

	return tag, length, allBytes, nil
}

func validateEndOfContents(tag Asn1Tag, length *int, headerLength int) error {
	// X.690 8.1.5 excludes BER 81 00 length-form for 0.
	if tag.IsConstructed() || length == nil || *length != 0 || headerLength != EndOfContentsEncodedLength {
		return newAsnContentError("")
	}
	return nil
}

func validateLength(
	source []byte,
	ruleSet AsnEncodingRules,
	localTag Asn1Tag,
	encodedLength *int,
) (validity lengthValidity, actualLength int, bytesConsumed int) {
	if localTag.IsConstructed() {
		if ruleSet == AsnEncodingRulesCER && encodedLength != nil {
			return validityCerRequiresIndefinite, 0, 0
		}
	} else if encodedLength == nil {
		return validityPrimitiveRequiresDefinite, 0, 0
	}

	if encodedLength != nil {
		l := *encodedLength
		if l > len(source) {
			return validityLengthExceedsInput, 0, 0
		}
		return validityValid, l, l
	}

	// Indefinite: find EOC
	actualLength = seekEndOfContents(source, ruleSet)
	bytesConsumed = actualLength + EndOfContentsEncodedLength
	return validityValid, actualLength, bytesConsumed
}

func getValidityError(v lengthValidity) error {
	switch v {
	case validityCerRequiresIndefinite:
		return newAsnContentError("CER requires indefinite length for constructed")
	case validityLengthExceedsInput:
		return newAsnContentError("length exceeds payload")
	case validityPrimitiveRequiresDefinite:
		return newAsnContentError("")
	default:
		return newAsnContentError("")
	}
}

func seekEndOfContents(source []byte, ruleSet AsnEncodingRules) int {
	cur := source
	totalLen := 0
	depth := 1

	for len(cur) != 0 {
		tag, length, bytesRead, err := readTagAndLength(cur, ruleSet)
		if err != nil {
			panic(err) // consistent with .NET throwing; caller wraps as AsnContentError
		}

		// EOC tag match
		if tag.Equals(endOfContentsTag) {
			if err := validateEndOfContents(tag, length, bytesRead); err != nil {
				panic(err)
			}

			depth--
			if depth == 0 {
				return totalLen
			}
		}

		if length == nil {
			depth++
			cur = cur[bytesRead:]
			totalLen += bytesRead
		} else {
			need := bytesRead + *length
			if need < 0 || need > len(cur) {
				panic(newAsnContentError("length exceeds payload"))
			}
			cur = cur[need:]
			totalLen += need
		}
	}

	panic(newAsnContentError(""))
}

// ---- Small slice helpers (port of Slice/SliceAtMost) ----

func slice(source []byte, offset int) []byte {
	if offset < 0 || offset > len(source) {
		return nil
	}
	return source[offset:]
}

func sliceLen(source []byte, offset, length int) ([]byte, error) {
	if offset < 0 || length < 0 || offset+length > len(source) {
		return nil, newAsnContentError("length exceeds payload")
	}
	return source[offset : offset+length], nil
}

// ---- Expected-tag validation (used by primitive decoders; ported for parity) ----

func checkExpectedTag(tag Asn1Tag, expectedTag Asn1Tag, tagNumber UniversalTagNumber) error {
	// If expectedTag is UNIVERSAL, its TagValue must match tagNumber.
	if expectedTag.TagClass() == TagClassUniversal && expectedTag.TagValue != int(tagNumber) {
		return errors.New("asn1: expected universal tag has fixed value")
	}

	if expectedTag.TagClass() != tag.TagClass() || expectedTag.TagValue != tag.TagValue {
		return newAsnContentError(fmt.Sprintf("wrong tag: got %v-%d want %v-%d",
			tag.TagClass(), tag.TagValue, expectedTag.TagClass(), expectedTag.TagValue))
	}
	return nil
}
