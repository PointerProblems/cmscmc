package asn1

import (
	"math/big"
	"time"
)

// DefaultTwoDigitYearMax matches System.Formats.Asn1.AsnReader default (2049).
// This is used by AsnValueReader.ReadUtcTime() in dotnet/runtime.
const DefaultTwoDigitYearMax = 2049

// AsnValueReader is a stateful cursor over an encoded ASN.1 value stream.
// It mirrors the internal ref struct AsnValueReader in dotnet/runtime.
type AsnValueReader struct {
	span    []byte
	ruleSet AsnEncodingRules
}

func NewAsnValueReader(span []byte, ruleSet AsnEncodingRules) AsnValueReader {
	return AsnValueReader{span: span, ruleSet: ruleSet}
}

func (r *AsnValueReader) HasData() bool {
	return len(r.span) != 0
}

// ThrowIfNotEmpty mirrors .NET's behavior: if there is trailing data, throw the same
// exception shape as AsnReader.ThrowIfNotEmpty would.
func (r *AsnValueReader) ThrowIfNotEmpty() error {
	if len(r.span) != 0 {
		return newAsnContentError("")
	}
	return nil
}

func (r *AsnValueReader) PeekTag() (Asn1Tag, error) {
	tag, _, err := DecodeAsn1Tag(r.span)
	return tag, err
}

func (r *AsnValueReader) PeekContentBytes() ([]byte, error) {
	_, contentOffset, contentLen, _, err := ReadEncodedValue(r.span, r.ruleSet)
	if err != nil {
		return nil, err
	}
	out := make([]byte, contentLen)
	copy(out, r.span[contentOffset:contentOffset+contentLen])
	return out, nil
}

func (r *AsnValueReader) PeekEncodedValue() ([]byte, error) {
	_, _, _, consumed, err := ReadEncodedValue(r.span, r.ruleSet)
	if err != nil {
		return nil, err
	}
	out := make([]byte, consumed)
	copy(out, r.span[:consumed])
	return out, nil
}

func (r *AsnValueReader) ReadEncodedValue() ([]byte, error) {
	v, err := r.PeekEncodedValue()
	if err != nil {
		return nil, err
	}
	r.span = r.span[len(v):]
	return v, nil
}

func (r *AsnValueReader) ReadBoolean(expectedTag *Asn1Tag) (bool, error) {
	v, consumed, err := ReadBoolean(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return false, err
	}
	r.span = r.span[consumed:]
	return v, nil
}

func (r *AsnValueReader) ReadInteger(expectedTag *Asn1Tag) (*big.Int, error) {
	v, consumed, err := ReadInteger(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return nil, err
	}
	r.span = r.span[consumed:]
	return v, nil
}

// TryReadInt32 mirrors AsnDecoder.TryReadInt32 (advances span by consumed even on false).
func (r *AsnValueReader) TryReadInt32(expectedTag *Asn1Tag) (value int32, ok bool, err error) {
	v, consumed, ok, err := TryReadInt32(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return 0, false, err
	}
	r.span = r.span[consumed:]
	if !ok {
		return 0, false, nil
	}
	return v, true, nil
}

func (r *AsnValueReader) ReadIntegerBytes(expectedTag *Asn1Tag) ([]byte, error) {
	v, consumed, err := ReadIntegerBytes(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return nil, err
	}
	r.span = r.span[consumed:]
	return v, nil
}

// TryReadPrimitiveBitString mirrors AsnDecoder.TryReadPrimitiveBitString (advances by consumed).
func (r *AsnValueReader) TryReadPrimitiveBitString(expectedTag *Asn1Tag) (unusedBitCount int, value []byte, ok bool, err error) {
	ok, ubc, v, consumed, err := TryReadPrimitiveBitString(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return 0, nil, false, err
	}
	r.span = r.span[consumed:]
	if !ok {
		return 0, nil, false, nil
	}
	// v is a view into input; copy for safety/consistency
	out := make([]byte, len(v))
	copy(out, v)
	return ubc, out, true, nil
}

func (r *AsnValueReader) ReadBitString(expectedTag *Asn1Tag) (value []byte, unusedBitCount int, err error) {
	v, ubc, consumed, err := ReadBitString(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return nil, 0, err
	}
	r.span = r.span[consumed:]
	return v, ubc, nil
}

// ReadNamedBitListValueReversedUint64 is the practical non-reflection equivalent of
// ReadNamedBitListValue<TEnum> in .NET for [Flags] enums (KeyUsage-style bit lists).
func (r *AsnValueReader) ReadNamedBitListValueReversedUint64(expectedTag *Asn1Tag) (uint64, error) {
	v, consumed, err := ReadNamedBitListValueReversedUint64(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return 0, err
	}
	r.span = r.span[consumed:]
	return v, nil
}

func (r *AsnValueReader) TryReadPrimitiveOctetString(expectedTag *Asn1Tag) (value []byte, ok bool, err error) {
	ok, v, consumed, err := TryReadPrimitiveOctetString(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return nil, false, err
	}
	r.span = r.span[consumed:]
	if !ok {
		return nil, false, nil
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, true, nil
}

func (r *AsnValueReader) ReadOctetString(expectedTag *Asn1Tag) ([]byte, error) {
	v, consumed, err := ReadOctetString(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return nil, err
	}
	r.span = r.span[consumed:]
	return v, nil
}

func (r *AsnValueReader) ReadObjectIdentifier(expectedTag *Asn1Tag) (string, error) {
	v, consumed, err := ReadObjectIdentifier(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return "", err
	}
	r.span = r.span[consumed:]
	return v, nil
}

func (r *AsnValueReader) ReadSequence(expectedTag *Asn1Tag) (AsnValueReader, error) {
	contents, consumed, err := ReadSequence(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return AsnValueReader{}, err
	}
	r.span = r.span[consumed:]
	return NewAsnValueReader(contents, r.ruleSet), nil
}

func (r *AsnValueReader) ReadSetOf(expectedTag *Asn1Tag, skipSortOrderValidation bool) (AsnValueReader, error) {
	contents, consumed, err := ReadSetOfWithOptions(r.span, r.ruleSet, expectedTag, skipSortOrderValidation)
	if err != nil {
		return AsnValueReader{}, err
	}
	r.span = r.span[consumed:]
	return NewAsnValueReader(contents, r.ruleSet), nil
}

func (r *AsnValueReader) ReadUtcTime(expectedTag *Asn1Tag) (time.Time, error) {
	t, consumed, err := ReadUtcTime(r.span, r.ruleSet, DefaultTwoDigitYearMax, expectedTag)
	if err != nil {
		return time.Time{}, err
	}
	r.span = r.span[consumed:]
	return t, nil
}

func (r *AsnValueReader) ReadGeneralizedTime(expectedTag *Asn1Tag) (time.Time, error) {
	t, consumed, err := ReadGeneralizedTime(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return time.Time{}, err
	}
	r.span = r.span[consumed:]
	return t, nil
}

// ReadCharacterString maps UniversalTagNumber -> the concrete decoder for that string type.
func (r *AsnValueReader) ReadCharacterString(encodingType UniversalTagNumber, expectedTag *Asn1Tag) (string, error) {
	var (
		s        string
		consumed int
		err      error
	)

	switch encodingType {
	case UniversalTagNumberIA5String:
		s, consumed, err = ReadIA5String(r.span, r.ruleSet, expectedTag)
	case UniversalTagNumberPrintableString:
		s, consumed, err = ReadPrintableString(r.span, r.ruleSet, expectedTag)
	case UniversalTagNumberUTF8String:
		s, consumed, err = ReadUTF8String(r.span, r.ruleSet, expectedTag)
	case UniversalTagNumberBMPString:
		s, consumed, err = ReadBMPString(r.span, r.ruleSet, expectedTag)
	default:
		return "", newAsnContentError("")
	}

	if err != nil {
		return "", err
	}

	r.span = r.span[consumed:]
	return s, nil
}

// ReadEnumeratedInt64 is the non-generic equivalent of ReadEnumeratedValue<TEnum>.
func (r *AsnValueReader) ReadEnumeratedInt64(expectedTag *Asn1Tag) (int64, error) {
	v, consumed, ok, err := TryReadEnumeratedInt64(r.span, r.ruleSet, expectedTag)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, newAsnContentError("")
	}
	r.span = r.span[consumed:]
	return v, nil
}
