package asn1

// This file provides fast-path helpers for common ASN.1 tags.
// It mirrors System.Formats.Asn1.Asn1Tag.Accelerators.

var (
	// Primitive UNIVERSAL tags
	tagBoolean          = mustUniversalTag(UniversalTagNumberBoolean, false)
	tagInteger          = mustUniversalTag(UniversalTagNumberInteger, false)
	tagBitString        = mustUniversalTag(UniversalTagNumberBitString, false)
	tagOctetString      = mustUniversalTag(UniversalTagNumberOctetString, false)
	tagNull             = mustUniversalTag(UniversalTagNumberNull, false)
	tagObjectIdentifier = mustUniversalTag(UniversalTagNumberObjectIdentifier, false)
	tagEnumerated       = mustUniversalTag(UniversalTagNumberEnumerated, false)
	tagUtf8String       = mustUniversalTag(UniversalTagNumberUTF8String, false)
	tagPrintableString  = mustUniversalTag(UniversalTagNumberPrintableString, false)
	tagIA5String        = mustUniversalTag(UniversalTagNumberIA5String, false)
	tagBmpString        = mustUniversalTag(UniversalTagNumberBMPString, false)
	tagUtcTime          = mustUniversalTag(UniversalTagNumberUTCTime, false)
	tagGeneralizedTime  = mustUniversalTag(UniversalTagNumberGeneralizedTime, false)

	// Constructed UNIVERSAL tags
	tagSequence = mustUniversalTag(UniversalTagNumberSequence, true)
	tagSet      = mustUniversalTag(UniversalTagNumberSet, true)
)

// mustUniversalTag mirrors the static initialization pattern used in .NET.
// It panics only if the program itself is incorrect (invalid constant).
func mustUniversalTag(tag UniversalTagNumber, constructed bool) Asn1Tag {
	t, err := NewAsn1TagUniversal(tag, constructed)
	if err != nil {
		panic(err)
	}
	return t
}

// ---- Public accelerator helpers ----

// GetBoolean returns the canonical UNIVERSAL BOOLEAN tag.
func GetBoolean() Asn1Tag {
	return tagBoolean
}

// GetInteger returns the canonical UNIVERSAL INTEGER tag.
func GetInteger() Asn1Tag {
	return tagInteger
}

// GetBitString returns the canonical UNIVERSAL BIT STRING tag.
func GetBitString() Asn1Tag {
	return tagBitString
}

// GetOctetString returns the canonical UNIVERSAL OCTET STRING tag.
func GetOctetString() Asn1Tag {
	return tagOctetString
}

// GetNull returns the canonical UNIVERSAL NULL tag.
func GetNull() Asn1Tag {
	return tagNull
}

// GetObjectIdentifier returns the canonical UNIVERSAL OBJECT IDENTIFIER tag.
func GetObjectIdentifier() Asn1Tag {
	return tagObjectIdentifier
}

// GetEnumerated returns the canonical UNIVERSAL ENUMERATED tag.
func GetEnumerated() Asn1Tag {
	return tagEnumerated
}

// GetUtf8String returns the canonical UNIVERSAL UTF8String tag.
func GetUtf8String() Asn1Tag {
	return tagUtf8String
}

// GetPrintableString returns the canonical UNIVERSAL PrintableString tag.
func GetPrintableString() Asn1Tag {
	return tagPrintableString
}

// GetIA5String returns the canonical UNIVERSAL IA5String tag.
func GetIA5String() Asn1Tag {
	return tagIA5String
}

// GetBmpString returns the canonical UNIVERSAL BMPString tag.
func GetBmpString() Asn1Tag {
	return tagBmpString
}

// GetUtcTime returns the canonical UNIVERSAL UTCTime tag.
func GetUtcTime() Asn1Tag {
	return tagUtcTime
}

// GetGeneralizedTime returns the canonical UNIVERSAL GeneralizedTime tag.
func GetGeneralizedTime() Asn1Tag {
	return tagGeneralizedTime
}

// GetSequence returns the canonical UNIVERSAL SEQUENCE (constructed) tag.
func GetSequence() Asn1Tag {
	return tagSequence
}

// GetSet returns the canonical UNIVERSAL SET (constructed) tag.
func GetSet() Asn1Tag {
	return tagSet
}

// PrimitiveBitStringTag returns UNIVERSAL BIT STRING, primitive form.
func PrimitiveBitStringTag() Asn1Tag {
	return GetBitString()
}

// ConstructedBitStringTag returns UNIVERSAL BIT STRING, constructed form.
func ConstructedBitStringTag() Asn1Tag {
	// Same tag number, constructed=true
	t, err := NewAsn1TagUniversal(UniversalTagNumberBitString, true)
	if err != nil {
		panic(err)
	}
	return t
}

// GetSetOf is an alias for GetSet.
// (SET OF uses the same UNIVERSAL tag number 17 as SET; sorting rules differ.)
func GetSetOf() Asn1Tag {
	return GetSet()
}

func GetUTF8String() Asn1Tag { return GetUtf8String() }
func GetBMPString() Asn1Tag  { return GetBmpString() }
func GetUTCTime() Asn1Tag    { return GetUtcTime() }
