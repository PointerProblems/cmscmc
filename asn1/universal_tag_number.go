package asn1

import "strconv"

// UniversalTagNumber specifies tag assignments for the UNIVERSAL class in ITU-T X.680.
// ITU-T-REC.X.680-201508 sec 8.6
type UniversalTagNumber int

const (
	UniversalTagNumberEndOfContents            UniversalTagNumber = 0
	UniversalTagNumberBoolean                  UniversalTagNumber = 1
	UniversalTagNumberInteger                  UniversalTagNumber = 2
	UniversalTagNumberBitString                UniversalTagNumber = 3
	UniversalTagNumberOctetString              UniversalTagNumber = 4
	UniversalTagNumberNull                     UniversalTagNumber = 5
	UniversalTagNumberObjectIdentifier         UniversalTagNumber = 6
	UniversalTagNumberObjectDescriptor         UniversalTagNumber = 7
	UniversalTagNumberExternal                 UniversalTagNumber = 8
	UniversalTagNumberInstanceOf               UniversalTagNumber = UniversalTagNumberExternal
	UniversalTagNumberReal                     UniversalTagNumber = 9
	UniversalTagNumberEnumerated               UniversalTagNumber = 10
	UniversalTagNumberEmbedded                 UniversalTagNumber = 11
	UniversalTagNumberUTF8String               UniversalTagNumber = 12
	UniversalTagNumberRelativeObjectIdentifier UniversalTagNumber = 13
	UniversalTagNumberTime                     UniversalTagNumber = 14
	// 15 is reserved
	UniversalTagNumberSequence                    UniversalTagNumber = 16
	UniversalTagNumberSequenceOf                  UniversalTagNumber = UniversalTagNumberSequence
	UniversalTagNumberSet                         UniversalTagNumber = 17
	UniversalTagNumberSetOf                       UniversalTagNumber = UniversalTagNumberSet
	UniversalTagNumberNumericString               UniversalTagNumber = 18
	UniversalTagNumberPrintableString             UniversalTagNumber = 19
	UniversalTagNumberTeletexString               UniversalTagNumber = 20
	UniversalTagNumberT61String                   UniversalTagNumber = UniversalTagNumberTeletexString
	UniversalTagNumberVideotexString              UniversalTagNumber = 21
	UniversalTagNumberIA5String                   UniversalTagNumber = 22
	UniversalTagNumberUtcTime                     UniversalTagNumber = 23
	UniversalTagNumberGeneralizedTime             UniversalTagNumber = 24
	UniversalTagNumberGraphicString               UniversalTagNumber = 25
	UniversalTagNumberVisibleString               UniversalTagNumber = 26
	UniversalTagNumberISO646String                UniversalTagNumber = UniversalTagNumberVisibleString
	UniversalTagNumberGeneralString               UniversalTagNumber = 27
	UniversalTagNumberUniversalString             UniversalTagNumber = 28
	UniversalTagNumberUnrestrictedCharacterString UniversalTagNumber = 29
	UniversalTagNumberBMPString                   UniversalTagNumber = 30
	UniversalTagNumberDate                        UniversalTagNumber = 31
	UniversalTagNumberTimeOfDay                   UniversalTagNumber = 32
	UniversalTagNumberDateTime                    UniversalTagNumber = 33
	UniversalTagNumberDuration                    UniversalTagNumber = 34
	UniversalTagNumberObjectIdentifierIRI         UniversalTagNumber = 35
	UniversalTagNumberRelativeObjectIdentifierIRI UniversalTagNumber = 36

	// Compatibility aliases (some earlier Go snippets used these spellings)
	UniversalTagNumberUTCTime   UniversalTagNumber = UniversalTagNumberUtcTime
	UniversalTagNumberBmpString UniversalTagNumber = UniversalTagNumberBMPString
)

// String mirrors the .NET enum name output for known values.
// Unknown values return the decimal representation.
func (u UniversalTagNumber) String() string {
	switch u {
	case UniversalTagNumberEndOfContents:
		return "EndOfContents"
	case UniversalTagNumberBoolean:
		return "Boolean"
	case UniversalTagNumberInteger:
		return "Integer"
	case UniversalTagNumberBitString:
		return "BitString"
	case UniversalTagNumberOctetString:
		return "OctetString"
	case UniversalTagNumberNull:
		return "Null"
	case UniversalTagNumberObjectIdentifier:
		return "ObjectIdentifier"
	case UniversalTagNumberObjectDescriptor:
		return "ObjectDescriptor"
	case UniversalTagNumberExternal:
		return "External"
	case UniversalTagNumberReal:
		return "Real"
	case UniversalTagNumberEnumerated:
		return "Enumerated"
	case UniversalTagNumberEmbedded:
		return "Embedded"
	case UniversalTagNumberUTF8String:
		return "UTF8String"
	case UniversalTagNumberRelativeObjectIdentifier:
		return "RelativeObjectIdentifier"
	case UniversalTagNumberTime:
		return "Time"
	case UniversalTagNumberSequence:
		return "Sequence"
	case UniversalTagNumberSet:
		return "Set"
	case UniversalTagNumberNumericString:
		return "NumericString"
	case UniversalTagNumberPrintableString:
		return "PrintableString"
	case UniversalTagNumberTeletexString:
		return "TeletexString"
	case UniversalTagNumberVideotexString:
		return "VideotexString"
	case UniversalTagNumberIA5String:
		return "IA5String"
	case UniversalTagNumberUtcTime:
		return "UtcTime"
	case UniversalTagNumberGeneralizedTime:
		return "GeneralizedTime"
	case UniversalTagNumberGraphicString:
		return "GraphicString"
	case UniversalTagNumberVisibleString:
		return "VisibleString"
	case UniversalTagNumberGeneralString:
		return "GeneralString"
	case UniversalTagNumberUniversalString:
		return "UniversalString"
	case UniversalTagNumberUnrestrictedCharacterString:
		return "UnrestrictedCharacterString"
	case UniversalTagNumberBMPString:
		return "BMPString"
	case UniversalTagNumberDate:
		return "Date"
	case UniversalTagNumberTimeOfDay:
		return "TimeOfDay"
	case UniversalTagNumberDateTime:
		return "DateTime"
	case UniversalTagNumberDuration:
		return "Duration"
	case UniversalTagNumberObjectIdentifierIRI:
		return "ObjectIdentifierIRI"
	case UniversalTagNumberRelativeObjectIdentifierIRI:
		return "RelativeObjectIdentifierIRI"
	default:
		return strconv.Itoa(int(u))
	}
}
