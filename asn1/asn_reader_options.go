package asn1

// AsnReaderOptions provides optional controls for the ASN.1 reader/decoder.
// Mirrors System.Formats.Asn1.AsnReaderOptions.
type AsnReaderOptions struct {
	// SkipSetSortOrderVerification controls whether SET OF sort-order verification is enforced.
	// When false (default), DER/CER decoding should verify that SET OF elements are properly
	// sorted according to the rules (lexicographic ordering of encoded values).
	//
	// When true, the reader will not validate the order.
	SkipSetSortOrderVerification bool
}
