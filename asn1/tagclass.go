package asn1

// TagClass specifies the ASN.1 tag class (X.690 8.1.2.2).
// Values are a masked overlay of the class encoding.
type TagClass byte

const (
	TagClassUniversal       TagClass = 0
	TagClassApplication     TagClass = 0b0100_0000
	TagClassContextSpecific TagClass = 0b1000_0000
	TagClassPrivate         TagClass = 0b1100_0000
)
