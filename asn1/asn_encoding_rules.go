package asn1

// AsnEncodingRules indicates which ASN.1 encoding rules to use for reading/writing.
type AsnEncodingRules int

const (
	// BER: Basic Encoding Rules (X.690).
	AsnEncodingRulesBER AsnEncodingRules = 0

	// CER: Canonical Encoding Rules (X.690) - a restricted BER subset.
	AsnEncodingRulesCER AsnEncodingRules = 1

	// DER: Distinguished Encoding Rules (X.690) - canonical encoding (common in PKI).
	AsnEncodingRulesDER AsnEncodingRules = 2
)

func (r AsnEncodingRules) String() string {
	switch r {
	case AsnEncodingRulesBER:
		return "BER"
	case AsnEncodingRulesCER:
		return "CER"
	case AsnEncodingRulesDER:
		return "DER"
	default:
		return "AsnEncodingRules(" + itoa(int(r)) + ")"
	}
}

// Small internal helper to avoid importing strconv everywhere.
func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [32]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + (v % 10))
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
