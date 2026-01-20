package asn1

// AsnReader represents a stateful, forward-only reader for BER/CER/DER ASN.1 data.
type AsnReader struct {
	data    []byte
	options AsnReaderOptions
	RuleSet AsnEncodingRules
}

// MaxCERSegmentSizeConst should be defined once (preferably in decoder primitives) as 1000,
// matching the runtime (AsnDecoder.MaxCERSegmentSize).
// If you already have MaxCERSegmentSize defined elsewhere, delete this alias and reference it directly.
const MaxCERSegmentSizeConst = 1000

func NewAsnReader(data []byte, ruleSet AsnEncodingRules, options AsnReaderOptions) *AsnReader {
	CheckEncodingRules(ruleSet)

	return &AsnReader{
		data:    data,
		options: options,
		RuleSet: ruleSet,
	}
}

func (r *AsnReader) HasData() bool {
	return len(r.data) != 0
}

func (r *AsnReader) ThrowIfNotEmpty() error {
	if r.HasData() {
		return newAsnContentError("") // map to SR.ContentException_TooMuchData later
	}
	return nil
}

func (r *AsnReader) PeekTag() (Asn1Tag, error) {
	tag, _, err := DecodeAsn1Tag(r.data)
	return tag, err
}

// PeekEncodedValue returns the next encoded TLV without advancing.
// For indefinite length encodings, this includes the End-of-Contents marker.
func (r *AsnReader) PeekEncodedValue() ([]byte, error) {
	_, _, _, consumed, err := ReadEncodedValue(r.data, r.RuleSet)
	if err != nil {
		return nil, err
	}
	dup := make([]byte, consumed)
	copy(dup, r.data[:consumed])
	return dup, nil
}

// PeekContentBytes returns the content octets of the next TLV without advancing.
func (r *AsnReader) PeekContentBytes() ([]byte, error) {
	_, offset, length, _, err := ReadEncodedValue(r.data, r.RuleSet)
	if err != nil {
		return nil, err
	}
	dup := make([]byte, length)
	copy(dup, r.data[offset:offset+length])
	return dup, nil
}

// ReadEncodedValue returns the next encoded TLV and advances the reader past it.
func (r *AsnReader) ReadEncodedValue() ([]byte, error) {
	v, err := r.PeekEncodedValue()
	if err != nil {
		return nil, err
	}
	r.data = r.data[len(v):]
	return v, nil
}

func (r *AsnReader) Clone() *AsnReader {
	// Mirrors .NET Clone semantics: data is not cloned, state is.
	return &AsnReader{
		data:    r.data,
		options: r.options,
		RuleSet: r.RuleSet,
	}
}

func (r *AsnReader) cloneAtSlice(start, length int) (*AsnReader, error) {
	if start < 0 || length < 0 || start+length > len(r.data) {
		return nil, newAsnContentError("")
	}
	return &AsnReader{
		data:    r.data[start : start+length],
		options: r.options,
		RuleSet: r.RuleSet,
	}, nil
}
