package asn1

func (w *AsnWriter) WriteSequence(tag *Asn1Tag) (Scope, error) {
	t := GetSequence()
	if tag != nil {
		t = *tag
	}

	if t.TagClass() == TagClassUniversal && t.TagValue != int(UniversalTagNumberSequence) {
		return Scope{}, newAsnContentError("")
	}
	if !t.IsConstructed() {
		return Scope{}, newAsnContentError("")
	}

	return w.PushSequence(t)
}
