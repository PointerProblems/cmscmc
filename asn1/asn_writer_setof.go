package asn1

func (w *AsnWriter) WriteSetOf(tag *Asn1Tag) (Scope, error) {
	t := GetSetOf()
	if tag != nil {
		t = *tag
	}

	if t.TagClass() == TagClassUniversal && t.TagValue != int(UniversalTagNumberSetOf) {
		return Scope{}, newAsnContentError("")
	}
	if !t.IsConstructed() {
		return Scope{}, newAsnContentError("")
	}

	return w.PushSetOf(t)
}
