package asn1

import (
	"time"
)

// ReadGeneralizedTime reads a GeneralizedTime value and returns (value, bytesConsumed).
// Parity with dotnet/runtime ParseGeneralizedTime.
func ReadGeneralizedTime(source []byte, ruleSet AsnEncodingRules, expectedTag *Asn1Tag) (time.Time, int, error) {
	tag := GetGeneralizedTime()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getVisibleStringContents(source, ruleSet, tag, UniversalTagNumberGeneralizedTime)
	if err != nil {
		return time.Time{}, 0, err
	}

	t, err := parseGeneralizedTime(ruleSet, contents)
	if err != nil {
		return time.Time{}, 0, err
	}

	return t, consumed, nil
}

func parseGeneralizedTime(ruleSet AsnEncodingRules, content []byte) (time.Time, error) {
	strict := ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER

	if strict && len(content) < 15 {
		// yyyyMMddHHmmssZ
		return time.Time{}, newAsnContentError("")
	} else if len(content) < 10 {
		// yyyyMMddHH
		return time.Time{}, newAsnContentError("")
	}

	rest := content

	year, err := parseNonNegativeIntAndSlice(&rest, 4)
	if err != nil {
		return time.Time{}, err
	}
	month, err := parseNonNegativeIntAndSlice(&rest, 2)
	if err != nil {
		return time.Time{}, err
	}
	day, err := parseNonNegativeIntAndSlice(&rest, 2)
	if err != nil {
		return time.Time{}, err
	}
	hour, err := parseNonNegativeIntAndSlice(&rest, 2)
	if err != nil {
		return time.Time{}, err
	}

	var (
		minute         *int
		second         *int
		fraction       uint64
		fractionScale  uint64 = 1
		lastFracDigit  byte   = 0xFF
		timeOffsetSecs *int
		isZulu         bool
	)

	const (
		hmsState    = 0
		fracState   = 1
		suffixState = 2
	)
	state := hmsState

	getNextState := func(oct byte) *int {
		if oct == 'Z' || oct == '-' || oct == '+' {
			x := suffixState
			return &x
		}
		if oct == '.' || oct == ',' {
			x := fracState
			return &x
		}
		return nil
	}

	// HH[mm[ss]] until we hit '.' ',' 'Z' '+' '-'
	for state == hmsState && len(rest) != 0 {
		ns := getNextState(rest[0])
		if ns == nil {
			if minute == nil {
				v, e := parseNonNegativeIntAndSlice(&rest, 2)
				if e != nil {
					return time.Time{}, e
				}
				minute = &v
			} else if second == nil {
				v, e := parseNonNegativeIntAndSlice(&rest, 2)
				if e != nil {
					return time.Time{}, e
				}
				second = &v
			} else {
				return time.Time{}, newAsnContentError("")
			}
		} else {
			state = *ns
		}
	}

	// Fraction parsing
	if state == fracState {
		if len(rest) == 0 {
			return time.Time{}, newAsnContentError("")
		}

		sep := rest[0]
		if sep == '.' {
			// ok
		} else if sep == ',' {
			if strict {
				return time.Time{}, newAsnContentError("")
			}
		} else {
			return time.Time{}, newAsnContentError("")
		}

		rest = rest[1:]
		if len(rest) == 0 {
			return time.Time{}, newAsnContentError("")
		}

		// Parse up to 12 digits as semantic fraction
		var fracLen int
		fraction, fracLen, err = parseUintPrefix(rest, 12)
		if err != nil || fracLen == 0 {
			return time.Time{}, newAsnContentError("")
		}

		lastFracDigit = byte(fraction % 10)
		for i := 0; i < fracLen; i++ {
			fractionScale *= 10
		}
		rest = rest[fracLen:]

		// Drain remaining digits in chunks (non-semantic), updating lastFracDigit
		for {
			var nonSem uint64
			var n int
			nonSem, n, _ = parseUintPrefix(rest, 9)
			if n == 0 {
				break
			}
			rest = rest[n:]
			lastFracDigit = byte(nonSem % 10)
		}

		if len(rest) != 0 {
			ns := getNextState(rest[0])
			if ns == nil {
				return time.Time{}, newAsnContentError("")
			}
			state = *ns
		}
	}

	// Suffix parsing
	if state == suffixState {
		if len(rest) == 0 {
			return time.Time{}, newAsnContentError("")
		}

		suf := rest[0]
		rest = rest[1:]

		if suf == 'Z' {
			z := 0
			timeOffsetSecs = &z
			isZulu = true
		} else {
			isMinus := false
			if suf == '+' {
				isMinus = false
			} else if suf == '-' {
				isMinus = true
			} else {
				return time.Time{}, newAsnContentError("")
			}

			if len(rest) == 0 {
				return time.Time{}, newAsnContentError("")
			}

			offHour, e := parseNonNegativeIntAndSlice(&rest, 2)
			if e != nil {
				return time.Time{}, e
			}
			offMin := 0
			if len(rest) != 0 {
				offMin, e = parseNonNegativeIntAndSlice(&rest, 2)
				if e != nil {
					return time.Time{}, e
				}
			}

			if offMin > 59 {
				return time.Time{}, newAsnContentError("")
			}

			secs := offHour*3600 + offMin*60
			if isMinus {
				secs = -secs
			}
			timeOffsetSecs = &secs
		}
	}

	// Any trailing data is invalid (suffix consumed must end exactly)
	if len(rest) != 0 {
		return time.Time{}, newAsnContentError("")
	}

	// Strict DER/CER constraints
	if strict {
		if !isZulu || second == nil {
			return time.Time{}, newAsnContentError("")
		}
		if lastFracDigit == 0 {
			return time.Time{}, newAsnContentError("")
		}
	}

	// Default missing components
	min := 0
	sec := 0
	if minute != nil {
		min = *minute
	}
	if second != nil {
		sec = *second
	}

	// Fraction application: hour/minute/second fractions depending on presence
	var fracDur time.Duration
	if fraction != 0 {
		frac := float64(fraction) / float64(fractionScale)

		if minute == nil {
			// fraction of hour
			fracDur = time.Duration(frac * float64(time.Hour))
		} else if second == nil {
			// fraction of minute
			fracDur = time.Duration(frac * float64(time.Minute))
		} else {
			// fraction of second
			fracDur = time.Duration(frac * float64(time.Second))
		}
	}

	// Build time with offset rules
	var base time.Time
	if timeOffsetSecs == nil {
		// Local time with unknown offset -> use local zone (dotnet does this)
		base = time.Date(year, time.Month(month), day, hour, min, sec, 0, time.Local)
	} else {
		loc := time.FixedZone("", *timeOffsetSecs)
		base = time.Date(year, time.Month(month), day, hour, min, sec, 0, loc)
	}

	// Validate fields by round-trip check (mirrors “catch exception then AsnContentException”)
	if base.Year() != year || int(base.Month()) != month || base.Day() != day || base.Hour() != hour || base.Minute() != min || base.Second() != sec {
		return time.Time{}, newAsnContentError("")
	}

	return base.Add(fracDur), nil
}
