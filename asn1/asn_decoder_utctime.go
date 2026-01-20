package asn1

import (
	"time"
)

// ReadUtcTime reads a UTCTime value and returns (value, bytesConsumed).
// Parity with dotnet/runtime:
// - DER/CER require exactly "YYMMDDhhmmssZ" (13 bytes)
// - BER allows "YYMMDDhhmm[ss](Z|+hhmm|-hhmm)"
// - UTCTime tag is IMPLICIT VisibleString; BER may be constructed; we concatenate primitive segments.
func ReadUtcTime(source []byte, ruleSet AsnEncodingRules, twoDigitYearMax int, expectedTag *Asn1Tag) (time.Time, int, error) {
	if twoDigitYearMax < 1 || twoDigitYearMax > 9999 {
		return time.Time{}, 0, newAsnContentError("")
	}

	tag := GetUtcTime()
	if expectedTag != nil {
		tag = *expectedTag
	}

	contents, consumed, err := getVisibleStringContents(source, ruleSet, tag, UniversalTagNumberUtcTime)
	if err != nil {
		return time.Time{}, 0, err
	}

	t, err := parseUtcTime(contents, ruleSet, twoDigitYearMax)
	if err != nil {
		return time.Time{}, 0, err
	}

	return t, consumed, nil
}

func parseUtcTime(content []byte, ruleSet AsnEncodingRules, twoDigitYearMax int) (time.Time, error) {
	const (
		NoSecondsZulu   = 11
		NoSecondsOffset = 15
		HasSecondsZulu  = 13
		HasSecondsOff   = 17
	)

	// DER/CER restricted to YYMMDDhhmmssZ
	if ruleSet == AsnEncodingRulesDER || ruleSet == AsnEncodingRulesCER {
		if len(content) != HasSecondsZulu {
			return time.Time{}, newAsnContentError("")
		}
	}

	// 11,13,15,17 legal. Range check + odd length requirement
	if len(content) < NoSecondsZulu || len(content) > HasSecondsOff || (len(content)&1) != 1 {
		return time.Time{}, newAsnContentError("")
	}

	rest := content

	year, err := parseNonNegativeIntAndSlice(&rest, 2)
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
	minute, err := parseNonNegativeIntAndSlice(&rest, 2)
	if err != nil {
		return time.Time{}, err
	}

	second := 0
	offsetHour := 0
	offsetMinute := 0
	minus := false

	if len(content) == HasSecondsOff || len(content) == HasSecondsZulu {
		second, err = parseNonNegativeIntAndSlice(&rest, 2)
		if err != nil {
			return time.Time{}, err
		}
	}

	if len(content) == NoSecondsZulu || len(content) == HasSecondsZulu {
		if len(rest) != 1 || rest[0] != 'Z' {
			return time.Time{}, newAsnContentError("")
		}
		offsetHour = 0
		offsetMinute = 0
	} else {
		if len(rest) != 5 {
			return time.Time{}, newAsnContentError("")
		}

		switch rest[0] {
		case '-':
			minus = true
		case '+':
			minus = false
		default:
			return time.Time{}, newAsnContentError("")
		}

		rest = rest[1:]
		offsetHour, err = parseNonNegativeIntAndSlice(&rest, 2)
		if err != nil {
			return time.Time{}, err
		}
		offsetMinute, err = parseNonNegativeIntAndSlice(&rest, 2)
		if err != nil {
			return time.Time{}, err
		}
		if len(rest) != 0 {
			return time.Time{}, newAsnContentError("")
		}
	}

	// ISO minute bounds
	if offsetMinute > 59 {
		return time.Time{}, newAsnContentError("")
	}

	// Apply TwoDigitYearMax mapping (exactly as runtime does)
	century := twoDigitYearMax / 100
	if year > (twoDigitYearMax % 100) {
		century--
	}
	scaledYear := century*100 + year

	offSeconds := offsetHour*3600 + offsetMinute*60
	if minus {
		offSeconds = -offSeconds
	}

	loc := time.FixedZone("", offSeconds)

	// Let time.Date validate ranges (month/day/hour/min/sec)
	t := time.Date(scaledYear, time.Month(month), day, hour, minute, second, 0, loc)
	if t.Year() != scaledYear || int(t.Month()) != month || t.Day() != day || t.Hour() != hour || t.Minute() != minute || t.Second() != second {
		return time.Time{}, newAsnContentError("")
	}

	return t, nil
}
