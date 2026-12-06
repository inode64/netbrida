package network

import (
	"strings"
	"testing"
)

func FuzzSNMPWalk(f *testing.F) {
	f.Add(".1.3.6.1.2.1.1.1.0 = STRING: \"test|switch\"\n")
	f.Add(".1.3.6.1.2.1.1.3.0 = 12345\n")
	f.Fuzz(func(t *testing.T, text string) {
		result := fromNetSNMP(strings.Split(text, "\n"))
		for line := range strings.SplitSeq(strings.TrimSuffix(result, "\n"), "\n") {
			if line != "" && len(strings.SplitN(line, "|", 3)) != 3 {
				t.Fatalf("invalid record %q", line)
			}
		}
	})
}

func FuzzSanitize(f *testing.F) {
	f.Add("1.3.6.1|4|private", `{"replace":[["private","public"]],"forbid":["private"]}`)
	f.Add("1.3.6.1|4x|70726976617465", `{"replace":[["private","public"]]}`)
	f.Fuzz(func(t *testing.T, text, ruleText string) {
		parsed, err := parseRules([]byte(ruleText))
		if err != nil {
			return
		}

		output, count, err := sanitize(strings.Split(text, "\n"), parsed)
		if err == nil && strings.Count(output, "\n") != count {
			t.Fatalf("record count %d differs from output", count)
		}
	})
}
