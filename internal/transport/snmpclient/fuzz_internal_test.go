package snmpclient

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzSNMPOctets(f *testing.F) {
	f.Add([]byte("camera"))
	f.Add([]byte{0, 255, '|', '\n'})
	f.Fuzz(func(t *testing.T, data []byte) {
		tag, value := octets(data)

		variable := Variable{OID: "1.3.6.1.2.1.1.1.0", Type: tag, Value: value}
		if !bytes.Equal(variable.Bytes(), data) {
			t.Fatal("SNMP octets did not round-trip")
		}

		if strings.ContainsAny(value, "|\r\n") {
			t.Fatal("value breaks snmprec record framing")
		}

		_ = variable.Display()
		_ = variable.Text()
	})
}
