package snmpports

import (
	"context"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// MAU-MIB indexes these rows by ifIndex and MAU index. Multiple media may belong to one interface.
const tenBaseT = "10BASE-T"

const ifMauType = ".1.3.6.1.2.1.26.2.1.1.3"

func interfaceMedia(ctx context.Context, client snmpclient.Agent) (map[int]string, error) {
	values, err := walk(ctx, client, ifMauType)
	if err != nil {
		return nil, err
	}

	media := map[int]string{}
	ambiguous := map[int]bool{}

	for key, variable := range values[0] {
		number, _, found := strings.Cut(key, ".")

		index, parseErr := strconv.Atoi(number)
		if !found || parseErr != nil || index <= 0 {
			continue
		}

		medium := mauType(variable.Value)
		if medium == "" {
			continue
		}

		if previous := media[index]; previous != "" && previous != medium {
			ambiguous[index] = true
		}

		media[index] = medium
	}

	for index := range ambiguous {
		delete(media, index)
	}

	return media, nil
}

// IANA-MAU-MIB dot3MauType identities describe the actual Ethernet PHY, not a port's maximum speed.
// Unknown/new identities remain unavailable rather than being guessed from the interface name.
func mauType(oid string) string {
	value, found := strings.CutPrefix(strings.TrimPrefix(oid, "."), "1.3.6.1.2.1.26.4.")
	if !found {
		return ""
	}
	// Some D-Link agents append an instance zero to an OBJECT-IDENTITY value.
	value = strings.TrimSuffix(value, ".0")
	types := map[string]string{
		"5": tenBaseT, "10": tenBaseT, "11": tenBaseT, "12": "10BASE-FL", "13": "10BASE-FL",
		"14": "100BASE-T4", "15": "100BASE-TX", "16": "100BASE-TX", "17": "100BASE-FX", "18": "100BASE-FX",
		"19": "100BASE-T2", "20": "100BASE-T2", "21": "1000BASE-X", "22": "1000BASE-X",
		"23": "1000BASE-LX", "24": "1000BASE-LX", "25": "1000BASE-SX", "26": "1000BASE-SX",
		"27": "1000BASE-CX", "28": "1000BASE-CX", "29": "1000BASE-T", "30": "1000BASE-T",
		"31": "10GBASE-X", "32": "10GBASE-LX4", "33": "10GBASE-R", "34": "10GBASE-ER",
		"35": "10GBASE-LR", "36": "10GBASE-SR", "41": "10GBASE-CX4", "54": "10GBASE-T", "55": "10GBASE-LRM",
		"56": "1000BASE-KX", "57": "10GBASE-KX4", "58": "10GBASE-KR", "71": "40GBASE-CR4",
		"72": "40GBASE-SR4", "74": "40GBASE-LR4", "88": "25GBASE-CR", "93": "25GBASE-SR",
		"94": "25GBASE-T", "103": "2.5GBASE-T", "104": "5GBASE-T",
	}

	return types[value]
}
