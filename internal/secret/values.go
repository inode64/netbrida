package secret

import (
	"regexp"
	"strings"
)

// hidden is what is shown in place of a value.
const hidden = "<HIDDEN>"

// secretKey finds keys and keywords that name a secret in configuration files, as users.1.password=...,
// wpa.1.psk=..., snmp-server community NAME or "password":"...", up to where the value starts: a backup holds
// secrets the configuration of netbrida does not know, such as the key of a radio link. Before the value, a
// console command may tell the level it is for and how it is written, as in password level 15 7, password 15 or
// password encrypted. The settings of a Grandstream are P and a number, SIP passwords too: none of them tells which.
// Its groups are the separator when it is =, and the quote that opens the value.
var secretKey = regexp.MustCompile(
	`(?im)(?:^P\d+|[\w.-]*(?:password|passwd|secret|psk|passphrase|community|key)[\w.-]*)` +
		`["']?(?:[ \t]*(=)[ \t]*|(?:[ \t]*:[ \t]*|[ \t]+)(?:level[ \t]+\d+[ \t]+)?` +
		`(?:(?:\d|15|encrypted|unencrypted|md5)[ \t]+)*)(["']?)`,
)

// agentSecret finds what no keyword of its own names in the SNMP commands of a console: the community of snmp-server
// host, before the version or after it, and the passwords of snmp-server user, which follow auth or the algorithm.
// The order changes with the maker, so all the rest of the line is hidden. Its group is what stays.
var agentSecret = regexp.MustCompile(
	`(?i)(snmp-server[ \t]+(?:host[ \t]+\S+|user[ \t][^\r\n]*?[ \t](?:auth|md5|sha))[ \t]+)[^\r\n]+`,
)

// HideValues replaces what agentSecret finds, and the value of each secretKey, with <HIDDEN>. A quoted value ends
// at its quote; one after = at the end of the line, as airOS writes a passphrase with spaces; another at a space,
// as in a console command, where more may follow. The value is on the line of its key: a line ending in one, as
// authentication-method password, hides nothing of the next.
func HideValues(text string) string {
	text = agentSecret.ReplaceAllString(text, "${1}"+hidden)

	var parts []string

	last := 0

	for _, match := range secretKey.FindAllStringSubmatchIndex(text, -1) {
		// A key inside a value already hidden is part of it.
		if match[0] < last {
			continue
		}

		rest := text[match[1]:]
		ends := " \t\r\n"

		switch {
		case match[5] > match[4]:
			ends = text[match[4]:match[5]] + "\r\n"
		case match[2] >= 0:
			ends = "\r\n"
		}

		end := valueEnd(rest, ends)

		if end > 0 {
			parts = append(parts, text[last:match[1]], hidden)
			last = match[1] + end
		}
	}

	return strings.Join(append(parts, text[last:]), "")
}

// valueEnd is where the first of ends is in text, or its length without any. A quote escaped with a backslash, as
// JSON writes one, is part of the value.
func valueEnd(text, ends string) int {
	for index := 0; index < len(text); index++ {
		if text[index] == '\\' && index+1 < len(text) && (text[index+1] == '"' || text[index+1] == '\\') {
			index++

			continue
		}

		if strings.IndexByte(ends, text[index]) >= 0 {
			return index
		}
	}

	return len(text)
}
