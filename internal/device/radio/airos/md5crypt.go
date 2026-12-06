package airos

import (
	"crypto/md5" //nolint:gosec // airOS stores MD5-crypt hashes; this makes one, it does not choose the scheme.
	"slices"
)

const (
	md5CryptMagic = "$1$"
	// cryptAlphabet is the base-64 alphabet of crypt(3).
	cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// md5Crypt returns the MD5-crypt hash ("$1$") of password with up to 8 characters of salt, the scheme airOS
// keeps in users.N.password and /etc/passwd. The radios have no tool that makes one: no mkpasswd, cryptpw
// or openssl.
// MD5-crypt is weak password storage, retained only for compatibility with the supported firmware.
// Changing this format without firmware support can lock out the radio:
// https://forum.unimus.net/viewtopic.php?t=1372
//
//nolint:mnd // The numbers are those of the MD5-crypt algorithm (crypt-md5.c of FreeBSD).
func md5Crypt(password, salt string) string {
	salt = salt[:min(len(salt), 8)]
	plain := []byte(password)
	sum := md5CryptRounds(md5CryptStart(plain, []byte(salt)), plain, []byte(salt))

	encoded := []byte(md5CryptMagic + salt + "$")
	for _, group := range [][3]int{{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}} {
		encoded = appendCrypt64(encoded, uint(sum[group[0]])<<16|uint(sum[group[1]])<<8|uint(sum[group[2]]), 4)
	}

	return string(appendCrypt64(encoded, uint(sum[11]), 2))
}

// md5CryptStart is the first digest of MD5-crypt.
//
//nolint:gosec // The scheme is the one airOS keeps; this package does not choose it.
func md5CryptStart(plain, salt []byte) [md5.Size]byte {
	alternate := md5.Sum(slices.Concat(plain, salt, plain))

	input := slices.Concat(plain, []byte(md5CryptMagic), salt)
	for left := len(plain); left > 0; left -= md5.Size {
		input = append(input, alternate[:min(left, md5.Size)]...)
	}

	for bits := len(plain); bits > 0; bits >>= 1 {
		if bits&1 != 0 {
			input = append(input, 0)
		} else {
			input = append(input, plain[0])
		}
	}

	// codeql[go/weak-sensitive-data-hashing] airOS only keeps MD5-crypt hashes; see md5Crypt.
	return md5.Sum(input)
}

// md5CryptRounds are the fixed 1000 rounds required by the legacy MD5-crypt format.
//
//nolint:gosec // The scheme is the one airOS keeps; this package does not choose it.
func md5CryptRounds(sum [md5.Size]byte, plain, salt []byte) [md5.Size]byte {
	for round := range 1000 {
		odd := round&1 != 0

		var block []byte

		if odd {
			block = slices.Clone(plain)
		} else {
			block = slices.Clone(sum[:])
		}

		if round%3 != 0 {
			block = append(block, salt...)
		}

		if round%7 != 0 {
			block = append(block, plain...)
		}

		if odd {
			block = append(block, sum[:]...)
		} else {
			block = append(block, plain...)
		}

		// codeql[go/weak-sensitive-data-hashing] airOS only keeps MD5-crypt hashes; see md5Crypt.
		sum = md5.Sum(block)
	}

	return sum
}

// appendCrypt64 appends count characters of value, the lowest 6 bits first.
func appendCrypt64(out []byte, value uint, count int) []byte {
	for range count {
		out = append(out, cryptAlphabet[value&0x3f])
		value >>= 6
	}

	return out
}
