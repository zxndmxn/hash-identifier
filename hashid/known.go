package hashid

import "strings"

// KnownValue is a hash whose input is public knowledge, so seeing it tells
// you something no cracker is needed for.
type KnownValue struct {
	Hash   string // lowercase hex
	Algo   string // table Name of the algorithm this value belongs to; ranked first
	Label  string // what it is, printed after "known:"
	Short  string // the label in a few words
	Source string // where the claim comes from (checked by tests where computable)
}

const (
	srcRFC1321 = "RFC 1321 appendix A.5, MD5 test suite"
	srcRFC1320 = "RFC 1320 appendix A.5, MD4 test suite; NTLM is MD4 of the UTF-16LE password, and empty UTF-16LE is still empty; also cracked as an empty password with hashcat -m 1000 on 6.2.6"
	srcStdlib  = "hash of empty input, recomputed by TestKnownEmptyHashesMatchStdlib"
)

var knownValues = []KnownValue{
	{"aad3b435b51404eeaad3b435b51404ee", "LM (full, two halves)", "LM hash of an empty password", "empty-password LM",
		"each half is DES(key of zero bytes, \"KGS!@#$%\"), recomputed by TestKnownLMHalfIsDESOfKGS"},
	{"aad3b435b51404ee", "LM (one 8-byte half)", "LM half of an empty string (also the second half of any password of 7 characters or fewer)", "empty-string LM half",
		"same DES derivation as the full empty LM hash"},
	{"31d6cfe0d16ae931b73c59d7e0c089c0", "NTLM", "NTLM hash of an empty password (also MD4 of empty input)", "empty-password NTLM", srcRFC1320},
	{"d41d8cd98f00b204e9800998ecf8427e", "MD5", "MD5 of empty input", "empty-input MD5", srcRFC1321},
	{"da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA-1", "SHA-1 of empty input", "empty-input SHA-1", srcStdlib},
	{"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f", "SHA-224", "SHA-224 of empty input", "empty-input SHA-224", srcStdlib},
	{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256", "SHA-256 of empty input", "empty-input SHA-256", srcStdlib},
	{"38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b", "SHA-384", "SHA-384 of empty input", "empty-input SHA-384", srcStdlib},
	{"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", "SHA-512", "SHA-512 of empty input", "empty-input SHA-512", srcStdlib},
}

// Known returns what a hash is a well-known value of, matching the whole
// string case-insensitively after trimming whitespace.
func Known(input string) (label string, ok bool) {
	k, ok := lookupKnown(input)
	return k.Label, ok
}

// ShortLabel is Known in a few words, for terminal output.
func ShortLabel(input string) (label string, ok bool) {
	k, ok := lookupKnown(input)
	return k.Short, ok
}

func lookupKnown(input string) (KnownValue, bool) {
	s := strings.ToLower(strings.TrimSpace(input))
	for _, k := range knownValues {
		if k.Hash == s {
			return k, true
		}
	}
	return KnownValue{}, false
}
