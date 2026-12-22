// Package hashid guesses which hash algorithm produced a given string, using
// only its length, character set and prefix. It never touches the network.
package hashid

import "regexp"

// Kind says how strong the evidence for an algorithm is.
type Kind int

const (
	// Structural means the string carries a prefix or layout specific to the
	// algorithm (for example "$2b$" for bcrypt).
	Structural Kind = iota
	// Shape means only the length and hex charset matched, so several
	// algorithms are equally possible.
	Shape
)

// Algorithm is one row of the detector table.
type Algorithm struct {
	Name    string
	Hashcat int    // hashcat -m mode number
	John    string // john --format= name, empty when john has no raw format for it
	Kind    Kind
	Prior   int    // how common the algorithm is in the wild; breaks ties among Shape rows
	Note    string // caveat shown next to the guess, may be empty
	re      *regexp.Regexp
}

func hexRe(lengths string) *regexp.Regexp {
	return regexp.MustCompile(`^[0-9A-Fa-f]{` + lengths + `}$`)
}

func structRe(pattern string) *regexp.Regexp {
	return regexp.MustCompile(pattern)
}

// Sources for the mode numbers and format names (checked 2026-12-20):
//
//	hashcat: `hashcat --help` and `hashcat -m N --example-hashes` on 6.2.6, plus every
//	         sample hash in the test suite cracked with its mode. Argon2 (34000) is
//	         newer than 6.2.6, so it comes from src/modules/module_34000.c on hashcat master.
//	john:    FORMAT_LABEL in the john-jumbo (bleeding-jumbo) src/*_fmt_plug.c files.
//	         The "NT" label is the one john documents for --format and was not
//	         re-checked against source.
var table = []Algorithm{
	// Structural: a prefix or layout identifies these.
	{Name: "bcrypt", Hashcat: 3200, John: "bcrypt", Kind: Structural,
		re: structRe(`^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$`)},
	{Name: "argon2", Hashcat: 34000, John: "Argon2", Kind: Structural,
		Note: "hashcat 7.x or newer only",
		re:   structRe(`^\$argon2(id|i|d)\$(v=\d+\$)?m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$`)},
	{Name: "sha512crypt", Hashcat: 1800, John: "sha512crypt", Kind: Structural,
		re: structRe(`^\$6\$(rounds=\d+\$)?[^$:]{0,16}\$[./0-9A-Za-z]{86}$`)},
	{Name: "sha256crypt", Hashcat: 7400, John: "sha256crypt", Kind: Structural,
		re: structRe(`^\$5\$(rounds=\d+\$)?[^$:]{0,16}\$[./0-9A-Za-z]{43}$`)},
	{Name: "md5crypt", Hashcat: 500, John: "md5crypt", Kind: Structural,
		re: structRe(`^\$1\$[^$:]{0,8}\$[./0-9A-Za-z]{22}$`)},
	{Name: "Apache apr1 (MD5)", Hashcat: 1600, John: "md5crypt", Kind: Structural,
		re: structRe(`^\$apr1\$[^$:]{0,8}\$[./0-9A-Za-z]{22}$`)},
	{Name: "phpass (WordPress, phpBB3)", Hashcat: 400, John: "phpass", Kind: Structural,
		re: structRe(`^\$[PH]\$[./0-9A-Za-z]{31}$`)},
	{Name: "Django PBKDF2-SHA256", Hashcat: 10000, John: "Django", Kind: Structural,
		re: structRe(`^pbkdf2_sha256\$\d+\$[^$:]+\$[A-Za-z0-9+/]{43}=$`)},
	{Name: "MySQL 4.1/5.x", Hashcat: 300, John: "mysql-sha1", Kind: Structural,
		Note: "for hashcat drop the leading *",
		re:   structRe(`^\*[0-9A-Fa-f]{40}$`)},

	// Shape: only length and charset. Prior orders rows of the same length.
	{Name: "MySQL323", Hashcat: 200, John: "mysql", Kind: Shape, Prior: 60, re: hexRe("16")},
	{Name: "LM (one 8-byte half)", Hashcat: 3000, John: "LM", Kind: Shape, Prior: 50, re: hexRe("16")},
	{Name: "MD5", Hashcat: 0, John: "Raw-MD5", Kind: Shape, Prior: 100, re: hexRe("32")},
	{Name: "NTLM", Hashcat: 1000, John: "NT", Kind: Shape, Prior: 90, re: hexRe("32")},
	{Name: "MD4", Hashcat: 900, John: "Raw-MD4", Kind: Shape, Prior: 40, re: hexRe("32")},
	{Name: "LM (full, two halves)", Hashcat: 3000, John: "LM", Kind: Shape, Prior: 30,
		Note: "hashcat wants the two 16-hex halves as separate lines", re: hexRe("32")},
	{Name: "SHA-1", Hashcat: 100, John: "Raw-SHA1", Kind: Shape, Prior: 100, re: hexRe("40")},
	{Name: "MySQL 4.1/5.x (no *)", Hashcat: 300, John: "mysql-sha1", Kind: Shape, Prior: 20,
		Note: "john wants the leading *", re: hexRe("40")},
	{Name: "SHA-224", Hashcat: 1300, John: "Raw-SHA224", Kind: Shape, Prior: 100, re: hexRe("56")},
	{Name: "SHA-256", Hashcat: 1400, John: "Raw-SHA256", Kind: Shape, Prior: 100, re: hexRe("64")},
	{Name: "SHA3-256", Hashcat: 17400, John: "", Kind: Shape, Prior: 40, re: hexRe("64")},
	{Name: "Keccak-256", Hashcat: 17800, John: "Raw-Keccak-256", Kind: Shape, Prior: 35, re: hexRe("64")},
	{Name: "SHA-384", Hashcat: 10800, John: "Raw-SHA384", Kind: Shape, Prior: 100, re: hexRe("96")},
	{Name: "SHA-512", Hashcat: 1700, John: "Raw-SHA512", Kind: Shape, Prior: 100, re: hexRe("128")},
	{Name: "SHA3-512", Hashcat: 17600, John: "Raw-SHA3", Kind: Shape, Prior: 40, re: hexRe("128")},
	{Name: "Keccak-512", Hashcat: 18000, John: "Raw-Keccak", Kind: Shape, Prior: 35, re: hexRe("128")},
}
