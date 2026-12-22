package hashid

import (
	"crypto/des"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"strings"
	"testing"
)

func TestKnownLookup(t *testing.T) {
	cases := []struct {
		name, input, want string
	}{
		{"empty LM", "aad3b435b51404eeaad3b435b51404ee", "LM hash of an empty password"},
		{"empty NTLM", "31d6cfe0d16ae931b73c59d7e0c089c0", "NTLM hash of an empty password (also MD4 of empty input)"},
		{"uppercase", "31D6CFE0D16AE931B73C59D7E0C089C0", "NTLM hash of an empty password (also MD4 of empty input)"},
		{"whitespace", "  aad3b435b51404eeaad3b435b51404ee\n", "LM hash of an empty password"},
		{"LM half", "AAD3B435B51404EE", "LM half of an empty string (also the second half of any password of 7 characters or fewer)"},
		{"MD5 empty", "d41d8cd98f00b204e9800998ecf8427e", "MD5 of empty input"},
		{"not known", "5f4dcc3b5aa765d61d8327deb882cf99", ""},
		{"near miss", "31d6cfe0d16ae931b73c59d7e0c089c1", ""},
		{"substring is not a match", "aad3b435b51404eeaad3b435b51404ee00", ""},
		{"empty input", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Known(c.input)
			if got != c.want || ok != (c.want != "") {
				t.Errorf("Known(%q) = %q, %v; want %q", c.input, got, ok, c.want)
			}
		})
	}
}

func TestKnownTableIsSane(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range knownValues {
		if k.Hash != strings.ToLower(k.Hash) || seen[k.Hash] {
			t.Errorf("%s: must be lowercase and unique", k.Hash)
		}
		seen[k.Hash] = true
		if k.Label == "" || k.Short == "" || k.Source == "" {
			t.Errorf("%s: label and source are required", k.Hash)
		}
		if len(Identify(k.Hash)) == 0 {
			t.Errorf("%s: known value is not even recognised as a hash", k.Hash)
		}
	}
}

func TestKnownEmptyHashesMatchStdlib(t *testing.T) {
	hx := func(b []byte) string { return hex.EncodeToString(b) }
	m5, s1 := md5.Sum(nil), sha1.Sum(nil)
	s224, s256 := sha256.Sum224(nil), sha256.Sum256(nil)
	s384, s512 := sha512.Sum384(nil), sha512.Sum512(nil)
	want := map[string]string{
		"MD5 of empty input":     hx(m5[:]),
		"SHA-1 of empty input":   hx(s1[:]),
		"SHA-224 of empty input": hx(s224[:]),
		"SHA-256 of empty input": hx(s256[:]),
		"SHA-384 of empty input": hx(s384[:]),
		"SHA-512 of empty input": hx(s512[:]),
	}
	for label, hash := range want {
		if got, ok := Known(hash); !ok || got != label {
			t.Errorf("%s: Known(%s) = %q, %v", label, hash, got, ok)
		}
	}
}

// LM half = DES(key from the uppercased, zero padded 7-byte password, "KGS!@#$%").
// An empty password gives an all-zero key.
func TestKnownLMHalfIsDESOfKGS(t *testing.T) {
	c, err := des.NewCipher(make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	half := make([]byte, 8)
	c.Encrypt(half, []byte("KGS!@#$%"))
	h := hex.EncodeToString(half)
	if h != "aad3b435b51404ee" {
		t.Fatalf("DES derivation gave %s", h)
	}
	if _, ok := Known(h + h); !ok {
		t.Error("full empty LM hash not known")
	}
	if _, ok := Known(h); !ok {
		t.Error("empty LM half not known")
	}
}

// A known value ranks its own algorithm first and leaves the rest in their
// usual order below it.
func TestKnownValueRanksItsAlgorithmFirst(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"empty LM", "aad3b435b51404eeaad3b435b51404ee", []string{"LM (full, two halves)", "MD5", "NTLM", "MD4"}},
		{"empty NTLM", "31d6cfe0d16ae931b73c59d7e0c089c0", []string{"NTLM", "MD5", "MD4", "LM (full, two halves)"}},
		{"empty MD5 stays first", "d41d8cd98f00b204e9800998ecf8427e", []string{"MD5", "NTLM", "MD4", "LM (full, two halves)"}},
		{"uppercase", "31D6CFE0D16AE931B73C59D7E0C089C0", []string{"NTLM", "MD5", "MD4", "LM (full, two halves)"}},
		{"empty LM half", "aad3b435b51404ee", []string{"LM (one 8-byte half)", "MySQL323"}},
		{"empty SHA-256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", []string{"SHA-256", "SHA3-256", "Keccak-256"}},
		{"empty SHA-1", "da39a3ee5e6b4b0d3255bfef95601890afd80709", []string{"SHA-1", "MySQL 4.1/5.x (no *)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Identify(c.input)
			if len(got) != len(c.want) {
				t.Fatalf("got %+v, want %v", got, c.want)
			}
			for i, w := range c.want {
				if got[i].Name != w || got[i].Rank != i+1 {
					t.Errorf("position %d = %q (rank %d), want %q", i+1, got[i].Name, got[i].Rank, w)
				}
			}
			if got[0].Confidence != Medium {
				t.Errorf("top confidence = %s, want medium", got[0].Confidence)
			}
			for _, g := range got[1:] {
				if g.Confidence != Low {
					t.Errorf("%s confidence = %s, want low", g.Name, g.Confidence)
				}
			}
		})
	}
}

func TestEveryKnownValueNamesATableAlgorithmThatMatchesIt(t *testing.T) {
	for _, k := range knownValues {
		got := Identify(k.Hash)
		if len(got) == 0 || got[0].Name != k.Algo {
			t.Errorf("%s: top guess = %+v, want %q", k.Hash, got, k.Algo)
		}
	}
}
