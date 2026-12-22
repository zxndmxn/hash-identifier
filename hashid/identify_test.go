package hashid

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

type sample struct {
	name string
	mode int
	hash string
}

// loadSamples reads the real hashes in testdata/samples.tsv. Every sample was
// cracked with its hashcat mode by scripts/verify-hashcat.sh (argon2 and the
// full LM hash excepted, see that script).
func loadSamples(t *testing.T) []sample {
	t.Helper()
	f, err := os.Open("../testdata/samples.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []sample
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		p := strings.Split(line, "\t")
		if len(p) != 4 {
			t.Fatalf("bad samples row: %q", line)
		}
		mode, err := strconv.Atoi(p[1])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, sample{name: p[0], mode: mode, hash: p[3]})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Every algorithm in the table must be recognised from a real hash, with the
// right hashcat mode, and every table row must be covered by a sample.
func TestEveryAlgorithmRecognisedFromRealHash(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range loadSamples(t) {
		t.Run(s.name, func(t *testing.T) {
			seen[s.name] = true
			var found *Candidate
			for _, c := range Identify(s.hash) {
				if c.Name == s.name {
					c := c
					found = &c
				}
			}
			if found == nil {
				t.Fatalf("%s not among guesses for %q: %+v", s.name, s.hash, Identify(s.hash))
			}
			if found.Hashcat != s.mode {
				t.Errorf("hashcat mode = %d, want %d", found.Hashcat, s.mode)
			}
		})
	}
	for _, a := range table {
		if !seen[a.Name] {
			t.Errorf("table row %q has no real sample in testdata/samples.tsv", a.Name)
		}
	}
}

// Structural formats must be the only answer and must be graded high.
func TestStructuralFormatsAreUnambiguous(t *testing.T) {
	for _, s := range loadSamples(t) {
		var a *Algorithm
		for i := range table {
			if table[i].Name == s.name {
				a = &table[i]
			}
		}
		if a == nil || a.Kind != Structural {
			continue
		}
		t.Run(s.name, func(t *testing.T) {
			got := Identify(s.hash)
			if len(got) != 1 {
				t.Fatalf("want exactly one guess, got %+v", got)
			}
			if got[0].Confidence != High || got[0].Rank != 1 {
				t.Errorf("got rank %d confidence %s, want rank 1 high", got[0].Rank, got[0].Confidence)
			}
		})
	}
}

func TestRankingOfAmbiguousHex(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string // names in rank order
	}{
		{"32 hex", "5f4dcc3b5aa765d61d8327deb882cf99",
			[]string{"MD5", "NTLM", "MD4", "LM (full, two halves)"}},
		{"16 hex", "7196759210defdc0", []string{"MySQL323", "LM (one 8-byte half)"}},
		{"40 hex", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", []string{"SHA-1", "MySQL 4.1/5.x (no *)"}},
		{"64 hex", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
			[]string{"SHA-256", "SHA3-256", "Keccak-256"}},
		{"128 hex",
			"b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86",
			[]string{"SHA-512", "SHA3-512", "Keccak-512"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Identify(c.input)
			if len(got) != len(c.want) {
				t.Fatalf("got %d guesses %+v, want %v", len(got), got, c.want)
			}
			for i, w := range c.want {
				if got[i].Name != w || got[i].Rank != i+1 {
					t.Errorf("rank %d = %q (rank field %d), want %q", i+1, got[i].Name, got[i].Rank, w)
				}
			}
			if got[0].Confidence != Medium {
				t.Errorf("top guess confidence = %s, want medium", got[0].Confidence)
			}
			for _, g := range got[1:] {
				if g.Confidence != Low {
					t.Errorf("%s confidence = %s, want low", g.Name, g.Confidence)
				}
			}
		})
	}
}

func TestInputHandling(t *testing.T) {
	const md5 = "5f4dcc3b5aa765d61d8327deb882cf99"
	cases := []struct {
		name    string
		input   string
		wantTop string // empty means no match
	}{
		{"surrounding whitespace", "  \t" + md5 + "\r\n", "MD5"},
		{"uppercase hex", strings.ToUpper(md5), "MD5"},
		{"empty", "", ""},
		{"spaces only", "   ", ""},
		{"not hex", "zzzz4dcc3b5aa765d61d8327deb882cf99", ""},
		{"odd length hex", md5 + "0", ""},
		{"too short", "abc123", ""},
		{"bcrypt one char short", "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.O", ""},
		{"sha512crypt bad charset", "$6$72820166$U4DVzpcYxgw7MVVDGGvB2/H5lRistD5.Ah4upwENR5UtffLR4X4SxSzfREv8z6wVl0jRFX40/KnYVvK4829kD!", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Identify(c.input)
			if got == nil {
				t.Fatal("Identify must return a non-nil slice")
			}
			if c.wantTop == "" {
				if len(got) != 0 {
					t.Fatalf("want no match, got %+v", got)
				}
				return
			}
			if len(got) == 0 || got[0].Name != c.wantTop {
				t.Fatalf("top guess = %+v, want %s", got, c.wantTop)
			}
		})
	}
}

func TestJohnFormatNames(t *testing.T) {
	want := map[string]string{
		"MD5": "Raw-MD5", "NTLM": "NT", "SHA-1": "Raw-SHA1", "SHA-256": "Raw-SHA256",
		"SHA-512": "Raw-SHA512", "bcrypt": "bcrypt", "sha512crypt": "sha512crypt",
		"argon2": "Argon2", "SHA3-256": "",
	}
	for _, a := range table {
		if w, ok := want[a.Name]; ok && a.John != w {
			t.Errorf("%s john format = %q, want %q", a.Name, a.John, w)
		}
	}
}
