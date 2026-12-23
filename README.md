# hash-identifier

**Paste a hash, get the suspects ranked, with the hashcat mode for each.**

<img src="docs/hero.svg" width="480" alt="Four hash algorithms in a lineup, NTLM picked out">

It reads length, character set and prefix. No network calls, no telemetry.

## Try it

```
$ hash-identifier 31d6cfe0d16ae931b73c59d7e0c089c0
31d6cfe0…89c0  32 chars  hex
KNOWN  empty-password NTLM
▶ NTLM                    hashcat -m 1000   john --format=NT        known
  MD5                     hashcat -m 0      john --format=Raw-MD5
  MD4                     hashcat -m 900    john --format=Raw-MD4
  LM (full, two halves)   hashcat -m 3000   john --format=LM
```

`▶` is the best guess. **known** is a published value, **likely** is a telltale prefix or layout, **possible** means only length and charset matched.

## Install

Linux amd64:

```
base=https://github.com/zxndmxn/hash-identifier/releases/download/v0.3.1
curl -LO $base/hash-identifier-v0.3.1-linux-amd64
curl -LO $base/hash-identifier.bash
curl -LO $base/SHA256SUMS
sha256sum -c SHA256SUMS
install -Dm755 hash-identifier-v0.3.1-linux-amd64 ~/.local/bin/hash-identifier
install -Dm644 hash-identifier.bash ~/.local/share/bash-completion/completions/hash-identifier
```

Or with Go 1.26.12+: `go install github.com/zxndmxn/hash-identifier@v0.3.1`

## Use

```
hash-identifier [flags] [hash ...]
hash-identifier [flags] -f hashes.txt
cat hashes.txt | hash-identifier [flags]
hash-identifier --summary -f hashes.txt
```

`--explain` says why, `--json` prints JSON, `--summary` counts a whole file.

## Good to know

A plain hex string cannot be identified for certain. Order among same-length hashes is a judgment call, so if cracking finds nothing, try the next mode.

<details>
<summary><b>Flags, input rules and exit codes</b></summary>

```
hash-identifier [flags] [hash ...]
hash-identifier [flags] -f hashes.txt
cat hashes.txt | hash-identifier [flags]
hash-identifier --summary -f hashes.txt
```

| Flag | Meaning |
|------|---------|
| `-f file` | Read hashes from a file, one per line. `-f -` reads stdin. |
| `--json` | Print one JSON array instead of text. |
| `--summary` | Count best guesses and list unrecognised lines. File or stdin only, not with `--json`. |
| `--explain` | Add notes, caveats and why the best guess was picked. |
| `--no-color` | Never colour the output. |
| `--version` | Print the version. |

Text output is coloured only on a terminal. Setting `NO_COLOR` or passing
`--no-color` turns colour off; piped output never has escape codes.

With no hash arguments and no `-f`, hashes come from stdin. Blank lines are
skipped and surrounding whitespace is trimmed. Flags go before the hashes.
Hashes as arguments and `-f` cannot be combined.

Files and stdin are read one line at a time, so memory stays flat however long
the input is. A UTF-8 byte order mark at the start is ignored. A line longer
than 1 MiB is skipped: its line number goes to stderr, the rest of the input is
still processed, and the exit status is `2`. `--summary` lists the first 20
unrecognised lines and always gives the total.

Exit codes: `0` every input matched, `1` at least one input matched nothing,
`2` usage error, I/O error or a skipped line.

</details>

<details>
<summary><b>More examples and well-known values</b></summary>

### Examples

```
$ hash-identifier 5f4dcc3b5aa765d61d8327deb882cf99
5f4dcc3b…cf99  32 chars  hex
▶ MD5                     hashcat -m 0      john --format=Raw-MD5   possible
  NTLM                    hashcat -m 1000   john --format=NT
  MD4                     hashcat -m 900    john --format=Raw-MD4
  LM (full, two halves)   hashcat -m 3000   john --format=LM
```

The first line is the shortened input, its length and charset. `▶` marks the
best guess, and its last word says how strong it is:

| Word | Meaning |
|------|---------|
| known | the input is a published value |
| likely | a prefix or layout specific to one algorithm matched |
| possible | only length and charset matched |

The other candidates are listed below it.

```
$ hash-identifier --json '$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou'
[
  {
    "input": "$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou",
    "candidates": [
      {
        "rank": 1,
        "name": "bcrypt",
        "hashcat_mode": 3200,
        "john_format": "bcrypt",
        "confidence": "high"
      }
    ]
  }
]
```

### Several hashes

With more than one hash, each block's first line starts with its line number
(`arg N` for command-line arguments). `--summary` counts instead:

```
$ cat hashes.txt
5f4dcc3b5aa765d61d8327deb882cf99
8846f7eaee8fb117ad06bdd830b7586c
not-a-hash
$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou
$ hash-identifier --summary -f hashes.txt
4 lines, 1 unrecognised
     2  MD5      hashcat -m 0
     1  bcrypt   hashcat -m 3200
UNRECOGNISED
  line 3  not-a-hash
```

The counts are by best guess, so a 32-hex line counts as MD5 even though it
could be NTLM.

### Well-known values

Some hashes are public knowledge. When the whole input matches one, a
`KNOWN` line is printed above the guesses (JSON: a top-level `known` string,
left out otherwise). Matching is exact and ignores case and surrounding
whitespace.

```
$ hash-identifier --explain 31d6cfe0d16ae931b73c59d7e0c089c0
31d6cfe0…89c0  32 chars  hex
KNOWN  empty-password NTLM
▶ NTLM                    hashcat -m 1000   john --format=NT        known
  MD5                     hashcat -m 0      john --format=Raw-MD5
  MD4                     hashcat -m 900    john --format=Raw-MD4
  LM (full, two halves)   hashcat -m 3000   john --format=LM
  known: NTLM hash of an empty password (also MD4 of empty input)
  note: LM (full, two halves): hashcat wants the two 16-hex halves as separate lines
  why known: the whole input is a published value
```

| Value | Meaning | Source |
|-------|---------|--------|
| `aad3b435b51404eeaad3b435b51404ee` | LM, empty password | DES of `KGS!@#$%` with a zero key, recomputed in a test |
| `aad3b435b51404ee` | LM half, empty string | same derivation |
| `31d6cfe0d16ae931b73c59d7e0c089c0` | NTLM, empty password | RFC 1320 appendix A.5 (MD4 of empty input); cracked as empty with hashcat 6.2.6 `-m 1000` |
| `d41d8cd98f00b204e9800998ecf8427e` | MD5 of empty input | RFC 1321 appendix A.5 |
| SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 of empty input | | recomputed from Go's standard library in a test |

A known value also ranks its own algorithm first (empty LM puts LM first,
empty NTLM puts NTLM first, empty MD5 puts MD5 first). The other guesses keep
their usual order below it.

JSON fields: `rank`, `name`, `hashcat_mode`, `john_format` (left out when john
has no raw format), `confidence`, `note` (left out when empty). An input that
matches nothing has `"candidates": []`.

</details>

<details>
<summary><b>How guesses are ranked</b></summary>

The levels below are the JSON `confidence` values. Text output shows the
words `known`, `likely` and `possible` instead.

1. **high**: a prefix or layout belonging to one algorithm matched (`$2b$`,
   `$6$`, `$argon2id$` ...). These patterns do not overlap, so there is one guess.
2. **medium**: the top guess among algorithms that share a length and charset.
3. **low**: the rest of that group.

Among same-length hex hashes the order is fixed by how common the algorithm
is (MD5 before NTLM before MD4, SHA-256 before SHA3-256 and Keccak-256). That
order is a judgment call, not a measurement. A plain hex string cannot be
identified for certain from the string alone; treat `possible` as a starting
point and try the next modes if cracking finds nothing.

</details>

<details>
<summary><b>Supported algorithms</b></summary>

| Algorithm | Evidence | hashcat -m | john --format |
|-----------|----------|-----------:|---------------|
| bcrypt | `$2a$` `$2b$` `$2x$` `$2y$` | 3200 | bcrypt |
| argon2 (d, i, id) | `$argon2id$` etc. | 34000 | Argon2 |
| sha512crypt | `$6$` | 1800 | sha512crypt |
| sha256crypt | `$5$` | 7400 | sha256crypt |
| md5crypt | `$1$` | 500 | md5crypt |
| Apache apr1 | `$apr1$` | 1600 | md5crypt |
| phpass (WordPress, phpBB3) | `$P$` `$H$` | 400 | phpass |
| Django PBKDF2-SHA256 | `pbkdf2_sha256$` | 10000 | Django |
| MySQL 4.1/5.x | `*` + 40 hex | 300 | mysql-sha1 |
| MySQL323 | 16 hex | 200 | mysql |
| LM | 16 or 32 hex | 3000 | LM |
| MD5 | 32 hex | 0 | Raw-MD5 |
| NTLM | 32 hex | 1000 | NT |
| MD4 | 32 hex | 900 | Raw-MD4 |
| SHA-1 | 40 hex | 100 | Raw-SHA1 |
| SHA-224 | 56 hex | 1300 | Raw-SHA224 |
| SHA-256 | 64 hex | 1400 | Raw-SHA256 |
| SHA3-256 | 64 hex | 17400 | none |
| Keccak-256 | 64 hex | 17800 | Raw-Keccak-256 |
| SHA-384 | 96 hex | 10800 | Raw-SHA384 |
| SHA-512 | 128 hex | 1700 | Raw-SHA512 |
| SHA3-512 | 128 hex | 17600 | Raw-SHA3 |
| Keccak-512 | 128 hex | 18000 | Raw-Keccak |

Two quirks: hashcat takes MySQL 4.1/5.x without the leading `*` (john wants
it), and a full 32-hex LM hash has to be split into two 16-hex halves for
hashcat. The tool prints a note for both.

</details>

<details>
<summary><b>Where the mode numbers come from</b></summary>

- **hashcat modes**: `hashcat --help` and `hashcat -m N --example-hashes` on
  hashcat 6.2.6, the same list as the hashcat wiki example hashes page.
  `scripts/verify-hashcat.sh` cracks the sample hashes in `testdata/samples.tsv`
  with their claimed modes. Two samples are not cracked, and the script skips
  both: argon2 (mode 34000 is newer than 6.2.6) and the full 32-hex LM hash (it
  is the empty-password hash, and hashcat takes LM as 16-hex halves).
- **argon2, mode 34000**: not in 6.2.6. Taken from `src/modules/module_34000.c`
  on hashcat master (`KERN_TYPE = 34000`, `HASH_NAME = "Argon2"`). Not run locally.
- **john format names**: `FORMAT_LABEL` in the john-jumbo `src/*_fmt_plug.c`
  files (`BF_fmt.c`, `MD5_fmt.c`, `sha512crypt_fmt_plug.c`, `rawMD5_fmt_plug.c`,
  `argon2_fmt_plug.c` and so on). `NT` is the label john documents for
  `--format`; its source file was not re-checked.
- Samples are the passwords `password` (raw hashes, computed with Python
  `hashlib`; MD4 and NTLM are well-known values) or `hashcat` (hashcat's own
  example hashes, and the argon2 sample from `module_34000.c`). The full LM
  sample is the well-known empty-password hash.

</details>

<details>
<summary><b>Build and test</b></summary>

Rebuild the release byte for byte:

```
git clone --branch v0.3.1 https://github.com/zxndmxn/hash-identifier
cd hash-identifier
GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=v0.3.1" -o hash-identifier-v0.3.1-linux-amd64 .
sha256sum hash-identifier-v0.3.1-linux-amd64
``````

```
go test ./...
scripts/verify-hashcat.sh   # needs hashcat installed; slow, one launch per sample
```

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
