# hash-identifier

Paste a hash, get the likely algorithms ranked.

**Language:** Go · **Interface:** CLI only · **Status:** v0.2

It looks at length, character set and prefix, then prints each guess with the
hashcat mode number and john format name. It makes no network calls and sends
no telemetry. Use only on systems you own or are authorized to test.

## Install

Download the `linux-amd64` binary from the latest release, or build from a
checkout (needs Go 1.24 or newer):

```
go build -trimpath -ldflags "-s -w -X main.version=v0.1.0" -o hash-identifier .
```

## Usage

```
hash-identifier [flags] [hash ...]
hash-identifier [flags] -f hashes.txt
cat hashes.txt | hash-identifier [flags]
```

| Flag | Meaning |
|------|---------|
| `-f file` | Read hashes from a file, one per line. `-f -` reads stdin. |
| `--json` | Print one JSON array instead of text. |
| `--version` | Print the version. |

With no hash arguments and no `-f`, hashes come from stdin. Blank lines are
skipped and surrounding whitespace is trimmed. Flags go before the hashes.
Hashes as arguments and `-f` cannot be combined.

Exit codes: `0` every input matched, `1` at least one input matched nothing,
`2` usage or I/O error.

### Examples

```
$ hash-identifier 5f4dcc3b5aa765d61d8327deb882cf99
5f4dcc3b5aa765d61d8327deb882cf99
  1. MD5                          hashcat -m 0     john --format=Raw-MD5       medium
  2. NTLM                         hashcat -m 1000  john --format=NT            low
  3. MD4                          hashcat -m 900   john --format=Raw-MD4       low
  4. LM (full, two halves)        hashcat -m 3000  john --format=LM            low  (hashcat wants the two 16-hex halves as separate lines)
```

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

### Well-known values

Some hashes are public knowledge. When the whole input matches one, a
`known:` line is printed above the ranking (JSON: a top-level `known` string,
left out otherwise). Matching is exact and ignores case and surrounding
whitespace.

```
$ hash-identifier 31d6cfe0d16ae931b73c59d7e0c089c0
31d6cfe0d16ae931b73c59d7e0c089c0
  known: NTLM hash of an empty password (also MD4 of empty input)
  1. NTLM                         hashcat -m 1000  john --format=NT            medium
  2. MD5                          hashcat -m 0     john --format=Raw-MD5       low
  ...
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

## How guesses are ranked

1. **high**: a prefix or layout belonging to one algorithm matched (`$2b$`,
   `$6$`, `$argon2id$` ...). These patterns do not overlap, so there is one guess.
2. **medium**: the top guess among algorithms that share a length and charset.
3. **low**: the rest of that group.

Among same-length hex hashes the order is fixed by how common the algorithm
is (MD5 before NTLM before MD4, SHA-256 before SHA3-256 and Keccak-256). That
order is a judgment call, not a measurement. A plain hex string cannot be
identified for certain from the string alone; treat `medium` as a starting
point and try the next modes if cracking finds nothing.

## Supported

| Algorithm | Evidence | hashcat -m | john --format |
|-----------|----------|-----------:|---------------|
| bcrypt | `$2a$` `$2b$` `$2x$` `$2y$` | 3200 | bcrypt |
| argon2 (d, i, id) | `$argon2id$` etc. | 34000 | argon2 |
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

## Where the mode numbers come from

- **hashcat modes**: `hashcat --help` and `hashcat -m N --example-hashes` on
  hashcat 6.2.6, the same list as the hashcat wiki example hashes page. Every
  sample hash in `testdata/samples.tsv` was cracked with its claimed mode by
  `scripts/verify-hashcat.sh`.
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

## Development

```
go test ./...
scripts/verify-hashcat.sh   # needs hashcat installed; slow, one launch per sample
```

## Rules

- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
