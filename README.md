# hash-identifier

Paste a hash, get the likely algorithms ranked.

**Language:** Go · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Identify by length, charset and prefix (MD5, SHA-1/2, NTLM, bcrypt, argon2, sha512crypt...)
- Ranked guesses with the hashcat/john mode number
- stdin + file input, JSON output flag

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
