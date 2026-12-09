# Subject formatting golden data

Each `<name>.der` (or `<name>.cer`) is a certificate; `<name>.txt` holds the
one line `list-my-certs` must print for it. `tests/cert_subjects.rs` checks
every pair.

The format reproduces what the Windows tool always printed:
`CertNameToStrW(CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG)`.

**The expected lines here are derived from the documented rules and have not
been confirmed on Windows yet.** To confirm them, and to add real cases, run
check W2 from `cross-platform-support.md` on Windows and add pairs:

1. `sap-http-session-initializer.exe list-my-certs > list-my-certs.txt`
2. Export the public certificates (`Export-Certificate -Type CERT`, DER).
3. Put `<name>.cer` next to `<name>.txt`, matching the certificate by its
   subject from step 2 to its line in `list-my-certs.txt`. Each `.txt` holds
   only that one line.

Real corporate certificates contain names and email addresses: use them
locally, and commit only **synthetic** certificates with the same structure
(same string types such as BMPString, same attributes, same special
characters).

All certificates here are synthetic, generated with OpenSSL:

| Fixture | What it covers |
|---|---|
| `simple` | UTF8String values, PrintableString country |
| `printable` | PrintableString values |
| `bmpstring` | BMPString (UTF-16) values with a non-ASCII character |
| `teletex` | T61String holding Latin-1 bytes (`é` as `0xE9`, not valid UTF-8): the Latin-1 fallback. OpenSSL writes T61String this way; T61String with UTF-8 bytes is covered by the `decode_value` unit test in `src/cert.rs` |
| `multivalued` | multi-valued RDN (`CN + OU`, DER order) |
| `special_chars` | quoting of `,` `+` `"` |
| `leading_space` | quoting of leading/trailing spaces |
| `windows_names` | Windows names `E`, `S`, `L`, `T`, `G`, `SN`, `SERIALNUMBER`, `DC` |
| `unknown_oid` | `OID.x.y.z=` for UID and organizationIdentifier |
| `control_chars` | control characters (an ESC color sequence, a newline) escaped as `\u{1b}`, `\n`: deliberately **unlike** CertNameToStr, which prints them raw |
