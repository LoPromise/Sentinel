# vendor/yara-sys — local patch of yara-sys 0.32.0

Byte-identical copy of the published `yara-sys` 0.32.0 crate (crates.io)
with exactly three files replaced by their upstream **v4.5.8** versions:

- `yara/libyara/modules/pe/authenticode-parser/authenticode.c`
- `yara/libyara/modules/pe/authenticode-parser/certificate.c`
- `yara/libyara/modules/pe/authenticode-parser/countersignature.c`

## Why

yara-sys 0.32.0 (latest) vendors **libyara 4.5.5**, whose PE authenticode
parser reads `ASN1_STRING` members directly (`->length`, `->data`). OpenSSL
4 made `ASN1_STRING` an opaque type (public headers ship only the forward
declaration), so the vendored cc build fails with
`invalid use of incomplete typedef 'ASN1_STRING'` on any system OpenSSL 4.x
(OpenSSL 3.x kept the struct visible in some distro header sets; Arch/CachyOS
ships 4.1.1 and fails).

Upstream fixed this in **yara 4.5.8** by switching to the accessor functions
`ASN1_STRING_length()` / `ASN1_STRING_get0_data()` (plus a small
`OPENSSL_VERSION_NUMBER` guard change `0x3000000f` -> `0x30000000`). The
4.5.5 -> 4.5.8 delta in these files is accessor-only; headers and all other
sources are unchanged.

Applied via `[patch.crates-io]` in the workspace root Cargo.toml. The patch
is only consumed when the `libyara` feature pulls in the `yara` crate;
without the feature cargo may note the unused patch (harmless).

## Refresh procedure

1. Download the crate: `curl -sL https://crates.io/api/v1/crates/yara-sys/<ver>/download -o yara-sys.crate`
2. Extract, copy the three files from
   `https://raw.githubusercontent.com/VirusTotal/yara/v4.5.8/libyara/modules/pe/authenticode-parser/<file>`
   (verify `diff` against the vendored versions shows accessor changes only).
3. Replace `vendor/yara-sys` wholesale; bump the patch entry if the version changed.
4. Drop the patch entirely once yara-sys vendors yara >= 4.5.8.