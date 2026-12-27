# Third-party notices — localdesk-mail

The root MIT license applies to the project’s own contributions. It does not replace the licenses or copyright notices of third-party code. The paths below refer to the public source tree. No Microsoft affiliation or endorsement is asserted.

## ical.js — MPL-2.0

Upstream: https://github.com/kewisch/ical.js/ · package version 2.2.1 · author Philipp Kewisch and upstream contributors. Full license: [third_party/ical.js/LICENSE](third_party/ical.js/LICENSE). Upstream README and package metadata are retained alongside it, byte-identically from the actual Source36 package.

The following source files retain their original MPL-2.0 copyright/license headers and remain available under MPL-2.0, including any local modifications. The project MIT license does not relicense these covered files.

- `outputs/Outlook-Calendar-binary.mjs`
- `outputs/Outlook-Calendar-component.mjs`
- `outputs/Outlook-Calendar-component_parser.mjs`
- `outputs/Outlook-Calendar-design.mjs`
- `outputs/Outlook-Calendar-duration.mjs`
- `outputs/Outlook-Calendar-event.mjs`
- `outputs/Outlook-Calendar-helpers.mjs`
- `outputs/Outlook-Calendar-module.mjs`
- `outputs/Outlook-Calendar-parse.mjs`
- `outputs/Outlook-Calendar-period.mjs`
- `outputs/Outlook-Calendar-property.mjs`
- `outputs/Outlook-Calendar-recur.mjs`
- `outputs/Outlook-Calendar-recur_expansion.mjs`
- `outputs/Outlook-Calendar-recur_iterator.mjs`
- `outputs/Outlook-Calendar-stringify.mjs`
- `outputs/Outlook-Calendar-time.mjs`
- `outputs/Outlook-Calendar-timezone.mjs`
- `outputs/Outlook-Calendar-timezone_service.mjs`
- `outputs/Outlook-Calendar-types.mjs`
- `outputs/Outlook-Calendar-utc_offset.mjs`
- `outputs/Outlook-Calendar-vcard_time.mjs`

Local provenance records name upstream commit `e6b2e61930d819ff72a7e5b399d52c8b92131106` and document timezone/UTC-offset changes. Renamed local import paths and later changes must not be described as an unchanged upstream distribution. The adjacent upstream README/package are retained provenance, not the project’s own build instructions.

## MailDkimVendor.mjs — embedded MIT and BSD-3-Clause notices

`outputs/MailDkimVendor.mjs` includes the complete existing license/copyright blocks for these 16 versioned components. Keep that header intact in source copies and derived distributions; the root project license does not replace it. These labels are the bundle’s existing provenance, not a claim that a new independent transitive SBOM has been completed.

| Component | Version | Existing license |
| --- | --- | --- |
| `punycode.js` | 2.3.1 | MIT |
| `libbase64` | 1.4.1 | MIT |
| `libqp` | 3.0.1 | MIT |
| `safer-buffer` | 2.1.2 | MIT |
| `iconv-lite` | 0.7.3 | MIT |
| `encoding-japanese` | 2.5.0 | MIT |
| `libmime` | 5.6.4 | MIT |
| `mailauth` | 8.1.0 | MIT |
| `tldts` | 7.4.19 | MIT |
| `@hapi/hoek` | 11.0.7 | BSD-3-Clause |
| `joi` | 18.3.2 | BSD-3-Clause |
| `@hapi/formula` | 3.0.2 | BSD-3-Clause |
| `@hapi/pinpoint` | 2.0.1 | BSD-3-Clause |
| `@hapi/topo` | 6.0.2 | BSD-3-Clause |
| `@hapi/address` | 5.1.1 | BSD-3-Clause |
| `@hapi/tlds` | 1.1.7 | BSD-3-Clause |

The preserved header also contains DefinitelyTyped credits for `@types/encoding-japanese` 2.2.1, including its Microsoft Corporation copyright notice and named contributors. That MIT type-definition notice is unrelated to permission to use Microsoft Outlook names or logos. MIT notices and BSD copyright/conditions/disclaimers/non-endorsement text remain in the original bundle header.

## Time-zone data

`outputs/Outlook-Calendar-Zone-Data.mjs` identifies its data as derived from public-domain IANA tzdata and retains its dataId. Preserve that provenance. The IANA distribution’s license is at https://data.iana.org/time-zones/tzdb/LICENSE; it identifies specific BSD exceptions for certain C source files. This notice does not imply those C files or a timezone executable are bundled here.

## Public-export line symbols

The public preview uses generic line drawings under the project MIT license. The substitution affects only the 32-key declarative path table. It is not Microsoft icon artwork and does not alter the icon renderer or control handlers. Original historical snapshots remain unchanged. The inspected original table has generic functional shapes and no dedicated Outlook/O/Microsoft-logo key, but its external design provenance was not established. No statement about all other UI artwork follows from replacing this one table.

## Source-only scope

This notice covers the identified source components only. It does not license Microsoft product names/logos, Apple SDKs/system assets, or third-party binaries. A separate binary distribution containing Node.js/Python/OpenSSL, native addons or additional bundled dependencies must retain those components’ own complete license/notice sets. The project MIT license alone is not approval for redistributing any such runtime or SDK. The two compiled Node addons in the development baseline are excluded from this source preview.

Official project license text source: https://opensource.org/license/mit . Third-party license texts remain independently applicable.


## Additional source export notices

This repository includes additional native/build adapter source files and project patch files beyond the narrow Source36 snapshot. The root MIT license is for the project’s own contributions; existing third-party notices are retained independently.

The 12 retained S/MIME-related `.patch` files target this project’s JavaScript, HTML and Swift files. They are not patches against the OpenSSL library source tree. Some local C adapters include and call the Node-API/OpenSSL interfaces. Those API references do not mean that an OpenSSL runtime, Apple SDK, or other third-party binary is included or relicensed by the project MIT license. The existing `work/smime-cms-worker/LICENSE-PROVENANCE.json` documents that adapter’s locally authored provenance; it is not a replacement for third-party notices.

Complete pre-existing Node.js/OpenSSL third-party license texts are retained at the following paths. They include the OpenSSL Apache-2.0 license section and other Node dependency notices. Keep the files intact; they are intentionally not replaced by a short “MIT” statement:

- `work/mac-runtime/arm64/NODE-LICENSE`
- `work/mac-runtime/x86_64/NODE-LICENSE`
- `outputs/SMIMELegacyRead/NODE-OPENSSL-LICENSE`
- `outputs/SMIMERecipientPolicy/NODE-OPENSSL-LICENSE`
- `work/smime-encryption-workflow/product-resources-48806/Resources/SMIMEPrivate/NODE-OPENSSL-LICENSE`
- `work/smime-encryption-workflow/product-resources-48806/Resources/SMIMEVerify/NODE-OPENSSL-LICENSE`
- `work/smime-encryption-workflow/product-resources-48806/Resources/runtime/arm64/NODE-LICENSE`
- `work/smime-encryption-workflow/product-resources-48806/Resources/runtime/x86_64/NODE-LICENSE`
- `work/smime-signing-product/private-resource-stage/Resources/SMIMEVerify/NODE-OPENSSL-LICENSE`

These are textual notices/build provenance. They do not assert that the historical product-resource trees contain a runnable release. This source export excludes the prebuilt `.node` files and executable runtime blobs identified in the original Source36/Paket provenance. Build prerequisites and missing historical build receipts are described separately in the project README. A future actual binary distribution or vendored upstream library must be reviewed against its own complete license/NOTICE requirements; this source-only addendum is not that distribution approval.
