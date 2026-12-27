# LocalDesk Mail

An independent, experimental mail, calendar, contacts and tasks application for macOS. This is a source-review preview based on the Version 36 development baseline. It is not affiliated with Microsoft.

The project is still in development. It has not reached complete Outlook feature parity, and this public source derivative has not completed a full application build. Community review, reproducibility work and carefully described bug reports are welcome.

## Future themes

In Settings, open Appearance and choose Future · Light or Future · Dark. To switch back, choose Light, Dark or System default. Both palettes use local fonts and require no downloads.

## What is included

The repository contains application sources, native macOS source components, selected build tools and third-party notices. Existing internal filenames containing `Outlook` are retained for source compatibility. The public HTML uses a neutral title and newly drawn generic icons, and starts with no example messages.

Personal mail, attachments, account configuration, passwords, tokens, certificates, browser profiles, local databases, internal test transcripts, compiled applications and bundled runtimes are excluded from this source export. No previous Git history is imported.

## License and scope

The [MIT license](LICENSE) covers original project contributions. See [third-party notices](THIRD_PARTY_NOTICES.md) for the MPL-2.0 calendar sources, embedded MIT and BSD-3-Clause notices, and runtime license texts. This preview contains no installable macOS package.

## Check the source

From a Git checkout with Node.js 22 and Python 3, run:

```sh
python3 tools/check-public.py
node --experimental-vm-modules tools/check-syntax.mjs . --include-build-tools
```

The first command verifies the tracked inventory, content hashes and selected third-party notices. The second parses JavaScript, executable HTML script bodies and Python sources. It does not run the application, connect accounts, send mail, invoke native security components or prove runtime correctness. No npm dependencies need to be installed.

## Build status

The original macOS build uses internal historical verification inputs. Those inputs are excluded from this public source snapshot. A fresh public build procedure is still being prepared; the existing build scripts are reference material and may depend on absent files. See [build status](docs/BUILD_STATUS.md).

The original Version 36 application archive is not included in this repository. The public source differs from that development archive through privacy and presentation changes, so its checks must be evaluated separately.

## Feedback and current work

Please use [GitHub Issues](https://github.com/guler9-ops/localdesk-mail/issues) for reproducible reports using synthetic data. Include the source commit, operating-system version, steps and the expected result. Do not attach real messages, credentials, account exports or unredacted screenshots.

Current work includes account onboarding, large folder collections, draft-image persistence, calendar and reminder edge cases, tasks, certificate workflows and safe individual-copy mail sending. Social, Sprachwerk/HFDM and webhook integrations are scheduled after the remaining core work. Public release of this snapshot does not mark those items complete.

## License

Project-authored material is offered under the [MIT License](LICENSE). Third-party material retains its own notices and licenses, including the MPL-2.0 calendar sources and the MIT/BSD notices embedded in the DKIM bundle. See [third-party notices](THIRD_PARTY_NOTICES.md).

## Deutsch

LocalDesk Mail ist ein unabhängiger Entwicklungsstand zur öffentlichen Quellcodeprüfung. Der vollständige öffentliche App-Bau ist noch offen. Persönliche Mails und Kontodaten gehören nicht in dieses Repository oder in Fehlermeldungen. Rückmeldungen mit künstlichen Testdaten sind willkommen.
