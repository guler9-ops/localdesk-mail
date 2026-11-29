# Publication and private data

This repository is assembled from an explicit source-file allowlist in a new directory and new Git history. It is not an upload of a user's application folder, browser profile or backup.

The source export excludes mail databases and message archives, attachments, account configuration, OAuth tokens, passwords, private certificates and keys, saved sessions, screenshots, build transcripts, application archives and runtime binaries. Initial example mail bodies are removed from the public HTML.

Names such as `Vault`, `Session`, `Keychain` or `MailRepository` in a source filename describe program code. They do not contain the corresponding user's data store.

When the application is eventually built and configured, it will need the user's own local settings and explicit account connections. Running application code and publishing repository files are separate operations. Real user settings must never be committed to Git.

For issue reports, use invented addresses under `example.invalid` and synthetic messages. Do not submit passwords, tokens, complete headers, account exports, certificates, private keys, logs containing message bodies or unredacted screenshots.
