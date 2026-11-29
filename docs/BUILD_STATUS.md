# Public build status

This is a source-review snapshot derived from the Version 36 development baseline. It preserves the existing application security checks.

The development build graph relies on historical internal verification receipts in addition to current program sources. Those receipts, machine-specific build inventories and development transcripts are excluded from this export. Copying the source files alone does not reproduce the original macOS package.

The retained build scripts describe that development process. They may refer to omitted historical paths, generated resources, downloaded Node/Python runtimes or compiled native components. They are not a verified public installation command.

The public build work remaining is to establish a source-only dependency closure, document and pin runtime acquisition, generate resource inventories from this repository, and reproduce the native macOS build while retaining permission, source-binding and cryptographic checks. No placeholder authority, fabricated verification receipt or disabled runtime guard should be used to make a build appear successful.

The portable syntax check needs Node.js 22 and Python 3. It parses source only. Native compilation requires macOS and the appropriate Apple development tools; no Linux application runtime is claimed.

The HTML title, generic icons, empty initial mailbox and source identity differ from the development archive. The old archive's successful build does not certify this derivative or its runtime behavior. A public binary release needs its own source-matched build, notices and privacy review.
