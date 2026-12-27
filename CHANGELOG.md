# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Make `test-linux` refuse macOS and mismatched images, and limit native Linux runs to 30 minutes by default. (WO-805)
- WO-874: Check the SSE idle timer directly after overflow delivery so a slow scan no longer causes a test timeout.
- Restore macOS checks and release builds with macos-15 and Xcode 16.4, and update parse5 to 8.1.1 to resolve the extension audit failure (WO-885).

## [0.46.0] - 2026-12-23

### Added
<!-- WO-792: install the local release CLI atomically and expose stale PATH copies. -->
- Add `make install` to build and atomically install `pastewatch-cli` into `INSTALL_DIR` (default `~/.local/bin`), report its version and PATH resolution, and fail if PATH selects a different copy.

### Security
<!-- WO-789@v2: sk-sp- plan keys fell to the ambiguous Credential class and the MCP read returned them unmasked. -->
- Detect Alibaba Model Studio `sk-sp-` plan keys (Coding Plan, Token Plan) as intrinsic DashScope API keys, so the MCP read masks them and `scan --check` blocks them instead of passing them as advisory Credential findings. (WO-789)
<!-- WO-804@v6: fix planned advisory-only matches as moves, copying WO-756's JSON token advisories into .env without patching the source. -->
- `fix` now plans moves only for matches the mutation choke point authorizes (intrinsic format, exact known secret, custom rule); advisory-only findings — including WO-756's token-located JSON advisories — are listed as "advisory, not moved" with type, file and line, and are never copied into `.env`. (WO-804)

### Changed
- Repository: a temporary `.pastewatchignore` excludes the secret-shaped test fixtures and the detector-pattern sources from directory scans of this repository; it is removed once the fixtures are built at runtime (WO-795).
<!-- WO-791@v1: a committed .verify defines the repository's local build-and-test gate. -->
- Add a root `.verify` that runs `swift build && swift test`, the repository's local build-and-test gate for pre-push and local verification. (WO-791)

### Fixed
<!-- WO-756@v2: advisory-only matches in escaped JSON strings no longer make the whole file unscannable. -->
- Report a pattern match that carries no mutation authorization (File Path, keyword-pattern Credential, API Key without a provider format) inside a JSON-escaped string at its string token, with line and `byte_offset`, instead of failing the file as unscannable; `scan --file`, `scan --dir` and the protected read now complete (exit 0 or 6, never 2) on JSON such as hook fixtures and tokencontrol `report.json`. An intrinsic-format secret inside an escaped token, and a key-named JSON credential whose value is escaped, still fail closed (exit 2). (WO-756)

## [0.45.3] - 2026-10-30

### Fixed
<!-- WO-737@v1: app and GUI assets share a universal binary instead of architecture-specific build paths. -->
- Build the macOS app and standalone GUI binary with both Apple Silicon and Intel slices, and check macOS executable architectures before publication and during release verification. (WO-737)

## [0.45.2] - 2026-10-30

### Fixed
<!-- WO-735@v1: macOS app assets must pass signing and notarization proofs before the shared upload. -->
- Sign and notarize the macOS app, its disk image, and the standalone GUI executable before publication; staple the app and disk image, and verify published app checksums, Developer ID signing, and the stapled ticket. (WO-735)

<!-- WO-734@v1: visible signing phases and bounded retries explain release verification delays. -->
- Show signing-phase and download progress, pass through release-verifier diagnostics, and retry post-upload verification with bounded backoff. (WO-734)

## [0.45.1] - 2026-10-28

### Changed
<!-- WO-732@v2: local Developer ID signing and notarization precede Homebrew cask publication. -->
- Sign and notarize the macOS CLI with Developer ID before publishing its Homebrew cask; release verification checks the signature and hardened runtime, and newly rendered casks omit the deprecated URL verification parameter. (WO-732)

### Fixed
<!-- WO-733@v1: Linux runtime independence is checked before binaries can be published. -->
- Link the Swift runtime into Linux binaries so they no longer require a Swift toolchain; libcurl remains required and is present on Homebrew hosts. Check startup on plain Debian for both release architectures and in Linux PR CI. Static Linux builds install the libcurl development package on non-container runners. (WO-733)

## [0.45.0] - 2026-10-27

### Changed
<!-- WO-731@v2: publish a cross-platform CLI cask with fail-loud and stale-write-safe tap updates. -->
- Publish `pastewatch-cli` as the `ppiankov/tap/pastewatch` Homebrew cask. Automatic migration requires a trusted cask and an existing Caskroom, so many formula users must migrate manually: `brew uninstall --formula pastewatch` then `brew install --cask ppiankov/tap/pastewatch`. (WO-731)
<!-- WO-731@v2: the release workflow source check follows the publisher into its script. -->
- Check that release assets are published before the Homebrew cask is written. (WO-731)

## [0.44.2] - 2026-10-26

### Fixed
<!-- WO-717@v2: help flags belong to the parser while validation failures keep their private refusal. -->
- Let `check --help` and `check -h` print help while retaining the positional-value refusal and exit code without echoing rejected input. (WO-717)
<!-- WO-689@v2: file context distinguishes unquoted config values from source references. -->
- Report unquoted end-of-line dotted and call-shaped Credential values in configuration files, preserving source-code and pathless exclusions and advisory-only behaviour. (WO-689)
<!-- WO-703@v2: external process metadata cannot prove a running server's executable freshness. -->
- Report running MCP servers as executable freshness unverified in doctor, retaining process details and the server's reconnect remedy without claiming a server is fresh. (WO-703)
<!-- WO-730@v2: kernel-held executable identity can establish replacement evidence but never freshness. -->
- Report observed stale MCP servers in doctor from kernel-held executable identity evidence when their invocation path is missing or identifies a different inode on the same device, using the kernel-recorded exec path on macOS and absolute `argv[0]` on Linux while leaving unverifiable processes unverified. (WO-730)

## [0.44.1] - 2026-10-24

### Security
<!-- WO-725@v1: dev-only extension packaging must not carry a known high advisory. -->
- Pin the patched `@azure/msal-node` 7.1.1 and `qs` 6.16.1 in the VS Code extension's build tooling (GHSA-xcx6-jx8p-x3h5, GHSA-x5fp-wj9c-mxmx, GHSA-4mjr-xmp4-gh2g); the shipped extension and CLI do not use these packages. (WO-725)

### Fixed
<!-- WO-726@v1: watcher child-process scans need a live, blocking main run loop on macOS. -->
- Keep the watcher's main run loop alive so changed-file scans that launch child processes continue reporting on macOS, without changing polling cadence or consuming idle CPU. (WO-726)
<!-- WO-724@v1: non-regular operands cannot stall the command guard on an unbounded input stream. -->
- Refuse device, FIFO, socket and other non-regular operands before the command guard opens them, while treating `/dev/null` as empty and retaining the directory-specific remedy. (WO-724)
<!-- WO-712@v3: command refusals distinguish a blocked decision from partial execution. -->
- State first in human-facing command guard refusals that the whole command was refused and no part ran, retaining existing decisions, remedies, JSON and quiet output. (WO-712)
<!-- WO-722@v2: literal subcommands keep expanded operands separate from operator-only grant attempts. -->
- Allow expanded file operands after literal non-grant subcommands while retaining refusal of indirect grant invocations and all file checks. (WO-722)
<!-- WO-721@v3: only a top-level, unpiped cat-to-file heredoc is a proven data-only grant consumer. -->
- Ignore quoted-delimiter heredoc bodies in binary grant checks only for top-level, unpiped cat-to-file commands with literal stdout file paths checked consistently across platforms; retain interpreter and other bodies, file checks and inline-secret checks. (WO-721)
<!-- WO-708@v3: environment-variable names and shell-pattern delimiters do not represent stored credentials. -->
- Exclude uppercase environment-variable names from Credential findings and bare database schemes followed by backslash or pipe from DB Connection findings, retaining normal and empty-username connection strings. (WO-708)
<!-- WO-716@v2: YAML scalar ranges exclude quote delimiters and inline comments. -->
- Exclude YAML inline comments and surrounding quotes from parsed values, respecting escaped quotes and preserving hashes within scalar text. (WO-716)
<!-- WO-714@v3: workflow permissions and complete placeholder segments are not credential values. -->
- Exclude `id-token` permission values and hyphen- or underscore-separated placeholder segments from Credential findings in raw and parsed workflow scans, retaining real values at their existing severity. (WO-714)
<!-- WO-709@v2: balanced source index and slice references are not stored credential values. -->
- Exclude Go index and slice assignments from Credential findings while retaining quoted values and existing malformed-expression behaviour. (WO-709)
<!-- WO-720@v3: method arguments retain code identity without weakening standalone legacy token detection. -->
- Exclude unquoted Go receiver method values passed as arguments from legacy Vault Token findings; quoted and standalone values keep their protection. (WO-720)

## [0.44.0] - 2026-10-20

### Added
<!-- WO-707@v3: distinguish masked read findings from plaintext advisories without changing severity or content. -->
- Report finding disposition on MCP reads, with a plaintext advisory notice naming `suggest-rule`, and expose mutation authority in scan JSON without claiming its original values were masked. (WO-707)
<!-- WO-711@v2: advisory findings can be promoted to rotation-safe custom rules without pasting the value. -->
- Add `suggest-rule` to print a key-anchored `customRules` entry for an advisory finding (by file and line, or from stdin), so a value pastewatch was unsure about is masked from then on; `--exact` emits a literal-value rule with a plaintext warning. (WO-711)
<!-- WO-697@v1: coverage tiers state detected boundaries and their limits. -->
- Report per-agent coverage tiers in doctor, document what each protection layer misses, describe the proxy as a filter for routed model egress, and freeze the best-effort Bash reader list. (WO-697)
<!-- WO-692@v1: expose additive source locations in scan JSON. -->
- Include a 1-based `line` in file and directory scan JSON findings without changing existing fields or containers. (WO-692)
<!-- WO-693@v1: independently verify release runs, assets and formula checksums. -->
- Add `make verify-release VERSION=X.Y.Z` to verify release-run completion and all three published CLI checksums against the Homebrew formula. (WO-693)

### Fixed
<!-- WO-718@v2: skip raw detection only when neither XML nor an effective rule source consumes its findings. -->
- Skip unused raw source scans of parsed non-XML files without explicit, configured or shared custom-rule sources, preserving findings for every rule source. (WO-718)
<!-- WO-719@v2: unresolved literal examples keep only their existing per-token occurrence counts. -->
- Preserve unresolved placeholder-shaped text already present on disk during MCP writes and edits, but refuse any added occurrences or new unresolved tokens; issued placeholders still restore normally. (WO-719)
<!-- WO-715@v2: placeholders matched by broad custom rules restore on write and edit. -->
- MCP writes and edits accept placeholders that pastewatch issued even when an operator custom rule also matches the placeholder text, so files masked by key-anchored rules can be written back; plaintext and unknown placeholders are still refused. (WO-715)
<!-- WO-713@v1: operator custom rules match against source text in parsed config formats. -->
- Apply custom rules to the original file text as well as parsed values in structured formats (.properties, .env, YAML, JSON and others), so key-anchored rules mask values on read instead of silently never matching. (WO-713)
<!-- WO-710@v1: MCP writes fail closed when placeholders cannot be restored. -->
- Refuse `pastewatch_write_file` writes that still contain unresolved placeholders, such as content read before an MCP server restart, instead of writing placeholder tokens to disk. (WO-710)
<!-- WO-700@v2: deterministic Kotlin coverage complements the readiness-synchronized live watch smoke. -->
- Make Kotlin watcher regression coverage deterministic while retaining the readiness-synchronized live watch smoke with a hang watchdog that reports the watcher's process state and stderr, values elided, when it expires. (WO-700)
<!-- WO-706@v1: complete executable basenames have one shared case rule. -->
- Recognize the same case-insensitive CLI executable names in doctor and command parsing without matching basename prefixes. (WO-706)
<!-- WO-705@v1: setup owns hook-registration paths consumed by diagnostics. -->
- Keep setup and doctor hook-registration paths in one shared descriptor while preserving every existing file location. (WO-705)
<!-- WO-704@v1: destination identity and wildcard listening have separate shared owners. -->
- Share loopback and wildcard address classification across launch, proxy discovery, outbound Via and doctor, including abbreviated and IPv4-mapped forms while retaining distinct empty-host and wildcard-listener roles. (WO-704)
<!-- WO-702@v1: process flags preserve their complete argument boundaries. -->
- Recognize both spaced and equals-form process flags in doctor without matching longer flag names. (WO-702)
<!-- WO-681@v1: stale servers refuse before tool work, and guard messages identify the deciding build. -->
- Refuse MCP tool calls when the serving executable identity becomes stale or cannot be verified at startup, distinguish those reasons with reconnect guidance and version metadata, and identify the deciding version in guard block messages. (WO-681)
<!-- WO-696@v3: loopback-only Via preserves discovery, inbound checks and request-body bytes. -->
- Refuse proxy chains at startup and on inbound proxy hops, recognize loopback aliases and wildcard listeners at the same port without DNS, mark only loopback upstream hops with Via, and report live wire-owner conflicts in doctor. (WO-696)
<!-- WO-695@v2: punctuation cutsets after an earlier argument are excluded; a punctuation-only first argument still counts, with per-type regression counts pinned. -->
- Exclude punctuation-only cutset arguments that follow an earlier call argument from credential-assignment findings, while quoted credential-shaped values and constructor literals (including punctuation-only first arguments) stay findings. (WO-695)
<!-- WO-691@v3: closed display pipelines share native Read's verdict independently of binary-grant roles. -->
- Align closed display-only command reads with native Read and MCP authorization; retain strict checks for transfers, redirects, other pipelines and inline command text. Exclude file-writing filters, pagers and ripgrep preprocessing from display-only classification. (WO-691)

## [0.43.0] - 2026-10-15

### Removed
<!-- WO-687@v2: retire the environment bypass without introducing another off switch. -->
- Remove the `PW_GUARD` environment bypass; inherited values no longer change guard or scan decisions, and finding-bearing CLI output prints one migration notice. Disable the agent hook in its own settings for intentional unguarded work. (WO-687)
- Remove the inline `pastewatch:allow` marker and its VS Code quick fix (extension 0.2.0); marked lines retain findings, with one counted CLI-only migration notice per output. Legitimate uses belong in operator-tier exact exemptions, advisory `.pastewatch-allow` entries, fixture-directory `.pastewatchignore` exclusions or canonical documentation placeholders. (WO-676)

### Security
<!-- WO-687@v2: enforcement does not depend on environment settings controlled by guarded processes. -->
- Keep guard and check-mode scan enforcement independent of process environment settings. (WO-687)
- Limit `--allowlist` to exact advisory-class values so it cannot suppress custom rules, exact-known secrets, opted-in mutations or non-ambiguous findings. (WO-676)
- Offer VS Code project allow-file actions only for findings explicitly marked as exemptible by the CLI's shared policy; absent eligibility metadata disables the action. Fold the extension change into unreleased 0.2.0. (WO-682)
- Keep project and tighten-only user exemptions from undoing operator-configured obfuscation, while retaining exact advisory and global operator-tier exemptions. (WO-685)

### Fixed
<!-- WO-688@v1: keyed expressions require same-line source delimiters without changing argument-shape validation. -->
- Exclude source-delimited colon-keyed calls and selectors, with balanced same-line calls and closing-parenthesis support for Swift selectors. Preserve existing reference exclusions, assignment and quoted-argument handling. (WO-688)
<!-- WO-686@v1: scan diagnostics retain partial coverage and never expose decoded finding values. -->
- Continue directory scans after structured mapping failures, list unscannable files separately and fail check mode on incomplete coverage; report single-line JSON finding locations as UTF-8 byte offsets without exposing their values. (WO-686)
<!-- WO-684@v1: source receiver assignments retain precision without weakening legacy token detection. -->
- Stop treating unquoted Go receiver-field assignments as Vault tokens; retain receiver-call exclusions, selector boundaries and genuine legacy-format token detection. (WO-684)
- Directory command-guard blocks now suggest a directory scan or an operator-run command; the binary-grant hint is reserved for regular non-UTF-8 files. (WO-677)
- Keep Phone values and ranges free of surrounding whitespace and punctuation so exact advisory exemptions work in prose; retain exact comparison and existing recognition controls. (WO-683)

### Documentation
- New `docs/exemptions.md`: every path that lets a finding through, who may author it, whether it reaches intrinsic secrets, and its scope and lifetime.
- README states two more non-goals (not an approval system, not a sandbox) and adds "Where Pastewatch stops".

## [0.42.0] - 2026-10-10

Operator-only binary transfer grants (`pastewatch-cli allow-binary`), stale MCP session detection with span-edit-first remedies, a deterministic watcher test, and hardened changelog and scan-coverage diagnostics.

### Added

- Add operator-only binary transfer grants bound to canonical paths, current content and expiry, with a private separate store and grant diagnostics. Refuse indirect grant invocations through shell expansions and command-wide markers, preserve unrelated leading assignments and document the guardrail's limits. (WO-673)

### Fixed

- Make documentation-policy watch checks deterministic and synchronize the sole live watch smoke on completed startup. (WO-674)
- Identify stale MCP sessions with serving-version metadata and process-age warnings; prefer span edits in guard remedies. (WO-671)
- Protect published changelog sections at the base tip, scope release exceptions and explicit corrections, preserve caller-owned skip diagnostics, distinguish binary skips, surface staged coverage and clarify raw-size read hints. (WO-675)

## [0.41.0] - 2026-10-09

Security hardening for project-level configuration, broader scan coverage (Kotlin, Gradle, JSONL and more source formats across directory, pre-commit, history and watch scans), bounded MCP reads for large files, and fewer phone and credential false positives.

### Security

- Project configuration could weaken intrinsic protection; it can now only tighten operator policy, with authoritative-tier exact exemptions, increased advisory visibility, operator-owned policy files and tier-attributed diagnostics. Project exemptions are limited to advisory classes. (WO-672)

### Added

- Verify signed Obsta Labs license coverage across guard, MCP and proxy, including billing-format fixtures and boundary negatives. (WO-657)

### Fixed

- Exclude canonical UUID fragments from Phone findings while retaining independently formatted phone numbers on the same line. (WO-661)
- Exclude decimal timing literals from Phone findings while retaining formatted telephone numbers. (WO-667)
- Report scanned and skipped directory counts on stderr without changing CLI JSON arrays or clean stdout; support detection-only Latin-1 for newly admitted source formats and named, counted overlong-file skips, including MCP and git scan members. Earlier versions skipped Kotlin, Gradle, JSONL/NDJSON and additional text source extensions in directory, git-diff/pre-commit, history and watch scans. Remove an unused directory output wrapper without changing the JSON array. (WO-662)
- Bound oversized default MCP file reads to whole-line text windows within the shared output limit (24 KiB), with line continuation guidance and a Base64 fallback for an overlong first line; preserve small-file responses and explicit byte ranges that reconstruct the complete view. The client cap is measured in tokens, so plain text avoids Base64 inflation. Runtime size guidance derives from the enforced limit. (WO-665)
- Reject pull-request additions to previously released changelog sections since the merge base, with a version-scoped release exemption and deterministic placement fixtures; later main-branch edits are not attributed to stale branches. (WO-664)
- Exclude assigned source-code references by argument shape while retaining literal constructors, quoted values and YAML/ENV detection at the same severity; path-shaped and all-caps reference literals remain documented recognition limits. (WO-668)
- Keep directory scans and MCP sessions alive when Git closes its input pipe, probe non-repository targets before writing, and retain normal CLI stdout pipeline behavior. (WO-669)
- Load exact advisory exemptions from the target's project allow file across file guards, MCP, scans and watch mode, retaining Git context for deleted history paths; keep pathless input unaffected and report effective and ignored entries in doctor. (WO-670)

## [0.40.0] - 2026-10-07

### Added

- Add atomic redacted-view MCP edits with unique byte matches, bounded complete placeholder restoration and metadata-only refusals. Consistency tokens hash only the whole redacted view, and authorization checks the complete edited view before restoring secrets. (WO-647)
- Add view-token-checked redacted CLI read/edit commands and offer both MCP and CLI remedies in guarded-file messages. Function or alias shadowing of the remedy executable refuses the command, including in nested segments. (WO-658)

### Changed

- Block native Read only for mutation-authorized secrets, retaining advisory diagnostics and unchanged Write policy; document enforcement remains effective for scan/CI and Edit. (WO-659)

### Fixed

- Bound keyword Credential values at source escapes and quotes, rejecting values below eight characters and digits-only literals. (WO-651)
- Ignore whole URL-query and structured Credential placeholders while preserving real-value detection and the existing DSN password contract. (WO-648)
- Exclude typed parameter and variable declarations from raw Credential matching while retaining quoted assignments and structured configuration values. Comma declarations require an enclosing parameter list, preserving flow mappings and object literals. (WO-652)

## [0.39.1] - 2026-10-05

### Added

- Add a clean-export Linux test gate matching CI's Swift 5.9 toolchain and curl dependency. (WO-653)
- Pin redacted upstream request prefixes across growing multi-turn conversations and replayed tool results. (WO-650)

### Changed

- Update the swift-crypto dependency from 4.5.2 to 5.0.0. (#76)

### Fixed

- Keep MCP punctuation round-trip checks silent while pinning zero findings for symbolic references. (WO-656)
- Preserve syscall errors and retry interrupted waits in MCP and terminal test helpers. (WO-654)
- Add direct regression coverage for binary-response overlap and duplicate-span refusals. (WO-655)
- Refuse Linux proxy startup without curl, share executable lookup, and report dependency status in doctor. PATH lookup ignores empty and relative entries. (WO-649)

## [0.39.0] - 2026-10-04

### Added

- Detect Stripe Checkout Session IDs as intrinsic provider tokens, including in
  redirect URLs; replace only the ID and preserve the surrounding URL. (WO-141)
- Add MCP read/write regression coverage for secrets next to closing punctuation; the reported round-trip corruption no longer reproduces. (WO-133)
- Read bounded plain-text MCP windows with `start_line` and `line_count`, after
  whole-file scanning and redaction. (WO-630)

### Changed

- Use one placeholder rewrite path for whole matches and verified password spans,
  preserving numbering, advisory filtering and surrounding bytes. (WO-645)
- MCP reads fail closed with type-and-line errors when an authorized replacement
  or payload encoding cannot be applied; advisory-only findings remain advisory. (WO-630)

### Fixed

- Keep literal copy sources guarded when destinations or option values contain shell
  expansions. Credential-file flags retain their existing guard policy. (WO-638)
- Keep copy-source checks for unknown options and common GNU metadata flags.
  Unsupported copy syntax allows with one operand-free diagnostic. (WO-644)
- Preserve database password evidence across raw URL delimiters while keeping valid
  host-only authorities advisory, including at-signs in paths and queries. (WO-642)
- Redact multibyte secrets at their exact binary response positions. Refuse
  unlocatable authorized secrets with HTTP 502 before buffered forwarding, or stop
  an active stream before the offending frame; audit types without values.
  Overlapping replacement spans are also refused. Covered on macOS and Linux. (WO-641)
- Place buffered proxy disclosures after leading thinking blocks without changing
  their signatures or suppressing the disclosure on tool-use responses. (WO-109)

### Documentation

- Restore recognizable masked SSH-key and card examples in the detection table. (WO-646)

## [0.38.1] - 2026-10-03

### Changed

- A database connection string whose password is not a documented placeholder is now
  treated as a real secret: it blocks even in documentation files, and MCP reads and
  the proxy replace only the password, not the whole connection string. Allowlist
  entries and baseline fingerprints still match the whole connection string. The
  accepted placeholder forms are a published contract; see "Documenting credentials"
  in the README. (WO-639)

### Fixed

- The command guard now scans the source file of `cp`, `mv`, `install`, `rsync` and
  `ditto`, and files fed into `tee` or `>`/`>>` redirects, using the source's own
  policy. Destination-only operands are not treated as read sources. Known gaps, to be
  fixed in a follow-up: a shell expansion anywhere in the command (for example a
  `$HOME/...` destination) disables the source check for that command. (WO-638)

### Security

- The VS Code extension build toolchain moves to `@vscode/vsce` 4.0.0, which removes
  the dependency chain affected by the high-severity `braces` advisory
  GHSA-vfj7-8cjw-p6xm. Build-time only; the shipped extension and CLI are unaffected.
  (WO-643)

### Documentation

- New command and output references for `check` and `doctor --explain`, the
  configuration precedence and documentation/copy-source guard policies, and a
  troubleshooting runbook for rules that appear inactive. (WO-640)

## [0.38.0] - 2026-10-03

### Added

- `doctor --explain` and `doctor --explain --json` show first-wins configuration
  resolution, shadowed rule counts, compilation and per-surface outcomes without
  exposing rule patterns or allowlisted values. (WO-636)
- `check` reads stdin or a file and explains guard, scan, MCP and proxy outcomes
  using their production decisions, with byte lengths and character-class sets
  instead of values, positional shapes or hashes.
  Interactive input is hidden; positional values are refused. (WO-637)

### Changed

- Opt-in ambiguous findings in `.md`, `.mdx`, `.markdown`, `.rst`, and `.adoc`
  files are advisory rather than blocking. Findings remain visible as warnings;
  intrinsic-format secrets, exact known secrets, and custom rules retain their
  existing protection. Set `documentationPolicy` to `enforce` to restore blocking;
  the system administrator's configuration takes precedence. Non-document files
  and pathless input retain existing enforcement. (WO-635)

## [0.37.2] - 2026-10-01

### Fixed

- With the DB Connection or Credential detectors enabled, documentation text no longer
  reports false critical secrets: a bare database URL scheme with no host or credentials is
  not treated as a connection string, and a credential-style key set to a boolean or null
  literal (including quoted values and ones followed by a backtick or quote) is not treated
  as a credential. Real connection strings and credential values are still detected at the
  same severity, and defaults are unchanged. (WO-633)

## [0.37.1] - 2026-10-01

### Fixed

- Proxied requests that contain a redacted secret now keep their original bytes: only the
  redacted string values change, and key order, whitespace and formatting are preserved.
  Previously the whole request was re-encoded with an unstable key order, so once a secret
  appeared in a conversation every following request missed the upstream prompt cache and
  was billed at full input price. (WO-631)

### Security

- Updated the development-only `undici` dependency of the VS Code extension build toolchain
  to 7.30.0 to clear high-severity advisories. It is not part of the shipped extension.
  (WO-632)

## [0.37.0] - 2026-09-16

### Added

- The `pastewatch_read_file` MCP tool now accepts optional `byte_offset` and
  `byte_length` arguments to read a bounded window of a file. Ranged responses are
  Base64-encoded with range metadata (`total_bytes`, `byte_offset`, `byte_length`,
  `has_more`) so a file with very long lines can be retrieved in consumable pieces;
  redaction is applied before slicing and unranged reads are unchanged. (WO-627)

### Fixed

- The Vault legacy-token detector no longer flags ordinary Go receiver method calls
  (a single-letter receiver with a long method name) as secrets. Genuine tokens,
  including those in string literals or comments, are still detected. (WO-626)

### Changed

- The release workflow now fails closed if a tagged version's changelog section is
  missing, empty, duplicated, or still contains the placeholder text left by the
  version-bump script. (WO-623)

### Security

- Updated development-only build dependencies of the VS Code extension to clear
  high-severity advisories: fast-uri to 3.1.7, js-yaml to 4.3.2, and brace-expansion
  to 5.0.12. These are transitive build-toolchain dependencies, not part of the
  shipped extension. (WO-624, WO-625)

## [0.36.2] - 2026-09-12

### Fixed

- MCP server no longer stalls when a client keeps its input stream open waiting for a
  reply. The stdio reader now delivers each complete message as soon as it arrives instead
  of waiting to fill its read buffer, so `initialize`, `tools/list`, and all subsequent
  requests respond immediately over a persistent connection. The message-size limit and
  framing are unchanged. (WO-603)

## [0.36.1] - 2026-07-31

### Added

- The generated pre-commit hook can authorize specific test fixtures that intentionally
  contain secret-shaped values, so a project's own detector fixtures can be committed
  without disabling the hook. Authorization is a committed, value-free manifest of exact
  per-file, per-line fingerprints; run `pastewatch-cli hook fixture-fingerprint <file>`
  to produce an entry without printing the fixture contents. Any unapproved secret, a
  moved or edited fixture, a stale fingerprint, an inline self-authorization comment, or
  a malformed manifest still blocks the commit.

### Fixed

- Hardened the generated hook and its staged-diff scanning against bypass: hook edits
  refuse symlinked, dangling-symlinked, and hard-linked hook files and pin file identity
  (device/inode) across the write to close TOCTOU races; hook upgrades replace only the
  exact marker-bounded generated section and preserve existing permissions; the staged
  scan disables external diff drivers, textconv, and rename detection so a fixture cannot
  spoof its authorized path; and the manifest parser rejects duplicate keys, fractional
  or overflowing numbers, and manifest changes made in the same commit that consumes its
  authority — all failing closed.

## [0.36.0] - 2026-07-31

### Changed

- Ambiguous detector classes (email, hostname, IP, file path, phone, database and JDBC
  URLs, generic API keys, generic credentials, UUIDs, XML user/host tags, high-entropy
  strings) no longer produce guard-blocking findings at their default configuration:
  they are opt-in via configuration and are advisory-at-most until enabled. Intrinsic
  secrets (AWS/JWT/SSH keys, provider tokens) and any class an operator opts in still
  detect and block exactly as before. This closes a class of false positives where
  ordinary source code (method chains, algorithm names, digit runs) blocked file access.

### Added

- MCP `pastewatch_write_file` accepts a local `contentPath` payload as an alternative
  to inline content, with the same scan and placeholder-restoration policy.

### Fixed

- File scans reject oversized files and pathological long lines with operator-adjustable
  byte limits instead of hanging on unbounded input.
- Detector-dense scans use interval claims and one line index, removing superlinear
  overlap and line-number work.
- MCP writes reject unsupported file-reference marker content before changing the target.
- The hostname detector no longer flags Go method and field access chains
  (`node.Host.IsZero`, `resp.Body.Close`) as hostnames; real fully-qualified hostnames
  still detect.

### Docs

- Platform Support documents the Windows stance: no native Windows build; run the CLI
  under WSL2 using the Linux binary.

## [0.35.2] - 2026-07-28

### Fixed

- Security surfaces now fail closed when an active configuration file is present but
  invalid (malformed JSON, an invalid custom-rule regex, or an unrecognized severity):
  guard, guard-read/write, the MCP server, the proxy, and scan report the error and exit
  nonzero instead of silently falling back to defaults and scanning with no rules.
- File guards fail closed on an existing file that cannot be decoded as UTF-8 (binary or
  mis-encoded content) instead of allowing it as if it were clean. A non-existent file
  still passes.
- Posture reports distinguish repositories whose scan failed or was skipped from
  repositories that scanned clean, so an incomplete run is never presented as clean.
- MCP diagnostic scan responses (`pastewatch_scan`, `pastewatch_scan_file`,
  `pastewatch_scan_dir`, `pastewatch_check_output`) apply the same allowlist and
  test-credential policy as the file guards and never serialize the raw matched secret
  value — only privacy-safe type, severity, location, and counts.
- Stdin scanning stays agent-controlled even when `--stdin-filename` supplies parsing
  metadata, so inline input can no longer self-authorize suppression via a filename hint.
- The startup sweep applies the same format-aware trusted-file policy as other file
  scans, and its change-detection cache now keys on a privacy-safe finding identity so a
  changed finding set with the same count and severity is no longer treated as unchanged.
- Secret externalization (`fix`) associates each remediation with the exact source range
  of the detected value, so a repeated value is rewritten only at the authorized
  occurrence.

### Changed

- Proxy scan paths load the configured and shared secret patterns once at startup from a
  single owner, so every buffered and streamed scan path uses the same rule set.
- Stream parsers share one strict RFC 3629 UTF-8 lead-byte classifier, replacing
  duplicated inline logic.
- The CLI scan exit contract (clean `0`, operational failure `2`, findings detected `6`)
  is now a named constant shared by the CLI and generated hooks; the exit codes are
  unchanged.
- Dashboard and inventory top-N views expose truncation explicitly, and runtime severity
  defaults derive from a single source.

## [0.35.1] - 2026-07-27

### Fixed

- The phone detector no longer flags a bare, unformatted digit run as a phone number.
  Canonical character sets and cutsets used in source code (for example
  `strings.TrimRight(key, "0123456789")`), monotonic ascending/descending runs, and
  all-identical runs (including the nil UUID's zero segments) are rejected. Real
  formatted phone numbers still detect when phone detection is enabled.

## [0.35.0] - 2026-07-27

### Changed

- **Breaking (guard exit code):** the `guard` command now exits `2` when it blocks a
  command, matching `guard-read`, `guard-write`, and `guard-mutation` and the exit code
  Claude Code's PreToolUse hooks treat as a deny. It previously exited `1`. All
  guard-family blocks and generated hooks now share one contract (`GuardExitContract`).
  Migration: any script or CI step that keyed on `guard` returning `1` on a block must
  treat `2` as the block signal (`1` remains a generic/error exit). Non-block failures
  keep their existing exit codes.

### Fixed

- Generated agent hooks emit the same canonical placeholder pattern as the in-process
  resolver, so hook-blocked and MCP-redacted output stay consistent.
- The credential detector no longer flags cryptographic algorithm, scheme, and curve
  names (for example `Ed25519`, `RS256`, `ES256`, `SHA256`, `AES256-GCM`) as secrets
  when they appear as a value. A real secret whose value merely contains such a token,
  or any high-entropy value, is still detected.
- Cross-surface scan parity: MCP read/scan, guard, and the check-output tool now apply
  the same config allowlist and fail-closed shared-pattern handling as the file guards,
  so a value allowlisted for one surface is treated consistently across all of them.
- Inline `pastewatch:allow` is honored only as a real comment directive (anchored to a
  `#` or `//` comment), so the marker appearing inside a URL, filename, or string value
  no longer suppresses a finding.
- Credential key-name matching is token-boundary aware: `apiKey`/`api_key`/`authToken`
  still match, while `tokenizer`, `pageToken`, and similar benign identifiers do not.
- Posture repository enumeration is complete and observable instead of silently stopping
  at a fixed page, and inventory/dashboard top-N views expose truncation metadata.
- Buffered non-UTF-8 proxy responses are redacted with byte-preserving handling on both
  Darwin and Linux.

### Added

- A checked-in false-positive golden corpus runs in CI: a broad set of realistic benign
  lines (crypto algorithm names, auth vocabulary, code identifiers, ecosystem hosts,
  prose) must scan clean at the guard threshold, and a companion true-positive guard
  keeps intrinsic secret detection from being weakened. Precision regressions now fail
  the build instead of surfacing in production.

## [0.34.0] - 2026-07-25

### Added

- Domain-scoped `obfuscate` configuration lets operators authorize exact email/host values or
  whole domains for mutation. `init` templates and `docs/examples/pastewatch.json` include valid
  examples, and invalid entries fail configuration validation without echoing their values.
- Proxy audit logs and session reports now expose privacy-safe obfuscation coverage across
  request, buffered response, streaming response, and tool-call surfaces.

### Changed

- Default detection enables intrinsic secret formats only. Unconfigured email and host values
  remain unchanged and silent while aggregate domain observations stay available in coverage
  reports; exact known secrets and sourced provider formats remain independently authorized.

## [0.33.3] - 2026-07-23

### Fixed

- The credential detector no longer flags source-code identifiers — lowercase assignments, method calls, dotted references, struct-tag keywords, and versioned `arg_`/`opt_` names — as secrets, while values carrying deterministic credential evidence (high entropy, credential markers) are still detected.

## [0.33.2] - 2026-07-23

### Fixed

- Edit and Write hooks now evaluate the proposed mutation instead of blocking unrelated changes solely because an existing file contains an actionable fixture or credential.
- Automated version tagging now starts one serialized release path per tag, preventing concurrent asset and Homebrew checksum publication.
- Mixed `null` and text blocks inside Anthropic tool results retain secret redaction coverage.

## [0.33.1] - 2026-07-20

### Added

- Proxy alerts and MCP redacted reads now explain that well-formed placeholders represent redacted secrets, identify whether the flow is one-way or locally restorable, and reserve corruption warnings for malformed markers or mangled surrounding bytes.
- `operatorRedactionNotices` provides default-off, metadata-only visibility for every mutation: proxy notices go to stderr, including repeated events under `--quiet`, while MCP notices go to the configured audit log or stderr when no audit log is configured.

## [0.33.0] - 2026-07-19

### Added

- The API proxy now redacts secrets inside **streamed tool-call arguments**. A shared
  event-aware relay reassembles Anthropic `input_json_delta.partial_json` and
  OpenAI-compatible/LiteLLM `tool_calls[].function.arguments` fragments across SSE frames
  before scanning, so a secret split across frame boundaries — or carried in a JSON object
  key, or spelled with `\u` escapes — is still caught. Redaction preserves the exact JSON
  bytes outside authorized replacements; a fragment that cannot be redacted while keeping
  valid JSON is blocked fail-closed rather than forwarded.
- `pastewatch-cli proxy --debug-stream-dump <path>` captures raw upstream frames,
  transformed output, and mutation decisions as owner-only (`0600`) JSONL for local
  protocol diagnosis. Opt-in only, requires the default `per_sse_event` mode (startup
  fails otherwise), contains unredacted secrets by design, and prints a warning even under
  `--quiet`. The dump file is opened no-follow to prevent symlink path substitution.

### Fixed

- A `\u`-escaped secret carried in a **truncated or malformed** tool-call JSON payload is
  no longer forwarded unredacted: complete escaped tokens are decoded and scanned even
  when the aggregate JSON never parses, and any escape that cannot be mapped and scanned
  blocks the frame fail-closed.
- `ProxyServer` serializes the shared `ISO8601DateFormatter`'s lazy cache initialization on
  Linux (swift-corelibs-foundation) so concurrent audit-log timestamping is thread-safe.

## [0.32.0] - 2026-07-17

### Added

- Detect workspace-scoped Alibaba Model Studio (DashScope) API keys with the `sk-ws-`
  prefix, including dot-separated payloads, as intrinsic secrets that are safe to
  obfuscate.

### Changed

- The Anthropic request scanner now also covers `document` and `search-result` content
  blocks, so intrinsic secrets in those payloads are redacted while the block structure
  and opaque execution payloads are preserved.

### Fixed

- Streamed-response redaction no longer drops, duplicates, or mis-orders audit entries
  across malformed, oversized, and post-`[DONE]` streams. Terminal-state (`[DONE]`)
  latching, per-frame scan-before-send ordering, and cross-chunk secret assembly now
  hold on both the macOS and Linux relay paths, so a credential split across raw-stream
  chunk boundaries — including after `[DONE]` — is still redacted.
- Encrypted and opaque code-execution result payloads are preserved intact; only the
  documented plaintext fields beside them are scanned, so replay payloads are never
  corrupted.

## [0.31.1] - 2026-07-17

### Fixed

- Proxy audit dedup no longer collapses distinct request targets into one entry. The
  dedup signature keyed on the sanitized display path, so two genuinely different
  requests whose paths reduced to the same safe form were treated as duplicates and one
  audit entry was dropped. Dedup now keys on an ephemeral non-reversible digest of the
  full request target across all four audit chains (refusal, redaction, advisory, model
  identity), while the written audit line still omits query values.

## [0.31.0] - 2026-07-17

### Added

- `setup <agent>` now reports the real MCP integration status per agent — automatic,
  manual (with the exact config block to paste), or unavailable — and states whether
  `launch` routes that agent through the API proxy. Previously the tables claimed a
  blanket "Yes" for MCP on every agent.
- Codex CLI setup prints the required next step: restart Codex, run `/hooks`, and trust
  the generated Pastewatch hook (Codex skips non-managed hooks until trusted).

### Changed

- Unified `.env` filename classification behind a single `DotenvClassifier` shared by
  every scanner, replacing seven independently drifting `.hasSuffix(".env")` checks.
- Agent-safety and setup documentation now reflect verified per-agent config paths and
  automatic/manual status instead of a uniform claim.

### Fixed

- Guard no longer honors an inline `# pastewatch:allow` comment in a file referenced by
  an agent-controlled command. An agent could write the allow comment into a file it
  controls and then `cat` it to slip a secret past the guard; referenced-file content is
  now scanned as agent-controlled. Operator-named files (guard-read/guard-write, watch)
  still honor inline allow.
- Proxy now redacts plaintext in unknown and mixed content blocks while preserving
  protocol discriminators and base64 payload bytes intact.

## [0.30.0] - 2026-07-15

### Added

- Standalone detection for provider tokens that were previously only caught next to a
  keyword: HashiCorp Vault (`hvs.`/`hvb.`/`hvr.` and legacy one-letter tokens), Slack
  (`xoxb-`/`xoxp-`/`xapp-`/…), Google API keys (`AIza…`), Docker access tokens, and the
  current GitHub token formats. A real token now redacts wherever it appears, not only in
  `KEY=value` context.
- Whole-secret containment for structured credentials: SSH private-key PEM blocks and GCP
  service-account JSON are captured as complete payloads instead of a single marker line,
  without overcapturing adjacent content.

### Changed

- **Mutation is now authorized by evidence, not by shape alone.** A value is rewritten only
  when it is an intrinsic (unambiguous-format) secret, an exact known value, or a match for
  an operator custom rule. Format-only ambiguous matches — DSNs, JDBC URLs, and generic
  `credential`/API-key keyword hits — are now **advisory-only**: detected and reported
  off-band but never rewritten, so a DSN-shaped example in a schema, prompt, or tool
  description no longer corrupts a working request. `--severity` and request-field context
  affect advisory volume only, never what gets mutated. Promote a value to mutation with a
  custom rule.
- The Anthropic request scanner now covers tool contracts, `input_schema`, input examples,
  message text, tool inputs/results, and stop sequences under the same evidence policy, and
  fails closed on malformed tool/stop containers, malformed private-key containers, invalid
  routed-proxy custom rules, and request-body serialization failures.
- The proxy is documented as **one-way** (redact outbound). Reversible restoration — the
  agent works with real values while the model sees only placeholders — remains the MCP
  read/write round-trip, not a proxy-response capability.

### Fixed

- The Vault legacy one-letter token grammar (`s.`/`b.`/`r.`) is tightened to exactly 24
  base62 characters, so code-like dotted identifiers (`s.someMethodName`,
  `r.snake_case_ident`) are never mistaken for a token and rewritten.
- Azure Storage connection-string detection no longer consumes bytes following the
  base64 `AccountKey` value.
- The proxy no longer logs a benign client disconnect (Esc/interrupt closing the socket
  mid-response) as an error under `launch`; `EPIPE`/`ECONNRESET` and quiet mode are honored.
- Launch loopback cleanup, termination handling, and refused-request accounting hardened.

## [0.29.0] - 2026-07-12

### Added

- The API proxy now **streams SSE responses incrementally** instead of buffering the whole
  response. Fixes context compaction on Sonnet (and any long streamed generation) hanging at ~95%
  and then looping — the proxy no longer waits for the entire response before relaying a single byte.
- Per-SSE-event redaction: secrets in a streamed response are redacted frame-by-frame as they arrive,
  without ever buffering the whole stream (buffer at most one SSE event).
- `responseStreamingRedactionMode` config key (`per_sse_event` default, `raw_stream`, `buffer`) to
  control response-stream handling.

### Changed

- **Zero false-positive mutation is now a hard invariant.** The proxy obfuscates/restores bytes only
  for deterministic secret classes (API keys, tokens, DSNs, JWTs, SSH keys, Luhn-valid cards) and
  operator-approved custom rules. Ambiguous built-ins (email, phone, IP, hostname, file path, UUID)
  are **advisory-only** and are never mutated, regardless of `--severity`. `--severity` now controls
  advisory reporting volume, not what gets rewritten. Promote an ambiguous pattern to mutation by
  adding a custom rule.
- Streaming, buffered-response, Linux-response, and request-side redaction now share one certainty-based
  mutation rule (no path divergence).

### Fixed

- The 120-second whole-response timeout that caused compaction to return 504 and retry-loop is replaced
  with an **idle timeout** (fails only when no bytes arrive for the idle window), so a long-but-progressing
  stream succeeds. Non-streaming responses use a 600s ceiling.
- macOS `URLSession` request/resource timeouts no longer undercut the proxy's non-streaming ceiling.

## [0.28.0] - 2026-07-02

### Added

- `proxy` and `launch` gain `--ca-cert <path>` to trust a private/corporate CA bundle for the
  upstream TLS handshake (added on top of the system trust store), and `--insecure` to skip upstream
  TLS verification entirely (prints a warning). These make the proxy usable in front of an LLM
  gateway or corporate API endpoint whose certificate chains to a private CA. Both govern only the
  proxy-to-upstream connection; default behavior is unchanged (full system-trust verification).

### Fixed

- The proxy now preserves a non-root upstream base path when forwarding. Pointing `--upstream` at a
  gateway pass-through URL (e.g. `https://host/v1/passthrough`) previously dropped the base path
  because the agent's absolute request target replaced it; the base path and request path are now
  joined correctly.

## [0.27.0] - 2026-06-09

### Added

- `pastewatch-cli launch` runs a startup sweep that warns once per changed shell startup file when
  common shell/config files (`.zshrc`, `.zshenv`, `.bashrc`, fish config, `.envrc`, …) contain
  pre-existing credential candidates; use `--no-startup-sweep` to disable. Findings only warn — they
  never block launch, auto-edit files, or rotate credentials.

### Fixed

- `pastewatch-cli guard` no longer flags quote-wrapped environment-variable references
  (`KEY="$VAR"`, `KEY="${VAR}"`, `KEY="${VAR:-default}"`, single-quoted, and quoted `%VAR%`) as
  inline credentials. Literal secrets — including quoted and backtick-wrapped — still block.
- `pastewatch-cli guard --json` redacts inline credential values in the emitted `command` field
  instead of echoing them, covering every detected inline finding regardless of the
  `--fail-on-severity` block threshold.
- `pastewatch-cli launch --help` (and `-h`, in any flag order) prints help and exits without running
  the startup sweep, starting the proxy, mutating `ANTHROPIC_BASE_URL`, or launching an agent.

## [0.26.7] - 2026-06-07

### Added

- File IO redaction can consume NR-compatible shared secret-pattern artifacts, so generated pattern
  sources cover pastewatch read/write redaction without copying detector lists.
- Shared-pattern manifests record the NR source/provenance fields while pastewatch keeps its
  proxy-compatible `__PW_TYPE_N__` MCP placeholders.
- Shared-pattern coverage extends to single-file CLI scans, `pastewatch_scan_file`, and the plain
  stdin scan path.

### Fixed

- Fail closed when a configured `sharedPatternFiles` artifact is missing, malformed, unsupported, or
  contains an invalid regex — scans return exit 2 instead of a false clean result. Covers directory,
  git diff/history, file watcher, guard read/write, single-file, MCP, and empty-stdin paths.
- The generated pre-commit hook blocks the commit on any non-zero `pastewatch-cli scan --check`
  result, not just exit 6 for findings.
- Shared-pattern matches preserve their manifest type and policy metadata through redaction: policy
  `block`/`redact`/`warn` map to critical/high/medium severity, and typed rules use the matching
  placeholder category instead of collapsing to `__PW_CREDENTIAL_N__`.
- MCP redacted round-trip (`pastewatch_read_file` → `pastewatch_write_file`) no longer corrupts
  content when an emoji or other astral-plane character precedes a redacted value. Placeholder
  resolution converted a UTF-16 range with grapheme-cluster offsets, drifting after surrogate
  pairs; it now uses an exact `Range(_:in:)` conversion so the original bytes restore faithfully.

## [0.26.6] - 2026-05-16

### Added

- Detection for ObstaLabs license keys (`ol_` prefix with Ed25519 signature payload)
- Detection for Resend API keys (`re_` prefix, 24+ alphanumeric chars)
- Detection for Stripe webhook secrets (`whsec_` prefix) — previously only caught in key=value context
- `pastewatch-cli setup codex` — installs PreToolUse guard hook for Codex CLI (`~/.codex/hooks.json`); covers `Read|Write|Edit|apply_patch|Bash`
- `pastewatch-cli setup qwen-code` — installs PreToolUse guard hook + MCP for Qwen Code (`~/.qwen/settings.json`)
- Codex CLI and Qwen Code upgraded from Proxy only to **Structural** protection in the agent safety matrix

### Changed

- Version is now a single constant (`PastewatchCore.AppVersion.current`) consumed by all call sites — eliminates the class of bug where a misplaced tag ships a binary with a stale version literal
- New `scripts/bump-version.sh` and `make bump VERSION=X.Y.Z` atomically update Version.swift, README, docs, and CHANGELOG in one command
- New `validate-tag` CI job fails the release immediately if the source version constant doesn't match the pushed tag

## [0.26.4] - 2026-05-16

### Added

- Detection for ObstaLabs license keys (`ol_` prefix with Ed25519 signature payload)
- Detection for Resend API keys (`re_` prefix, 24+ alphanumeric chars)
- Detection for Stripe webhook secrets (`whsec_` prefix) — previously only caught in key=value context
- `pastewatch-cli setup codex` — installs PreToolUse guard hook for Codex CLI (`~/.codex/hooks.json`); covers `Read|Write|Edit|apply_patch|Bash`
- `pastewatch-cli setup qwen-code` — installs PreToolUse guard hook + MCP for Qwen Code (`~/.qwen/settings.json`)
- Codex CLI and Qwen Code upgraded from Proxy only to **Structural** protection in the agent safety matrix

### Changed

- Version is now a single constant (`PastewatchCore.AppVersion.current`) consumed by all call sites — eliminates the class of bug where a misplaced tag ships a binary with a stale version literal
- New `scripts/bump-version.sh` and `make bump VERSION=X.Y.Z` atomically update Version.swift, README, docs, and CHANGELOG in one command
- New `validate-tag` CI job fails the release immediately if the source version constant doesn't match the pushed tag

## [0.26.3] - 2026-05-14

### Fixed

- Release pipeline shipped 0.26.1 binary under the v0.26.2 Homebrew formula — tag v0.26.2 pointed to a commit before the version-bump, so every Sources/ literal still read 0.26.1. v0.26.3 corrects version literals and is tagged at the correct commit

## [0.26.2] - 2026-04-06

### Fixed

- Proxy 502 Bad Gateway on Linux arm64 — `URLSession.dataTask` completion handlers silently fail on FoundationNetworking/arm64. Proxy now uses `Process` + `curl` on Linux for reliable upstream HTTP
- Proxy handles all requests on Linux (non-streaming and streaming) without hanging

### Changed

- Project marked feature-complete — accepting compatibility and bug fixes only

## [0.26.1] - 2026-04-06

### Fixed

- Proxy silent death on client disconnect — SIGPIPE now ignored instead of killing the process
- Proxy upstream timeout (120s) to prevent hung connections from blocking threads indefinitely

### Known Limitations

- Proxy handles one session at a time — it does not multiplex multiple concurrent agent sessions

## [0.26.0] - 2026-03-29

### Added

- **Agent Safety Matrix** in README — comprehensive table showing protection level for all 15 supported agents
- **Proxy alert screenshot** in README — real-world example of 27 secrets redacted from a tool call
- **8 new agents** in `pastewatch-cli setup`:
  - **Cursor** — structural enforcement via `preToolUse` hooks (exit 2 + JSON deny protocol)
  - **Roo Code** — structural enforcement, reuses Cline hook protocol (JSON cancel)
  - **Windsurf** — structural enforcement via `pre_read_code`/`pre_write_code`/`pre_run_command` hooks
  - **Continue** — structural enforcement via Claude Code-compatible `PreToolUse` hooks
  - **Amazon Q** — structural enforcement via `preToolUse` hooks
  - **GitHub Copilot** — structural enforcement via `preToolUse` hooks (`.github/hooks/` config)
  - **Goose** — MCP setup (advisory, YAML config), upstream hook issue filed ([block/goose#8184](https://github.com/block/goose/issues/8184))
  - **Kilo Code** — MCP setup (advisory), upstream hook issue filed ([Kilo-Org/kilocode#7859](https://github.com/Kilo-Org/kilocode/issues/7859))
  - **Gemini Code Assist** — MCP setup (advisory, `~/.gemini/settings.json`)
  - **Aider** — proxy-only (no MCP support yet, [aider-ai/aider#4506](https://github.com/aider-ai/aider/issues/4506))
- Upstream hook support issue commented on [openai/codex#14754](https://github.com/openai/codex/issues/14754) for Codex CLI

### Changed

- API proxy (`launch`) positioned as default/recommended setup in all docs
- Cursor upgraded from advisory to structural enforcement
- `docs/agent-safety.md` Layer 0 section updated to use `launch` command
- `docs/agent-setup.md` restructured: proxy first, then MCP registration
- `docs/agent-integration.md` restructured with proxy as section 1, all sections renumbered
- `docs/CLAUDE-SNIPPET.md` now includes proxy setup section

## [0.25.8] - 2026-03-28

### Added

- Proxy log shows type breakdown per redaction (`Credential x3, DB Connection x2`)
- Proxy log includes actionable fix suggestion for the human operator
- Proxy log deduplicates repeated lines when conversation history re-scans same secrets

## [0.25.7] - 2026-03-28

### Fixed

- Launch command strips leading `--` from passthrough args (fixes `execvp: No such file or directory`)

## [0.25.6] - 2026-03-28

### Added

- Proxy alert now includes actionable fix suggestion per secret type (use env vars, store in key file, use detectable keywords)

## [0.25.5] - 2026-03-27

### Added

- Credential storage rules in CLAUDE.md snippet — prevents agents from echoing or storing plaintext credentials
- Setup step added to Quick Start — `pastewatch-cli setup claude-code` is now essential, not optional

## [0.25.4] - 2026-03-27

### Fixed

- Credential false positives — documentation text like `password: rotated`, `token: POST` no longer triggers detection
- Proxy stderr log suppressed in launch mode to prevent TUI interference with interactive CLIs
- Added `--quiet` flag to `proxy` command

## [0.25.3] - 2026-03-27

### Fixed

- Launch command uses fork/exec for proper TTY passthrough to interactive agents

## [0.25.2] - 2026-03-27

### Fixed

- Launch command now passes TTY through to agent for interactive CLIs

## [0.25.1] - 2026-03-27

### Added

- Bash command argument scanning — guard now scans full command string for inline secrets (DSNs, API keys, tokens)
- Bash tool handling in shell guard hook — blocks commands containing secrets before execution
- Test credential exclusions — AWS EXAMPLE keys and Stripe `sk_test_` keys bypass guard blocking
- CodeQL code scanning and Dependabot dependency monitoring

### Fixed

- VS Code extension workflow skips publish when version unchanged

## [0.25.0] - 2026-03-26

### Added

- `launch` command: one-step proxy + agent startup (`pastewatch-cli launch claude`)
- Starts proxy in background, waits for TCP readiness, launches agent with `ANTHROPIC_BASE_URL` set
- Cleans up proxy on agent exit, forwards exit codes
- `--quiet` flag to suppress proxy messages
- Universal macOS binary (arm64 + x86_64) in release workflow
- Multi-platform Homebrew formula (macOS, Linux amd64, Linux arm64)

## [0.24.1] - 2026-03-26

### Fixed

- Workledger key regex now matches 32+ base64url chars (was exactly 44, real keys are 43)
- Standalone `wl_sk_` keys without `KEY=` context now detected

## [0.24.0] - 2026-03-26

### Added

- Proxy alert injection: when secrets are redacted, a `[PASTEWATCH]` alert is prepended to the API response so the agent gets immediate feedback
- `--alert` / `--no-alert` flag on `proxy` command (default: on)
- Type names included in alert (deduplicated, sorted)
- Pass-through on non-JSON, error responses, or missing content array

## [0.23.3] - 2026-03-26

### Fixed

- New detection types (Workledger Key, Oracul Key, JDBC URL, etc.) now auto-enable in existing configs
- Previously, configs saved before new types were added silently missed them

## [0.23.2] - 2026-03-25

### Added

- Path-based protection for `~/.openclaw/` directory in guard commands
- Configurable `protectedPaths` in `config.json` (default: `["~/.openclaw"]`)
- Tests for workledger key detection and path protection (8 new tests)

## [0.23.1] - 2026-03-23

### Added

- Detection rules for Workledger API keys (`wl_sk_` prefix)
- Detection rules for Oracul API keys (`vc_<role>_` prefix)

## [0.23.0] - 2026-03-16

### Added

- `proxy` subcommand: API proxy that scans and redacts secrets from all outbound requests (WO-81)
- `--forward-proxy` flag for corporate proxy chaining
- Catches secrets from subagents that bypass hooks and MCP — the last line of defense

## [0.22.0] - 2026-03-16

## [0.21.0] - 2026-03-15

### Fixed

- Credential regex: exclude boolean values (`auth=true`), Go env lookups (`os.Getenv`), and short values (WO-79)
- AWS Secret Key regex: require keyword context, no longer matches standalone 40-char strings (WO-79)

### Added

- `watch` subcommand: continuous file monitoring with real-time secret detection (WO-59)
- `dashboard` subcommand: aggregate view across multiple audit log sessions (WO-65)
- Gitignore-aware scanning: gitignored files shown with `[gitignored]` prefix but excluded from `--check` exit code (WO-80)
- `--include-gitignored` flag to count gitignored findings toward exit code

## [0.20.0] - 2026-03-13

### Added

- `setup claude-code` auto-injects pastewatch snippet into CLAUDE.md (WO-74)
- `setup` runs `doctor` health check and canary smoke test after configuration (WO-75, WO-78)
- Manual install documentation for environments without Homebrew (WO-76)
- Admin-enforced config layer at `/etc/pastewatch/config.json` — highest priority in cascade (WO-77)

## [0.19.8] - 2026-03-13

### Added

- JDBC URL built-in detection type — Oracle, DB2, MySQL, PostgreSQL, SQL Server, AS/400 (WO-71)
- `init --profile banking` for enterprise onboarding — medium severity, JDBC, RFC 1918 IPs, service account rules (WO-72)

## [0.19.7] - 2026-03-13

### Changed

- MCP placeholder format from `__PW{TYPE_N}__` to `__PW_TYPE_N__` for LLM proxy compatibility (WO-70)

## [0.19.6] - 2026-03-11

### Fixed

- `init` generates complete config with all fields including `placeholderPrefix`

## [0.19.5] - 2026-03-11

### Added

- Configurable `placeholderPrefix` for LLM-proxy compatible redaction placeholders

## [0.19.4] - 2026-03-11

### Added

- XML value parser for ClickHouse and other XML config files
- XML credential detection (`<password>`, `<secret_access_key>`, etc.)
- XML username detection (`<user>`, `<quota_key>`)
- XML hostname detection (`<host>`, `<hostname>`, `<interserver_http_host>`)
- Configurable `xmlSensitiveTags` for custom XML tag scanning

## [0.19.3] - 2026-03-09

### Added

- Perplexity AI API key detection (`pplx-` prefix, critical severity)

## [0.19.2] - 2026-03-07

### Added

- `posture --org <user>` scans all repos in a GitHub org/user for secret posture
- `--repos org/repo` flag for scanning specific repositories
- `--compare` compares with previous posture scan JSON for trend tracking
- `--findings-only` hides clean repositories from output
- Output formats: text, json, markdown

## [0.19.1] - 2026-03-05

### Fixed

- `version` subcommand now reads from CommandConfiguration instead of hardcoded string (was stuck at 0.8.1)

## [0.19.0] - 2026-03-05

### Added

- `fix --encrypt` writes secrets to ChaCha20-Poly1305 encrypted vault (`.pastewatch-vault`) instead of plaintext `.env`
- `--init-key` generates a 256-bit encryption key (`.pastewatch-key`, local-only, mode 0600)
- `vault decrypt` exports vault to `.env` for deployment
- `vault export` prints `export VAR=VALUE` for shell eval
- `vault rotate-key` re-encrypts all entries with a new key
- `vault list` shows vault entries without decrypting values
- `canary generate` creates format-valid but non-functional canary tokens for 7 critical secret types (AWS, GitHub, OpenAI, Anthropic, DB, Stripe, API Key)
- `--prefix` flag embeds identifier in canary values for source tracking
- `canary verify` confirms all canaries are detected by DetectionRules
- `canary check --log` searches external log files for leaked canary values
- `report` subcommand generates session report from MCP audit log: `pastewatch-cli report --audit-log /tmp/pw.log`
- Report aggregates files read/written, secrets redacted, placeholders resolved, output checks, scan findings
- Report outputs text, JSON, markdown formats with `--format` and `--output` flags
- `--since` flag filters report to entries after a given ISO timestamp
- Verdict indicates whether secrets leaked (unresolved placeholders or dirty output checks)
- `setup` subcommand for one-command agent integration: `pastewatch-cli setup claude-code`, `setup cline`, `setup cursor`
- Claude Code setup: writes guard hook script, merges MCP + hook config into settings.json, aligns severity
- Cline setup: merges MCP config, writes hook script, prints hook registration instructions
- Cursor setup: merges MCP config, prints advisory instructions
- `--severity` flag aligns hook blocking and MCP redaction thresholds by construction
- `--project` flag for project-level Claude Code config (`.claude/settings.json`)
- Idempotent: safe to re-run — updates existing config without duplication
- `scan --git-log` scans git commit history for secrets, reporting only the first commit that introduced each finding
- `--range`, `--since`, `--branch` flags for scoping history scans (e.g., `--range HEAD~50..HEAD`, `--since 2025-01-01`)
- Deduplication by fingerprint — same secret across multiple commits is reported once at its introduction point
- All output formats supported: text (commit-grouped), json, sarif, markdown
- `guard` now detects database CLIs: `psql`, `mysql`, `mongosh`, `mongo`, `redis-cli`, `sqlite3` — extracts file flags (`-f`, `--defaults-file`) and positional database files
- `guard` now scans inline values in database commands: connection strings (`postgres://`, `mongodb://`, `redis://`), attached passwords (`-psecret`, `--password=secret`), auth tokens (`-a token`)
- `guard` now strips redirect operators (`>`, `>>`, `2>`, `&>`) from commands and scans input redirect (`<`) source files
- `guard` now extracts and scans subshell commands: `$(cat .env)` and backtick expressions

### Fixed

- CI auto-tag now waits for all jobs (build, test, lint) to pass before tagging
- Release workflow now checks out the tag commit, not main HEAD, for workflow_dispatch triggers
- Release notes now extracted from CHANGELOG.md instead of auto-generated

## [0.17.3] - 2026-03-02

### Added

- `guard` now detects scripting interpreters: `python3`, `python`, `ruby`, `node`, `perl`, `php`, `lua` (skips `-c`/`-e` inline code)
- `guard` now detects file transfer tools: `scp`, `rsync`, `ssh`, `ssh-keygen` (skips remote paths with `:`)
- `guard` now parses pipe chains (`|`) and command chaining (`&&`, `||`, `;`) — each segment scanned independently
- Quoted strings are preserved across pipe/chain splitting (e.g., `grep 'foo|bar'` is not split)

## [0.17.2] - 2026-03-02

### Added

- `guard` now detects infrastructure tools: `ansible-playbook`, `ansible`, `ansible-vault`, `terraform`, `docker-compose`, `docker`, `kubectl`, `helm`
- Extracts file paths from tool-specific flags (`-i`, `-f`, `--env-file`, `-var-file`, etc.) and positional arguments

## [0.17.1] - 2026-03-02

### Added

- `doctor` now shows per-process `--min-severity` and `--audit-log` for each running MCP server
- `doctor` now shows `mcpMinSeverity` from resolved config
- Ready-to-use agent integration examples in `docs/examples/` (Claude Code, Cline, Cursor)

## [0.17.0] - 2026-03-02

### Added

- `mcpMinSeverity` config field — set default MCP redaction threshold in `.pastewatch.json`
- `--min-severity` flag on `mcp` subcommand — per-agent severity thresholds (e.g., `pastewatch-cli mcp --min-severity medium`)
- Severity precedence: per-request `min_severity` > `--min-severity` CLI flag > config `mcpMinSeverity` > default (`high`)

## [0.16.0] - 2026-03-01

### Added

- `doctor` subcommand — installation health check showing CLI version, active config, hook status, MCP server processes, and Homebrew formula version
- `--json` flag for `doctor` for programmatic output

### Fixed

- CI auto-tag now triggers release workflow (uses PAT instead of GITHUB_TOKEN for tag push)
- SwiftLint orphaned doc comment violation in DetectionRules.swift

## [0.15.0] - 2026-03-01

### Added

- `sensitiveHosts` now catches 2-segment hostnames (e.g., `.local` matches `nas.local`)
- `sensitiveIPPrefixes` config field — IP prefixes that override the built-in exclude list (e.g., `172.16.`, `10.`)

### Fixed

- MCP server now reads `.pastewatch.json` and `~/.config/pastewatch/config.json` instead of using hardcoded defaults

## [0.14.1] - 2026-03-01

### Fixed

- MCP redaction now produces consistent placeholders across files — same secret value always maps to same placeholder regardless of which file it appears in

## [0.14.0] - 2026-02-27

### Added

- VS Code extension (`vscode-pastewatch/`): real-time secret detection in the editor
  - Inline diagnostics with severity-mapped squiggles (red/yellow/blue)
  - Hover tooltips showing detection type and severity
  - Quick-fix actions: add inline `pastewatch:allow` or append to `.pastewatch-allow`
  - Status bar with finding count, auto-refresh on save (debounced)
  - CI workflow for build, VSIX packaging, and marketplace publishing

## [0.13.0] - 2026-02-27

### Added

- `inventory` subcommand: generates structured secret posture reports for a directory
  - Output formats: text (default), json, markdown, csv
  - Severity breakdown, hot spots (top 10 files), findings by type, per-entry line numbers
  - `--compare` flag loads a previous JSON inventory and shows added/removed findings
  - `--output` writes report to file instead of stdout
  - Supports `--allowlist`, `--rules`, `--ignore` (same as `scan`)

## [0.12.0] - 2026-02-27

### Added

- Entropy-based secret detection: Shannon entropy scoring as opt-in second pass after pattern rules
  - Threshold 4.0 bits/char, minimum 20 characters, requires 2+ character classes
  - Filters git SHAs, pure alphabetic/numeric strings; severity `.low`
  - Enable via `enabledTypes: ["High Entropy", ...]` in `.pastewatch.json`
- `guard-read` subcommand: blocks Claude Code Read tool on files containing secrets (exit 2)
- `guard-write` subcommand: blocks Claude Code Write tool on files containing secrets (exit 2)
  - Both use format-aware scanning (`.env`, `.json`, `.yml`) unlike the shell-based `guard` command
  - Support `--fail-on-severity`, `PW_GUARD=0` bypass, inline `pastewatch:allow` comments

## [0.11.0] - 2026-02-27

### Added

- `--git-diff` flag for `scan`: scans only added lines in git diff with format-aware parsing and accurate line numbers
  - Staged changes by default, `--unstaged` for working tree changes
  - Proper JSON/YAML/env parsing (scans full file, filters to added lines)
  - Works with `--check`, `--bail`, `--format`, `--fail-on-severity`
  - Replaces raw `git diff | scan` piping with correct per-file scanning

## [0.10.0] - 2026-02-27

### Added

- `fix` subcommand: externalize secrets to environment variables with language-aware code patching
  - `--dry-run` to preview fix plan without applying
  - `--min-severity` to filter by severity threshold (default: high)
  - `--env-file` to specify output .env path
  - Language-aware replacements: Python (`os.environ`), JS/TS (`process.env`), Go (`os.Getenv`), Ruby (`ENV`), Swift (`ProcessInfo`), Shell (`${VAR}`)
  - Auto-generates `.env` file with extracted secrets
  - Warns if `.env` not in `.gitignore`

## [0.9.4] - 2026-02-27

### Added

- `--bail` flag for `scan --dir`: stops at first finding for fast pre-dispatch gate checks (optimized for runforge integration)

## [0.9.3] - 2026-02-27

### Added

- Host suffix matching: leading-dot entries in `safeHosts`/`sensitiveHosts` match any subdomain (e.g., `.company.com` matches `db.company.com`)
- `allowedPatterns` config field: regex-based allowlist for suppressing findings by pattern (e.g., `sk_test_.*` suppresses Stripe test keys)

## [0.9.2] - 2026-02-27

### Added

- `safeHosts` config field: user-defined hostnames excluded from detection (extends built-in safe list)
- `sensitiveHosts` config field: hostnames that always trigger detection, overriding built-in and user safe hosts
- Config validation: warns when a host appears in both lists

## [0.9.1] - 2026-02-26

### Added

- `PW_GUARD=0` environment variable: native bypass for `guard` and `scan --check` — every hook gets the escape hatch for free
- Homebrew formula auto-update in release workflow
- Documentation: guard subcommand in README, enforcement hooks in agent-setup, Layer 2b in agent-safety

## [0.9.0] - 2026-02-26

### Added

- `guard` subcommand: scans files referenced in Bash commands for secrets, blocks commands that would leak sensitive data to cloud APIs
- `CommandParser` for extracting file paths from shell commands (cat, head, tail, sed, awk, grep, source)

### Changed

- Extracted per-type validators in `DetectionRules` to fix cyclomatic complexity lint violation

## [0.8.1] - 2026-02-26

### Fixed

- Reduced false positives: exclude well-known DNS IPs, noreply/bot emails, common system paths, nil UUIDs

## [0.8.0] - 2026-02-26

### Added

- `min_severity` parameter for `pastewatch_read_file` MCP tool (default: `high`) — only redacts findings at or above the threshold
- Built-in safe hosts allowlist for badge services, CI/CD platforms, package registries, and CDNs

## [0.7.2] - 2026-02-26

### Fixed

- MCP audit log now flushes after each write (tool calls were lost when server process was killed)

## [0.7.1] - 2026-02-26

### Fixed

- MCP server no longer responds to JSON-RPC notifications (fixes Cline compatibility)

### Added

- Per-agent MCP setup guide (`docs/agent-setup.md`) covering Claude Code, Claude Desktop, Cline, Cursor, OpenCode, Codex CLI, Qwen Code

## [0.7.0] - 2026-02-25

### Added

- 12 new detection types: OpenAI Key, Anthropic Key, Hugging Face Token, Groq Key, npm Token, PyPI Token, RubyGems Token, GitLab Token, Telegram Bot Token, SendGrid Key, Shopify Token, DigitalOcean Token (all critical severity)
- ClickHouse connection string detection (`clickhouse://`)
- MCP redacted read/write tools (`pastewatch_read_file`, `pastewatch_write_file`, `pastewatch_check_output`) for AI agent secret protection
- MCP audit logging via `--audit-log` flag — proof of what was redacted during agent sessions
- Agent safety guide (`docs/agent-safety.md`) with setup for Claude Code, Cline, and Cursor

## [0.6.0] - 2026-02-23

### Added

- `--fail-on-severity` flag: only exit 6 when findings meet or exceed a severity threshold
- `--output` flag: write report to file instead of stdout
- `--format markdown` output for PR comments via `gh pr comment --body-file`
- `--ignore` flag and `.pastewatchignore` file for glob-based path exclusion
- 4 new credential detection types: Slack Webhook, Discord Webhook, Azure Connection String, GCP Service Account (all critical severity)
- Custom severity on custom rules: `{"name": "...", "pattern": "...", "severity": "low"}`
- `explain` subcommand: show detection type details, severity, and examples
- `config check` subcommand: validate config, custom rules, and severity strings

## [0.5.0] - 2026-02-23

### Added

- Linux binary support (`pastewatch-cli-linux-amd64`) for CI runners
  - 10x cheaper GitHub Actions via `ubuntu` runners instead of `macos`
  - `swift-crypto` for cross-platform SHA256 hashing
- Severity levels on all detection types (critical, high, medium, low)
  - SARIF output uses severity-appropriate levels (error, warning, note)
  - JSON output includes `severity` field on each finding
- Pre-commit framework integration (`.pre-commit-hooks.yaml`)
  - `language: system` hook for pre-commit.com users
- `--stdin-filename` flag for format-aware stdin parsing
  - Enables structured parsing (.env, .json, .yml) when piping via stdin
- Inline allowlist comments (`pastewatch:allow` on any line)
  - Works with `#`, `//`, and `/* */` comment styles
- GitHub Action test workflow for `pastewatch-action`

### Fixed

- CI: pin Linux jobs to `ubuntu-22.04` for Swift 5.9 compatibility

## [0.4.0] - 2026-02-23

### Added

- MCP server (`pastewatch-cli mcp`) — JSON-RPC 2.0 over stdio for AI agent integration
  - Three tools: `pastewatch_scan`, `pastewatch_scan_file`, `pastewatch_scan_dir`
  - Compatible with Claude Desktop, Cursor, and other MCP clients
- Baseline diff mode (`--baseline path` and `baseline create` subcommand)
  - SHA256 fingerprints for suppressing known findings
  - Only new findings are reported when a baseline is provided
- Pre-commit hook installer (`hook install` and `hook uninstall`)
  - Marker-based sections (`# BEGIN PASTEWATCH` / `# END PASTEWATCH`)
  - `--append` flag for existing hooks
  - Worktree-safe via `git rev-parse --git-path hooks`
- Config init (`pastewatch-cli init`) generates `.pastewatch.json` and `.pastewatch-allow`
- Project-level config resolution: CWD `.pastewatch.json` → `~/.config/pastewatch/config.json` → defaults

## [0.3.0] - 2026-02-23

### Added

- SARIF 2.1.0 output format (`--format sarif`) for GitHub code scanning integration
- Directory scanning (`--dir path`) with recursive file discovery
  - Extension whitelist for config, source, and key files
  - Skips .git, node_modules, vendor, build directories
  - Binary file detection
- Format-aware scanning for structured files
  - .env: KEY=VALUE with quote stripping
  - .json: recursive string value extraction
  - .yml/.yaml: line-by-line key: value parsing
  - .properties/.cfg/.ini: key=value with comment handling
- Allowlist for false positive suppression (`--allowlist path`)
  - File-based (one value per line, # comments)
  - Config-based (allowedValues array)
  - Merged from all sources into O(1) lookup
- Custom detection rules (`--rules path`)
  - JSON array of {name, pattern} objects
  - Regex validated at load time
  - Runs after built-in rules with same overlap logic
  - SARIF integration: `pastewatch/CUSTOM_<NAME>` rule IDs
- Line number tracking in DetectedMatch for precise location reporting

## [0.2.0] - 2026-02-22

### Added

- CLI scan mode via `pastewatch-cli` binary
  - `scan` subcommand reads from stdin or file
  - `--check` mode for CI (exit code 6 = findings)
  - `--format json` for structured output
  - `version` subcommand
- New detection types ported from chainwatch nullbot:
  - File Path — Linux system paths (/home, /etc, /var, ...)
  - Hostname — internal FQDNs with safe list filtering
  - Credential — key=value credential pairs (password=, secret=, etc.)
- Safe host list for reducing hostname false positives
- SKILL.md for agent integration
- Agent Integration section in README
- CLI Mode section in README
- Project Status section in README

### Changed

- Package.swift restructured: shared logic extracted to PastewatchCore library
- Tests target PastewatchCore directly
- CI lint job now fails on violations (removed `|| true`)
- Release workflow supports manual dispatch and includes CLI binary

## [0.1.0] - 2026-02-05

### Added

- Initial release
- Clipboard monitoring with configurable polling interval
- Detection rules for:
  - Email addresses
  - Phone numbers (international and US formats)
  - IP addresses (excluding localhost)
  - AWS access keys
  - Generic API keys (sk_, pk_, token_, etc.)
  - GitHub tokens
  - Stripe keys
  - UUIDs
  - Database connection strings (PostgreSQL, MySQL, MongoDB, Redis)
  - JWT tokens
  - SSH private keys
  - Credit card numbers (with Luhn validation)
- Obfuscation with stable placeholders per paste
- macOS menubar app with status indicator
- System notifications (optional)
- Configuration via `~/.config/pastewatch/config.json`
- GitHub Actions for CI and releases
