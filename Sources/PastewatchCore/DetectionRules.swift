import Foundation

/// WO-595@v2: bounded file-input policy shared by CLI, directory, and MCP scans.
public struct ScanInputLimits: Equatable {
    public static let defaultMaximumFileBytes = 64 * 1_024 * 1_024
    public static let defaultMaximumLineBytes = 1_000_000
    public static let fileBytesEnvironmentKey = "PASTEWATCH_MAX_FILE_BYTES"
    public static let lineBytesEnvironmentKey = "PASTEWATCH_MAX_LINE_BYTES"

    public let maximumFileBytes: Int
    public let maximumLineBytes: Int

    public init(maximumFileBytes: Int, maximumLineBytes: Int) {
        self.maximumFileBytes = maximumFileBytes
        self.maximumLineBytes = maximumLineBytes
    }

    public static func current(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> ScanInputLimits {
        ScanInputLimits(
            maximumFileBytes: positiveInteger(
                environment[fileBytesEnvironmentKey],
                fallback: defaultMaximumFileBytes
            ),
            maximumLineBytes: positiveInteger(
                environment[lineBytesEnvironmentKey],
                fallback: defaultMaximumLineBytes
            )
        )
    }

    private static func positiveInteger(_ value: String?, fallback: Int) -> Int {
        guard let value, let parsed = Int(value), parsed > 0 else { return fallback }
        return parsed
    }
}

/// WO-595@v2: privacy-safe refusal when scanning would exceed an operator limit.
public enum ScanInputLimitError: LocalizedError, Equatable {
    case fileBytes(actual: Int, maximum: Int)
    case lineBytes(line: Int, actual: Int, maximum: Int)

    public var errorDescription: String? {
        switch self {
        case .fileBytes(let actual, let maximum):
            return "file size \(actual) bytes exceeds scan limit \(maximum) bytes " +
                "(\(ScanInputLimits.fileBytesEnvironmentKey))"
        case .lineBytes(let line, let actual, let maximum):
            return "line \(line) size \(actual) bytes exceeds scan limit \(maximum) bytes " +
                "(\(ScanInputLimits.lineBytesEnvironmentKey))"
        }
    }
}

/// WO-602@v2: supported text that cannot be decoded is unscanned evidence.
public enum ScanInputTextError: LocalizedError, Equatable {
    case invalidUTF8

    public var errorDescription: String? {
        "input is not valid UTF-8"
    }
}

// WO-689@v2: only file-aware config scans may reinterpret end-of-line references as stored values.
public enum CredentialFileFormat {
    case configuration
    case source
}

/// Deterministic detection rules for sensitive data.
/// No ML. No confidence scores. No guessing.
///
/// Rules provide deterministic detection. WO-487: mutation authorization is
/// separately attached only when a grammar proves provider-specific evidence.
public struct DetectionRules {
    private static let maximumPrivateKeyBlockCharacters = 262_144 // WO-478: bound malformed PEM scans.
    private static let inputReadChunkBytes = 64 * 1_024

    /// WO-595@v2: compact interval claims prevent per-match linear overlap walks.
    private struct ClaimedRanges {
        private var indexes = IndexSet()
        private var ranges: [Range<Int>] = []

        func overlaps(_ range: Range<String.Index>, in content: String) -> Bool {
            let offsets = integerRange(for: range, in: content)
            return indexes.intersects(integersIn: offsets)
        }

        mutating func insert(_ range: Range<String.Index>, in content: String) {
            let integerRange = integerRange(for: range, in: content)
            indexes.insert(integersIn: integerRange)
            ranges.append(integerRange)
        }

        mutating func remove(_ range: Range<String.Index>, in content: String) {
            let target = integerRange(for: range, in: content)
            let overlapping = ranges.filter { $0.overlaps(target) }
            ranges.removeAll { $0.overlaps(target) }
            for claimedRange in overlapping {
                indexes.remove(integersIn: claimedRange)
            }
        }

        private func integerRange(
            for range: Range<String.Index>,
            in content: String
        ) -> Range<Int> {
            let nsRange = NSRange(range, in: content)
            return nsRange.location..<(nsRange.location + nsRange.length)
        }
    }
    // WO-487: these sourced grammars authorize mutation independently of the
    // advisory-only genericApiKey type.
    private static let githubClassicTokenRegex = try? NSRegularExpression(
        pattern: #"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"#
    )
    private static let stripeAPIKeyRegex = try? NSRegularExpression(
        pattern: #"\b(sk|pk|rk)_(test|live)_[A-Za-z0-9]{24,}\b"#
    )
    private static let stripeWebhookSecretRegex = try? NSRegularExpression(
        pattern: #"\bwhsec_[A-Za-z0-9]{24,}\b"#
    )
    // WO-141@v3: checkout session IDs are possession tokens with a provider-specific grammar.
    private static let stripeCheckoutSessionRegex = try? NSRegularExpression(
        pattern: #"\bcs_(?:live|test)_[A-Za-z0-9]{24,}\b"#
    )

    // WO-484: reviewed primary references travel with the intrinsic provider set.
    public static let providerTokenPatternManifest: [ProviderTokenPatternMetadata] = [
        .init(type: .awsKey, provider: "AWS", tokenFamily: "access keys", primarySource: "https://docs.aws.amazon.com/IAM/latest/UserGuide/security-creds.html", reviewedOn: "2026-07-15", fixtureID: "aws-access-key"),
        .init(type: .genericApiKey, provider: "GitHub", tokenFamily: "classic tokens", primarySource: "https://docs.github.com/authentication/keeping-your-account-and-data-secure/about-authentication-to-github", reviewedOn: "2026-07-15", fixtureID: "github-classic-token"),
        .init(type: .genericApiKey, provider: "Stripe", tokenFamily: "API keys", primarySource: "https://docs.stripe.com/keys", reviewedOn: "2026-07-15", fixtureID: "stripe-api-key"),
        .init(type: .genericApiKey, provider: "Stripe", tokenFamily: "webhook signing secrets", primarySource: "https://docs.stripe.com/webhooks/signature", reviewedOn: "2026-07-15", fixtureID: "stripe-webhook-secret"),
        // WO-141@v3: offline provenance distinguishes checkout IDs from other Stripe provider families.
        .init(type: .genericApiKey, provider: "Stripe", tokenFamily: "Checkout Session IDs", primarySource: "https://docs.stripe.com/api/checkout/sessions/object", reviewedOn: "2026-10-04", fixtureID: "stripe-checkout-session"),
        .init(type: .slackWebhook, provider: "Slack", tokenFamily: "incoming webhook", primarySource: "https://api.slack.com/messaging/webhooks", reviewedOn: "2026-07-15", fixtureID: "slack-webhook"),
        .init(type: .discordWebhook, provider: "Discord", tokenFamily: "webhook", primarySource: "https://discord.com/developers/docs/resources/webhook", reviewedOn: "2026-07-15", fixtureID: "discord-webhook"),
        .init(type: .openaiKey, provider: "OpenAI", tokenFamily: "API key", primarySource: "https://platform.openai.com/docs/api-reference/authentication", reviewedOn: "2026-07-15", fixtureID: "openai-key"),
        .init(type: .anthropicKey, provider: "Anthropic", tokenFamily: "API key", primarySource: "https://docs.anthropic.com/en/api/getting-started", reviewedOn: "2026-07-15", fixtureID: "anthropic-key"),
        .init(
            type: .dashscopeKey,
            provider: "Alibaba Model Studio",
            tokenFamily: "workspace API key",
            primarySource: "https://github.com/aliyun/alibabacloud-typescript-sdk/blob/" +
                "c58a23fbbf7f0eac23cad75c01b6402104cef796/modelstudio-20260210/" +
                "src/models/CreateApiKeyResponseBody.ts",
            reviewedOn: "2026-07-17",
            fixtureID: "dashscope-workspace-key"
        ),
        .init(type: .huggingfaceToken, provider: "Hugging Face", tokenFamily: "user access token", primarySource: "https://huggingface.co/docs/hub/security-tokens", reviewedOn: "2026-07-15", fixtureID: "huggingface-token"),
        .init(type: .groqKey, provider: "Groq", tokenFamily: "API key", primarySource: "https://console.groq.com/docs/quickstart", reviewedOn: "2026-07-15", fixtureID: "groq-key"),
        .init(type: .npmToken, provider: "npm", tokenFamily: "access token", primarySource: "https://docs.npmjs.com/about-access-tokens", reviewedOn: "2026-07-15", fixtureID: "npm-token"),
        .init(type: .pypiToken, provider: "PyPI", tokenFamily: "API token", primarySource: "https://pypi.org/help/#apitoken", reviewedOn: "2026-07-15", fixtureID: "pypi-token"),
        .init(type: .rubygemsToken, provider: "RubyGems", tokenFamily: "API key", primarySource: "https://guides.rubygems.org/rubygems-org-api/", reviewedOn: "2026-07-15", fixtureID: "rubygems-token"),
        .init(type: .gitlabToken, provider: "GitLab", tokenFamily: "personal access token", primarySource: "https://docs.gitlab.com/user/profile/personal_access_tokens/", reviewedOn: "2026-07-15", fixtureID: "gitlab-token"),
        .init(type: .telegramBotToken, provider: "Telegram", tokenFamily: "bot token", primarySource: "https://core.telegram.org/bots/api", reviewedOn: "2026-07-15", fixtureID: "telegram-bot-token"),
        .init(type: .sendgridKey, provider: "SendGrid", tokenFamily: "API key", primarySource: "https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/authentication", reviewedOn: "2026-07-15", fixtureID: "sendgrid-key"),
        .init(type: .shopifyToken, provider: "Shopify", tokenFamily: "access token", primarySource: "https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens", reviewedOn: "2026-07-15", fixtureID: "shopify-token"),
        .init(type: .digitaloceanToken, provider: "DigitalOcean", tokenFamily: "personal and OAuth tokens", primarySource: "https://docs.digitalocean.com/reference/api/create-personal-access-token/", reviewedOn: "2026-07-15", fixtureID: "digitalocean-token"),
        .init(type: .perplexityKey, provider: "Perplexity", tokenFamily: "API key", primarySource: "https://docs.perplexity.ai/guides/getting-started", reviewedOn: "2026-07-15", fixtureID: "perplexity-key"),
        .init(type: .workledgerKey, provider: "Workledger", tokenFamily: "API key", primarySource: "https://github.com/ppiankov/workledger", reviewedOn: "2026-07-15", fixtureID: "workledger-key"),
        .init(type: .oraculKey, provider: "Oracul", tokenFamily: "API key", primarySource: "https://github.com/ppiankov/oracul", reviewedOn: "2026-07-15", fixtureID: "oracul-key"),
        .init(type: .obstalabsKey, provider: "ObstaLabs", tokenFamily: "license key", primarySource: "https://github.com/ppiankov/obstalabs", reviewedOn: "2026-07-15", fixtureID: "obstalabs-key"),
        .init(type: .resendKey, provider: "Resend", tokenFamily: "API key", primarySource: "https://resend.com/docs/dashboard/api-keys/introduction", reviewedOn: "2026-07-15", fixtureID: "resend-key"),
        .init(type: .vaultToken, provider: "HashiCorp Vault", tokenFamily: "service and batch tokens", primarySource: "https://developer.hashicorp.com/vault/docs/concepts/tokens", reviewedOn: "2026-07-15", fixtureID: "vault-token"),
        .init(type: .slackToken, provider: "Slack", tokenFamily: "bot, app, and rotating tokens", primarySource: "https://api.slack.com/authentication/token-types", reviewedOn: "2026-07-15", fixtureID: "slack-token"),
        .init(type: .googleApiKey, provider: "Google Cloud", tokenFamily: "API key", primarySource: "https://cloud.google.com/docs/authentication/api-keys", reviewedOn: "2026-07-15", fixtureID: "google-api-key"),
        .init(type: .dockerAccessToken, provider: "Docker", tokenFamily: "personal and organization access tokens", primarySource: "https://docs.docker.com/security/for-developers/access-tokens/", reviewedOn: "2026-07-15", fixtureID: "docker-access-token"),
        .init(type: .githubToken, provider: "GitHub", tokenFamily: "fine-grained and installation tokens", primarySource: "https://docs.github.com/authentication/keeping-your-account-and-data-secure/about-authentication-to-github", reviewedOn: "2026-07-15", fixtureID: "github-token"),
    ]

    /// Safe hosts that should not trigger hostname detection.
    /// Matches chainwatch's safeHosts for consistency across tools.
    static let safeHosts: Set<String> = [
        // Common public domains
        "example.com", "example.org", "example.net",
        "localhost",
        "github.com", "google.com",
        "cloudflare.com", "amazonaws.com",
        "ubuntu.com", "debian.org", "kernel.org",
        "wikipedia.org",
        "stackexchange.com", "stackoverflow.com",
        "apple.com", "microsoft.com",
        "npmjs.com", "pypi.org", "swift.org",
        "golang.org",
        // Badge and CI services
        "img.shields.io", "badge.fury.io",
        "badgen.net", "codecov.io",
        "coveralls.io", "codeclimate.com",
        "sonarcloud.io", "snyk.io",
        // CI/CD platforms
        "travis-ci.org", "travis-ci.com",
        "circleci.com",
        // Package registries
        "crates.io", "rubygems.org",
        "pkg.go.dev", "registry.npmjs.org",
        "hub.docker.com", "ghcr.io",
        // Documentation and hosting
        "readthedocs.io", "readthedocs.org",
        "docs.aws.amazon.com", "cloud.google.com",
        "learn.microsoft.com",
        // Dev tools and platforms
        "gitlab.com", "bitbucket.org",
        "brew.sh", "docker.com",
        // CDN and static content
        "cdn.jsdelivr.net", "unpkg.com",
        "cdnjs.cloudflare.com",
        // Project-specific
        "raw.githubusercontent.com",
        "ancc.dev"
    ]

    /// All detection rules, ordered by specificity (most specific first).
    public static let rules: [(SensitiveDataType, NSRegularExpression)] = {
        var result: [(SensitiveDataType, NSRegularExpression)] = []

        // AWS Access Key ID - high confidence
        // Format: AKIA followed by 16 alphanumeric characters
        if let regex = try? NSRegularExpression(
            pattern: #"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b"#,
            options: []
        ) {
            result.append((.awsKey, regex))
        }

        // AWS Secret Access Key - high confidence
        // 40 character base64-ish string preceded by AWS-related keyword
        // Requires context to avoid matching git SHAs, test function names, etc.
        if let regex = try? NSRegularExpression(
            pattern: #"(?i)(?:aws.?secret|secret.?access.?key|aws.?key)[ \t]*[=:]\s*[A-Za-z0-9/+=]{40}\b"#,
            options: []
        ) {
            result.append((.awsKey, regex))
        }

        // JWT Token - high confidence
        // Three base64url segments separated by dots
        if let regex = try? NSRegularExpression(
            pattern: #"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"#,
            options: []
        ) {
            result.append((.jwtToken, regex))
        }

        // Database Connection String - high confidence
        // PostgreSQL, MySQL, MongoDB connection strings
        // WO-708@v3: shell regex escapes and alternation cannot supply authority; retain all other WO-633 bytes.
        if let regex = try? NSRegularExpression(
            pattern: #"(postgres|postgresql|mysql|mongodb|redis|clickhouse)://[^\s`\"'),/?#\\|][^\s]*"#,
            options: [.caseInsensitive]
        ) {
            result.append((.dbConnectionString, regex))
        }

        // Slack Webhook URL - high confidence
        if let regex = try? NSRegularExpression(
            pattern: #"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"#,
            options: []
        ) {
            result.append((.slackWebhook, regex))
        }

        // Discord Webhook URL - high confidence
        if let regex = try? NSRegularExpression(
            pattern: #"https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"#,
            options: []
        ) {
            result.append((.discordWebhook, regex))
        }

        // Azure Storage Connection String - high confidence
        if let regex = try? NSRegularExpression(
            // WO-480: contain the key value itself; do not consume adjacent JSON,
            // punctuation, or prose merely because no trailing semicolon exists.
            pattern: #"DefaultEndpointsProtocol=https;AccountName=[^;\s\"']+;AccountKey=[A-Za-z0-9+/=]+"#,
            options: []
        ) {
            result.append((.azureConnectionString, regex))
        }

        // OpenAI API Key - high confidence
        // sk-proj- (project keys), sk-svcacct- (service account keys)
        if let regex = try? NSRegularExpression(
            pattern: #"\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{20,}\b"#,
            options: []
        ) {
            result.append((.openaiKey, regex))
        }

        // Anthropic API Key - high confidence
        // sk-ant-api03-, sk-ant-admin01-, sk-ant-oat01-
        if let regex = try? NSRegularExpression(
            pattern: #"\bsk-ant-(?:api03|admin01|oat01)-[A-Za-z0-9_-]{20,}\b"#,
            options: []
        ) {
            result.append((.anthropicKey, regex))
        }

        // WO-145: the provider-published workspace key has a dot-separated payload.
        if let regex = try? NSRegularExpression(
            pattern: #"\bsk-ws-[A-Za-z0-9_-]{3,}\.[A-Za-z0-9._-]{20,}\b"#,
            options: []
        ) {
            result.append((.dashscopeKey, regex))
        }

        // WO-789@v2: Alibaba Model Studio plan keys (Coding Plan, Token Plan) share the sk-sp- prefix.
        // Prefix sources, read 2026-12-17 (neither page carries a publication date):
        //   https://help.aliyun.com/en/model-studio/coding-plan-faq (key "starts with sk-sp-")
        //   https://help.aliyun.com/en/model-studio/token-plan-faq (key "starts with sk-sp-")
        // Alibaba documents only the prefix; every example is a run of x. The rest of the shape is
        // the operator's observation of two keys, recorded as FORMAT OBSERVATION notes 96455 and
        // 96458 on pastewatch/WO-789 ("format observed by the operator, pastewatch/WO-789 note
        // 96455"): 1 to 6 short dot-terminated header segments, then one long base64url final
        // segment (a DER ECDSA signature of 94 to 96 characters; the 64-character floor is below it).
        // The match must span every '-', '_' and '.' of the token and stop only at a non-base64url
        // character: a truncated match leaves the tail in plaintext. Fixture id: dashscope-plan-key.
        // Same type as sk-ws-, so the type lists and the authorization tier are unchanged.
        if let regex = try? NSRegularExpression(
            pattern: #"(?<![A-Za-z0-9_-])sk-sp-(?:[A-Za-z0-9_-]{1,32}\.){1,6}[A-Za-z0-9_-]{64,}(?![A-Za-z0-9_-])"#,
            options: []
        ) {
            result.append((.dashscopeKey, regex))
        }

        // Groq API Key - high confidence
        // gsk_ prefix
        if let regex = try? NSRegularExpression(
            pattern: #"\bgsk_[A-Za-z0-9]{20,}\b"#,
            options: []
        ) {
            result.append((.groqKey, regex))
        }

        // Hugging Face Token - high confidence
        // hf_ prefix
        if let regex = try? NSRegularExpression(
            pattern: #"\bhf_[A-Za-z0-9]{20,}\b"#,
            options: []
        ) {
            result.append((.huggingfaceToken, regex))
        }

        // npm Token - high confidence
        // npm_ prefix
        if let regex = try? NSRegularExpression(
            pattern: #"\bnpm_[A-Za-z0-9]{20,}\b"#,
            options: []
        ) {
            result.append((.npmToken, regex))
        }

        // PyPI Token - high confidence
        // pypi- prefix
        if let regex = try? NSRegularExpression(
            pattern: #"\bpypi-[A-Za-z0-9_-]{20,}\b"#,
            options: []
        ) {
            result.append((.pypiToken, regex))
        }

        // RubyGems Token - high confidence
        // rubygems_ prefix
        if let regex = try? NSRegularExpression(
            pattern: #"\brubygems_[A-Za-z0-9]{20,}\b"#,
            options: []
        ) {
            result.append((.rubygemsToken, regex))
        }

        // GitLab Personal Access Token - high confidence
        // glpat- prefix
        if let regex = try? NSRegularExpression(
            pattern: #"\bglpat-[A-Za-z0-9_-]{20,}\b"#,
            options: []
        ) {
            result.append((.gitlabToken, regex))
        }

        // Telegram Bot Token - high confidence
        // Numeric bot ID (8-10 digits) : AA followed by 33 chars
        if let regex = try? NSRegularExpression(
            pattern: #"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b"#,
            options: []
        ) {
            result.append((.telegramBotToken, regex))
        }

        // SendGrid API Key - high confidence
        // SG. followed by two base64 segments separated by a dot
        if let regex = try? NSRegularExpression(
            pattern: #"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b"#,
            options: []
        ) {
            result.append((.sendgridKey, regex))
        }

        // Shopify Token - high confidence
        // shpat_, shpca_, shppa_ prefixes
        if let regex = try? NSRegularExpression(
            pattern: #"\bshp(?:at|ca|pa)_[A-Fa-f0-9]{20,}\b"#,
            options: []
        ) {
            result.append((.shopifyToken, regex))
        }

        // DigitalOcean Token - high confidence
        // dop_v1_ (personal), doo_v1_ (OAuth)
        if let regex = try? NSRegularExpression(
            pattern: #"\bdo[op]_v1_[a-f0-9]{64}\b"#,
            options: []
        ) {
            result.append((.digitaloceanToken, regex))
        }

        // Workledger API Key - high confidence
        // wl_sk_ prefix followed by 32+ base64url characters
        if let regex = try? NSRegularExpression(
            pattern: #"\bwl_sk_[A-Za-z0-9_-]{32,}\b"#,
            options: []
        ) {
            result.append((.workledgerKey, regex))
        }

        // Oracul API Key - high confidence
        // vc_<role>_ prefix followed by 32 hex characters
        if let regex = try? NSRegularExpression(
            pattern: #"\bvc_(?:admin|beta|pro|enterprise)_[0-9a-f]{32}\b"#,
            options: []
        ) {
            result.append((.oraculKey, regex))
        }

        // ObstaLabs License Key - high confidence
        // ol_ prefix + base64url payload + literal dot + base64url Ed25519 signature
        if let regex = try? NSRegularExpression(
            pattern: #"\bol_[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{40,}"#,
            options: []
        ) {
            result.append((.obstalabsKey, regex))
        }

        // Resend API Key - high confidence
        // re_ prefix followed by 24+ alphanumeric characters
        if let regex = try? NSRegularExpression(
            pattern: #"\bre_[A-Za-z0-9]{24,}\b"#,
            options: []
        ) {
            result.append((.resendKey, regex))
        }

        // WO-462: https://developer.hashicorp.com/vault/docs/concepts/tokens
        // Reviewed 2026-07-15. Modern hv* tokens use 24+ URL-safe characters;
        // legacy one-letter tokens use exactly 24 base62 characters.
        if let regex = try? NSRegularExpression(
            pattern: #"(?<![A-Za-z0-9_.-])(?:hv[bsr]\.[A-Za-z0-9_-]{24,}|[sbr]\.[A-Za-z0-9]{24})(?![A-Za-z0-9_.-])"#
        ) {
            result.append((.vaultToken, regex))
        }

        // WO-481: https://docs.slack.dev/authentication/tokens/ and
        // https://api.slack.com/authentication/rotation, reviewed 2026-07-14.
        // Slack intentionally keeps token lengths variable, so prefix, separators,
        // bounded token characters, and a conservative suffix floor carry certainty.
        let slackPatterns = [
            #"(?<![A-Za-z0-9_.-])(?:xox[bp]|xapp|xwfp)-[A-Za-z0-9-]{20,255}(?![A-Za-z0-9_.-])"#,
            #"(?<![A-Za-z0-9_.-])xoxe\.xox[bp]-[0-9]+-[A-Za-z0-9-]{16,255}(?![A-Za-z0-9_.-])"#,
            #"(?<![A-Za-z0-9_.-])xoxe-[0-9]+-[A-Za-z0-9-]{16,255}(?![A-Za-z0-9_.-])"#
        ]
        for pattern in slackPatterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                result.append((.slackToken, regex))
            }
        }

        // WO-482: https://cloud.google.com/docs/authentication/api-keys
        // Reviewed 2026-07-14. Google's published example confirms AIza + 35 key characters.
        if let regex = try? NSRegularExpression(
            pattern: #"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"#
        ) {
            result.append((.googleApiKey, regex))
        }

        // WO-483: https://docs.docker.com/reference/api/ai-governance/
        // Reviewed 2026-07-15. Docker publishes PAT/OAT prefixes but not a fixed length;
        // its Hub API reference includes a valid 15-character PAT suffix.
        if let regex = try? NSRegularExpression(
            pattern: #"(?<![A-Za-z0-9_-])dckr_(?:pat|oat)_[A-Za-z0-9_-]{15,255}(?![A-Za-z0-9_-])"#
        ) {
            result.append((.dockerAccessToken, regex))
        }

        // WO-485: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github
        // Reviewed 2026-07-14. Fine-grained PAT lengths are variable; stateless
        // installation tokens use the documented ghs_APPID_JWT structure.
        if let regex = try? NSRegularExpression(
            pattern: #"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{20,255}(?![A-Za-z0-9_])"#
        ) {
            result.append((.githubToken, regex))
        }
        if let regex = try? NSRegularExpression(
            pattern: #"(?<![A-Za-z0-9_])ghs_[0-9]+_eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_.-])"#
        ) {
            result.append((.githubToken, regex))
        }

        // Perplexity API Key - high confidence
        // pplx- prefix followed by 48 alphanumeric characters
        if let regex = try? NSRegularExpression(
            pattern: #"\bpplx-[a-zA-Z0-9]{48}\b"#,
            options: []
        ) {
            result.append((.perplexityKey, regex))
        }

        // JDBC Connection URL - high confidence
        // Covers Oracle (thin/oci), PostgreSQL, MySQL, DB2, SQL Server, AS/400
        if let regex = try? NSRegularExpression(
            pattern: #"jdbc:[a-zA-Z0-9]+(?::[a-zA-Z0-9]+)*(?:://|:@|:@//)[^\s\"'<>]{5,}"#,
            options: []
        ) {
            result.append((.jdbcUrl, regex))
        }

        // XML Credential tags - high confidence
        // Catches <password>, <password_sha256_hex>, <secret_access_key>, etc.
        if let regex = try? NSRegularExpression(
            pattern: #"<(password[^>]*|secret[^>]*|token[^>]*|access_key[^>]*|secret_access_key)>([^<]+)</\1>"#,
            options: [.caseInsensitive]
        ) {
            result.append((.xmlCredential, regex))
        }

        // XML Username tags - high confidence
        // <user> within config context, <quota_key>
        if let regex = try? NSRegularExpression(
            pattern: #"<(user|quota_key)>([^<]+)</\1>"#,
            options: [.caseInsensitive]
        ) {
            result.append((.xmlUsername, regex))
        }

        // XML Hostname tags - high confidence
        // <host>, <hostname>, <interserver_http_host>
        if let regex = try? NSRegularExpression(
            pattern: #"<(host|hostname|interserver_http_host)>([^<]+)</\1>"#,
            options: [.caseInsensitive]
        ) {
            result.append((.xmlHostname, regex))
        }

        // WO-487: broad prefixed lookalikes remain visible but advisory-only.
        // Keep this fallback after every sourced provider grammar.
        if let regex = try? NSRegularExpression(
            pattern: #"\b(sk|pk|api|key|token|secret|bearer)[_-][A-Za-z0-9]{20,}\b"#,
            options: [.caseInsensitive]
        ) {
            result.append((.genericApiKey, regex))
        }

        // Credential key=value pairs - high confidence
        // Matches password=, secret:, api_key=, etc.
        // Placed after API key patterns so specific tokens match first.
        // Ported from chainwatch internal/redact/scanner.go
        // Excludes: boolean/trivial values (true, false, nil, etc.),
        //   env-lookup patterns (os.Getenv, process.env, ENV[), Go := declarations
        // WO-633: extend the existing literal gate to paired quotes and Markdown/prose boundaries.
        if let regex = try? NSRegularExpression(
            pattern: #"(?i)(?:password|passwd|secret|token|api_key|apikey|auth|credentials?)[ \t]*(?::=|[=:])[ \t]*(?!([\"']?)(?:true|false|yes|no|on|off|none|null|nil|0|1)\1(?:\s|$|[`\"',;)\]}]))(?!os\.(?:Getenv|environ)|process\.env|ENV\[|ProcessInfo)\S{3,}"#,
            options: []
        ) {
            result.append((.credential, regex))
        }

        // File paths revealing infrastructure - high confidence
        // Matches /home/..., /var/..., /etc/..., etc.
        // Ported from chainwatch internal/redact/scanner.go
        if let regex = try? NSRegularExpression(
            pattern: #"(/(?:home|var|etc|root|usr|tmp|opt)/\S+)"#,
            options: []
        ) {
            result.append((.filePath, regex))
        }

        // UUID - high confidence
        // Standard UUID v4 format
        if let regex = try? NSRegularExpression(
            pattern: #"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"#,
            options: [.caseInsensitive]
        ) {
            result.append((.uuid, regex))
        }

        // Credit Card - high confidence
        // Visa, Mastercard, Amex, Discover patterns with optional separators
        if let regex = try? NSRegularExpression(
            pattern: #"\b(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2}))[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}\b"#,
            options: []
        ) {
            result.append((.creditCard, regex))
        }

        // IP Address - high confidence
        // IPv4 with valid octet ranges (not 0.0.0.0 or localhost)
        if let regex = try? NSRegularExpression(
            pattern: #"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"#,
            options: []
        ) {
            result.append((.ipAddress, regex))
        }

        // Internal hostnames (FQDN) - with safe list filtering
        // Matches fully qualified domain names
        // Ported from chainwatch internal/redact/scanner.go
        if let regex = try? NSRegularExpression(
            // WO-390@v2: allow multi-label service names while validation rejects
            // mixed-case dotted code identifiers.
            pattern: #"\b[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[-a-zA-Z0-9]+)+\.[a-zA-Z]{2,}\b"#,
            options: []
        ) {
            result.append((.hostname, regex))
        }

        // Email Address - high confidence
        // Standard email format, excludes example.com
        if let regex = try? NSRegularExpression(
            pattern: #"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"#,
            options: []
        ) {
            result.append((.email, regex))
        }

        // Phone Number - conservative, high confidence
        // International format: +XX XXXX XXXX XXXX (flexible spacing/separators)
        // Matches: Malaysian (+60), Indian (+91), Russian (+7), UK (+44), German (+49), etc.
        if let regex = try? NSRegularExpression(
            pattern: #"\+[1-9][0-9]{0,2}[-.\s]?[0-9]{1,4}[-.\s]?[0-9]{2,4}[-.\s]?[0-9]{2,4}[-.\s]?[0-9]{0,4}"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        // US format with area code in parentheses: (XXX) XXX-XXXX
        if let regex = try? NSRegularExpression(
            pattern: #"\([0-9]{3}\)\s?[0-9]{3}[-.\s]?[0-9]{4}"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        // Compact international without spaces (common in logs/configs)
        // E.164 format: +XXXXXXXXXXX (10-15 digits after +)
        if let regex = try? NSRegularExpression(
            pattern: #"\+[1-9][0-9]{9,14}\b"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        // Local formats without country code prefix
        // Malaysian local: 01X-XXXXXXX or 01XXXXXXXX (10-11 digits starting with 01)
        if let regex = try? NSRegularExpression(
            pattern: #"\b01[0-9][-.\s]?[0-9]{3,4}[-.\s]?[0-9]{4}\b"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        // Malaysian compact: 01XXXXXXXX (10-11 digits, no separators)
        if let regex = try? NSRegularExpression(
            pattern: #"\b01[0-9]{8,9}\b"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        // Russian local: 8XXXXXXXXXX (11 digits starting with 8)
        if let regex = try? NSRegularExpression(
            pattern: #"\b8[-.\s]?[0-9]{3}[-.\s]?[0-9]{3}[-.\s]?[0-9]{2}[-.\s]?[0-9]{2}\b"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        // Thai international dial: 00X-XXXXXXXXX (starts with 00)
        if let regex = try? NSRegularExpression(
            pattern: #"\b00[0-9]{1,3}[-.\s]?[0-9]{2,4}[-.\s]?[0-9]{3,4}[-.\s]?[0-9]{3,4}\b"#,
            options: []
        ) {
            result.append((.phone, regex))
        }

        return result
    }()

    /// Patterns to exclude from detection (reduce false positives).
    /// Note: We intentionally do NOT exclude test/example domains for emails
    /// because in production, all emails should be detected.
    static let exclusionPatterns: [NSRegularExpression] = {
        var patterns: [NSRegularExpression] = []

        // Exclude localhost IP only (not general private ranges)
        if let regex = try? NSRegularExpression(
            pattern: #"^(127\.0\.0\.1|0\.0\.0\.0)$"#,
            options: []
        ) {
            patterns.append(regex)
        }

        return patterns
    }()

    /// Well-known test/example credentials that should never trigger detection.
    /// Values ending in EXAMPLE or containing test_ prefixes are fake by convention.
    static let testCredentials: Set<String> = [
        // AWS example key from docs (ends in EXAMPLE — AWS convention for fake keys)
        "AKIAIOSFODNN7EXAMPLE",
        // AWS example secret from docs
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        // Stripe test-mode keys (sk_test_ prefix = test mode, never real)
        "sk_test_4eC39HqLyjWDarjtT1zdp7dc",
        "pk_test_TYooMQauvdEDq54NiTphI7jx",
    ]

    /// Check if a matched value is a known test credential.
    public static func isTestCredential(_ value: String) -> Bool {
        if testCredentials.contains(value) { return true }
        // AWS keys ending in EXAMPLE are always fake
        if value.hasPrefix("AKIA") && value.hasSuffix("EXAMPLE") { return true }
        // Stripe test-mode keys
        if value.hasPrefix("sk_test_") || value.hasPrefix("pk_test_") { return true }
        return false
    }

    // WO-689@v2: pathless callers retain the existing reference exclusions by default.
    /// Scan content for sensitive data.
    /// Returns all matches found.
    public static func scan(
        _ content: String, config: PastewatchConfig, fileFormat: CredentialFileFormat? = nil
    ) -> [DetectedMatch] {
        var matches: [DetectedMatch] = []
        var matchedRanges = ClaimedRanges()

        // WO-478/WO-479: payload-bearing formats must authorize complete secret
        // ranges before ordinary regex rules can claim marker-only success.
        scanGCPServiceAccountSecrets(content, config: config, matches: &matches, matchedRanges: &matchedRanges)
        scanCompletePrivateKeyBlocks(content, config: config, matches: &matches, matchedRanges: &matchedRanges)
        // WO-537: sourced provider grammars remain active when the broad generic
        // API-key family is opt-in.
        scanSourcedGenericProviderTokens(content, matches: &matches, matchedRanges: &matchedRanges)

        // Scan with regex rules
        scanWithRegexRules(content, config: config, matches: &matches, matchedRanges: &matchedRanges,
                           fileFormat: fileFormat)

        // Second pass: entropy-based detection (opt-in)
        scanEntropyBased(content, config: config, matches: &matches, matchedRanges: &matchedRanges)

        // Third pass: 2-segment hostnames for sensitiveHosts only
        if config.isTypeEnabled(.hostname), !config.sensitiveHosts.isEmpty {
            scanTwoSegmentHosts(content, config: config, matches: &matches, matchedRanges: &matchedRanges)
        }

        // WO-529@v3: Filter ambiguous class matches based on obfuscate config.
        return assigningLineNumbers(
            filterAmbiguousMatches(matches, config: config),
            in: content
        )
    }

    // WO-651@v2: bound keyword values before validation so source syntax cannot become credential evidence.
    // WO-639: preserve whole-DSN detection identity and attach password-only mutation targeting.
    // WO-626: apply legacy receiver discrimination before claiming an intrinsic token range.
    // WO-652@v2: retain following declaration syntax for raw colon-keyword validation.
    // WO-683@v1: Phone values and metadata exclude separators outside the last digit.
    // WO-689@v2: format evidence reaches only keyword Credential validation, not other detector families.
    /// Scan content with regex rules.
    private static func scanWithRegexRules(
        _ content: String,
        config: PastewatchConfig,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges,
        fileFormat: CredentialFileFormat?
    ) {
        for (type, regex) in rules {
            guard config.isTypeEnabled(type) else { continue }

            let nsRange = NSRange(content.startIndex..., in: content)
            let regexMatches = regex.matches(in: content, options: [], range: nsRange)
            // WO-626: advance lexical context once per rule, not once over the whole prefix per match.
            var vaultContext = VaultCodeContext(start: content.startIndex)

            for match in regexMatches {
                // WO-651@v2: only keyword Credentials use literal-aware value extraction.
                guard let rawRange = Range(match.range, in: content) else { continue }
                // WO-683@v1: range normalization precedes validation, overlap tracking and value extraction.
                let phoneRange = type == .phone ? phoneMatchRange(rawRange, in: content) : rawRange
                let range = type == .credential
                    ? credentialMatchRange(rawRange, in: content,
                                           literalQuote: vaultContext.quote(at: rawRange.lowerBound, in: content))
                    : phoneRange
                guard !matchedRanges.overlaps(range, in: content) else { continue }

                let value = String(content[range])
                guard !shouldExclude(value) else { continue }
                // WO-652@v2: structured key-aware values do not pass through declaration discrimination.
                guard isValidMatch(value, type: type, config: config,
                                   following: content[range.upperBound...],
                                   preceding: content[..<range.lowerBound], fileFormat: fileFormat) else { continue }

                // WO-626: only unquoted legacy identifier expressions are excluded; modern tokens stay intrinsic.
                if type == .vaultToken,
                   isLegacyVaultCodeReference(value, after: range.upperBound, in: content),
                   vaultContext.isCode(at: range.lowerBound, in: content) {
                    continue
                }

                // WO-639: allowlists and baselines keep the whole match; only mutation consumes the password span.
                let passwordRange = type == .dbConnectionString
                    ? dsnPasswordEvidenceRange(in: content, connectionRange: range, config: config) : nil
                let sources: Set<MutationAuthorizationSource> = passwordRange == nil
                    ? mutationAuthorizationSources(for: type, value: value) : [.intrinsicFormat]
                matches.append(DetectedMatch(
                    type: type,
                    value: value,
                    range: range,
                    line: 1,
                    mutationAuthorizationSources: sources,
                    mutationSubrange: passwordRange
                ))
                matchedRanges.insert(range, in: content)
            }
        }
    }

    // WO-639: the operator-pinned vocabulary is closed; new exclusions require an explicit policy change.
    static let DSNPlaceholderPasswords: Set<String> = [
        "password", "passwd", "pass", "pwd", "secret", "changeme", "change_me", "example", "sample", "test",
        "dummy", "placeholder", "redacted", "your_password", "yourpassword", "mypassword", "my_password"
    ]

    // WO-639: the documentation contract and detector share the same whole-password template families.
    static let DSNPlaceholderTemplates = [
        #"<[\s\S]*>"#, #"\$\{[\s\S]*\}"#, #"\{\{[\s\S]*\}\}"#, #"%\([\s\S]*\)s"#,
        #"%[A-Za-z0-9_]+%"#, #"\$[A-Za-z_][A-Za-z0-9_]*"#
    ]

    // WO-639: retain original indices while comparing a once-decoded userinfo password.
    private static func dsnPasswordEvidenceRange(
        in content: String, connectionRange: Range<String.Index>, config: PastewatchConfig
    ) -> Range<String.Index>? {
        guard let passwordRange = dsnUserinfoPasswordRange(in: content, connectionRange: connectionRange) else { return nil }
        let rawPassword = String(content[passwordRange])
        let password = rawPassword.removingPercentEncoding ?? rawPassword
        guard !isTestCredential(password), !isDSNPlaceholderPassword(password, config: config) else { return nil }
        return passwordRange
    }

    // WO-642@v2: standard authority parsing precedes extended raw-password extraction.
    static func dsnUserinfoPasswordRange(
        in content: String, connectionRange: Range<String.Index>
    ) -> Range<String.Index>? {
        let connection = content[connectionRange]
        guard let scheme = connection.range(of: "://") else { return nil }
        // WO-642@v2: preserve the standard userinfo boundary when one is already present.
        let remainder = connection[scheme.upperBound...]
        let authority = remainder.prefix { !"/?#".contains($0) }
        let hostPattern = #"(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?"#
        var at = authority.lastIndex(of: "@")
        if at == nil {
            // WO-642@v2: valid host ports intentionally leave digit-prefixed raw passwords advisory.
            // A numeric prefix before a reserved delimiter cannot be distinguished from a port.
            guard authority.range(of: "^" + hostPattern + "$", options: .regularExpression) == nil else { return nil }
            at = remainder.indices.reversed().first { index in
                guard remainder[index] == "@" else { return false }
                let suffix = remainder[content.index(after: index)...]
                return suffix.range(of: "^" + hostPattern + "(?=[/?#]|$)", options: .regularExpression) != nil
            }
        }
        guard let at,
              let colon = remainder[..<at].firstIndex(of: ":") else { return nil }
        let start = content.index(after: colon)
        guard start < at else { return nil }
        return start..<at
    }

    // WO-639: apply exactly the pinned word, mask, whole-template and existing-marker exclusions.
    private static func isDSNPlaceholderPassword(_ password: String, config: PastewatchConfig) -> Bool {
        let value = password.lowercased()
        if DSNPlaceholderPasswords.contains(value) { return true }
        if value.count >= 3, let first = value.first, "x*.#".contains(first), value.allSatisfy({ $0 == first }) {
            return true
        }
        let patterns = DSNPlaceholderTemplates + [#"__PW_[A-Z0-9_]+__"#]
            + (config.placeholderPrefix.map { [Obfuscator.customPlaceholderPattern(prefix: $0)] } ?? [])
        let whole = password.startIndex..<password.endIndex
        return patterns.contains { pattern in
            password.range(of: pattern, options: [.regularExpression, .caseInsensitive]) == whole
        }
    }

    // WO-684@v1: unquoted receiver-field assignments are code without changing the legacy token grammar.
    // WO-626: local call/nil-comparison syntax distinguishes receivers without changing token grammar.
    private static func isLegacyVaultCodeReference(
        _ value: String, after end: String.Index, in content: String
    ) -> Bool {
        let parts = value.split(separator: ".", maxSplits: 1)
        guard parts.count == 2, ["s", "b", "r"].contains(parts[0]),
              parts[1].first?.isLetter == true else { return false }
        let tail = content[end...].drop { $0.isWhitespace && !$0.isNewline }
        if tail.hasPrefix("(") { return true }
        // WO-720@v3: argument delimiters distinguish unquoted method values from standalone legacy secrets.
        if tail.hasPrefix(")") || tail.hasPrefix(",") { return true }
        // WO-684@v1: a single assignment operator identifies a receiver field; comparisons keep their existing checks.
        if tail.hasPrefix("="), !tail.hasPrefix("==") { return true }
        guard tail.hasPrefix("==") || tail.hasPrefix("!=") else { return false }
        let rhs = tail.dropFirst(2).drop { $0.isWhitespace && !$0.isNewline }
        guard rhs.hasPrefix("nil") else { return false }
        let next = rhs.dropFirst(3).first
        return next.map { !$0.isLetter && !$0.isNumber && $0 != "_" } ?? true
    }

    // WO-668@v1: a retained constructor literal must remain inside the matched range, including spaced calls.
    // WO-648@v2: retain a whole angle placeholder even when its text contains spaces.
    // WO-651@v2: a keyword match ends at value syntax, not the rest of its source literal.
    private static func credentialMatchRange(
        _ range: Range<String.Index>, in content: String, literalQuote: Character?
    ) -> Range<String.Index> {
        guard let separator = content[range].range(of: #"(?::=|[=:])\s*"#, options: .regularExpression),
              separator.upperBound < range.upperBound else { return range }
        // WO-668@v1: extend only validated non-reference literals, never arbitrary following expressions.
        if let literal = credentialCallLiteral(in: content[separator.upperBound...]),
           !isCredentialArgumentReference(literal.value), isValidCredentialValue(literal.value) {
            return range.lowerBound..<max(range.upperBound, literal.upperBound)
        }
        var index = separator.upperBound
        let first = content[index]
        let valueQuote: Character? = first == "\"" || first == "'" ? first : nil
        if valueQuote != nil { index = content.index(after: index) }
        // WO-648@v2: extending a placeholder candidate must also retain any contiguous real-value suffix.
        let placeholderEnd = credentialAngleValueEnd(at: index, in: content, valueQuote: valueQuote,
                                                     literalQuote: literalQuote)
        let upperBound = max(range.upperBound, placeholderEnd ?? range.upperBound)
        while index < upperBound {
            let character = content[index]
            if character == "\\" { break }
            if character == valueQuote {
                // Keep the matched pair as syntax; the shared validator strips it before applying the floor.
                index = content.index(after: index)
                break
            }
            if valueQuote == nil,
               character == literalQuote || (literalQuote != nil && ");,".contains(character)) { break }
            index = content.index(after: index)
        }
        return range.lowerBound..<index
    }

    // WO-648@v2: bracketed prose is one candidate, bounded by its own source line and literal delimiters.
    private static func credentialAngleValueEnd(
        at start: String.Index, in content: String, valueQuote: Character?, literalQuote: Character?
    ) -> String.Index? {
        guard start < content.endIndex, content[start] == "<" else { return nil }
        let quote = valueQuote ?? literalQuote
        let tail = content[start...].prefix { !$0.isNewline && $0 != "\\" && $0 != quote }
        guard let close = tail.firstIndex(of: ">") else { return nil }
        if valueQuote != nil { return tail.endIndex }
        var end = content.index(after: close)
        while end < tail.endIndex, !content[end].isWhitespace { end = content.index(after: end) }
        return end
    }

    // WO-626: keep lexical state constant-size while visiting candidate ranges in source order.
    private enum VaultCodeState {
        case code, quoted(Character), escaped(Character), lineComment, blockComment
    }

    // WO-626: quoted and commented data retains detection even when its contents look callable.
    private struct VaultCodeContext {
        // WO-626: never rescan earlier source for a later regex match.
        private var index: String.Index
        // WO-626: an incomplete string/comment conservatively preserves token detection.
        private var state = VaultCodeState.code

        // WO-626: every regex pass starts from the same unclassified text boundary.
        init(start: String.Index) {
            index = start
        }

        // WO-626: inspect syntax at the match, not the filename or the file's overall appearance.
        mutating func isCode(at boundary: String.Index, in content: String) -> Bool {
            while index < boundary {
                let character = content[index]
                index = content.index(after: index)
                switch state {
                case .code:
                    if character == "\"" || character == "'" || character == "`" {
                        state = .quoted(character)
                    } else if character == "/", index < boundary {
                        if content[index] == "/" {
                            state = .lineComment
                            index = content.index(after: index)
                        } else if content[index] == "*" {
                            state = .blockComment
                            index = content.index(after: index)
                        }
                    }
                case .quoted(let delimiter):
                    if character == delimiter {
                        state = .code
                    } else if character == "\\", delimiter != "`" {
                        state = .escaped(delimiter)
                    }
                case .escaped(let delimiter):
                    state = .quoted(delimiter)
                case .lineComment:
                    if character.isNewline { state = .code }
                case .blockComment:
                    if character == "*", index < boundary, content[index] == "/" {
                        state = .code
                        index = content.index(after: index)
                    }
                }
            }
            if case .code = state { return true }
            return false
        }

        // WO-651@v2: reuse the incremental lexer rather than classifying entire files as source code.
        mutating func quote(at boundary: String.Index, in content: String) -> Character? {
            _ = isCode(at: boundary, in: content)
            switch state {
            case .quoted(let delimiter), .escaped(let delimiter): return delimiter
            default: return nil
            }
        }
    }

    /// Scan content for high-entropy strings.
    private static func scanEntropyBased(
        _ content: String,
        config: PastewatchConfig,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges
    ) {
        guard config.isTypeEnabled(.highEntropyString) else { return }

        let tokens = tokenizeForEntropy(content)
        for (token, range) in tokens {
            guard token.count >= minimumEntropyLength else { continue }
            guard !matchedRanges.overlaps(range, in: content) else { continue }
            guard hasCharacterMix(token) else { continue }
            guard !isLikelyGitSHA(token) else { continue }
            guard shannonEntropy(token) >= entropyThreshold else { continue }

            matches.append(DetectedMatch(type: .highEntropyString, value: token, range: range, line: 1))
            matchedRanges.insert(range, in: content)
        }
    }

    // WO-141@v3: standalone checkout IDs join the shared intrinsic provider scan.
    /// WO-537: exact provider grammars are intrinsic evidence, not broad generic detection.
    private static func scanSourcedGenericProviderTokens(
        _ content: String,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges
    ) {
        let regexes = [
            githubClassicTokenRegex,
            stripeAPIKeyRegex,
            stripeWebhookSecretRegex,
            // WO-141@v3: scan checkout IDs even when ambiguous generic detection is disabled.
            stripeCheckoutSessionRegex,
        ].compactMap { $0 }
        let nsRange = NSRange(content.startIndex..., in: content)
        for regex in regexes {
            for match in regex.matches(in: content, options: [], range: nsRange) {
                guard let range = Range(match.range, in: content),
                      !matchedRanges.overlaps(range, in: content) else {
                    continue
                }
                let value = String(content[range])
                guard !shouldExclude(value) else { continue }
                matches.append(DetectedMatch(
                    type: .genericApiKey,
                    value: value,
                    range: range,
                    line: 1,
                    mutationAuthorizationSources: [.intrinsicFormat]
                ))
                matchedRanges.insert(range, in: content)
            }
        }
    }

    /// WO-529@v3: Filter ambiguous class matches based on obfuscate config.
    private static func filterAmbiguousMatches(_ matches: [DetectedMatch], config: PastewatchConfig) -> [DetectedMatch] {
        matches.compactMap { match in
            guard match.type.isAmbiguousClass else { return match }
            if match.type == .email || match.type == .hostname {
                guard let identifier = config.obfuscateRuleIdentifier(
                    for: match.value,
                    type: match.type
                ) else {
                    return nil
                }
                return match.authorizingConfiguredObfuscate(ruleIdentifier: identifier)
            }
            return match
        }
    }

    /// WO-539: emit action evidence plus silent unconfigured observations without
    /// feeding those observations into mutation or advisory decisions.
    static func obfuscationCoverageEvents(
        in content: String,
        config: PastewatchConfig,
        mutatedMatches: [DetectedMatch],
        advisoryMatches: [DetectedMatch] = [],
        source: ObfuscationCoverageSource
    ) -> [ObfuscationCoverageEvent] {
        let mutations = mutatedMatches.map { match in
            let configured = match.mutationAuthorizationSources.contains(.configuredObfuscate)
            return ObfuscationCoverageEvent(
                tier: configured ? .configured : .intrinsic,
                type: match.type.rawValue,
                ruleIdentifier: configured ? match.obfuscateRuleIdentifier : nil,
                source: source,
                domainBucket: coverageDomainBucket(for: match.value, type: match.type)
            )
        }
        let advisories = advisoryMatches.map { match in
            ObfuscationCoverageEvent(
                tier: .advisory,
                type: match.type.rawValue,
                source: source,
                domainBucket: coverageDomainBucket(for: match.value, type: match.type)
            )
        }
        return mutations + advisories + unconfiguredObfuscationEvents(
            in: content,
            config: config,
            source: source
        )
    }

    private static func unconfiguredObfuscationEvents(
        in content: String,
        config: PastewatchConfig,
        source: ObfuscationCoverageSource
    ) -> [ObfuscationCoverageEvent] {
        let nsRange = NSRange(content.startIndex..., in: content)
        var seen: Set<String> = []
        var events: [ObfuscationCoverageEvent] = []
        for (type, regex) in rules where type == .email || type == .hostname {
            for match in regex.matches(in: content, options: [], range: nsRange) {
                guard let range = Range(match.range, in: content) else { continue }
                let value = String(content[range])
                guard !shouldExclude(value),
                      isValidMatch(value, type: type, config: config),
                      config.obfuscateRuleIdentifier(for: value, type: type) == nil else {
                    continue
                }
                let key = "\(type.rawValue):\(value.lowercased())"
                guard seen.insert(key).inserted else { continue }
                events.append(ObfuscationCoverageEvent(
                    tier: .observed,
                    type: type.rawValue,
                    source: source,
                    domainBucket: coverageDomainBucket(for: value, type: type)
                ))
            }
        }
        return events
    }

    private static func coverageDomainBucket(
        for value: String,
        type: SensitiveDataType
    ) -> String? {
        switch type {
        case .email:
            guard let separator = value.lastIndex(of: "@") else { return nil }
            return "@" + value[value.index(after: separator)...].lowercased()
        case .hostname:
            let labels = value.lowercased().split(separator: ".")
            guard labels.count >= 2 else { return nil }
            return "." + labels.suffix(2).joined(separator: ".")
        default:
            return nil
        }
    }

    // WO-141@v3: checkout IDs retain provider evidence when a broader scan produced the match.
    // WO-487/WO-488: genericApiKey provider evidence is attached to exact grammars;
    // dedicated intrinsic types are authorized centrally by DetectedMatch.init.
    private static func mutationAuthorizationSources(
        for type: SensitiveDataType,
        value: String
    ) -> Set<MutationAuthorizationSource> {
        guard type == .genericApiKey else { return [] }
        let range = NSRange(value.startIndex..., in: value)
        let sourcedRegexes = [
            githubClassicTokenRegex,
            stripeAPIKeyRegex,
            stripeWebhookSecretRegex,
            // WO-141@v3: the authorization grammar mirrors standalone provider scanning.
            stripeCheckoutSessionRegex,
        ].compactMap { $0 }
        let isSourcedProviderToken = sourcedRegexes.contains { regex in
            regex.firstMatch(in: value, options: [], range: range)?.range == range
        }
        return isSourcedProviderToken ? [.intrinsicFormat] : []
    }

    // WO-478: valid blocks authorize complete containment; malformed recognized
    // blocks reserve their bounded region as advisory-only evidence.
    private static func scanCompletePrivateKeyBlocks(
        _ content: String,
        config: PastewatchConfig,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges
    ) {
        let labelPattern = "RSA PRIVATE KEY|DSA PRIVATE KEY|EC PRIVATE KEY|OPENSSH PRIVATE KEY|PRIVATE KEY"
        guard config.isTypeEnabled(.sshPrivateKey),
              let beginRegex = try? NSRegularExpression(pattern: "-----BEGIN (\(labelPattern))-----"),
              let endRegex = try? NSRegularExpression(pattern: "-----END (\(labelPattern))-----") else { return }

        let fullRange = NSRange(content.startIndex..., in: content)
        let beginCandidates = beginRegex.matches(in: content, range: fullRange)
        let endCandidates = endRegex.matches(in: content, range: fullRange)
        var malformedSuppressionEnd: String.Index?
        var endCandidateIndex = 0
        for (candidateIndex, candidate) in beginCandidates.enumerated() {
            guard let beginRange = Range(candidate.range, in: content),
                  let labelRange = Range(candidate.range(at: 1), in: content) else { continue }
            let searchLimit = content.index(
                beginRange.lowerBound,
                offsetBy: maximumPrivateKeyBlockCharacters,
                limitedBy: content.endIndex
            ) ?? content.endIndex
            let nextBeginRange = candidateIndex + 1 < beginCandidates.count
                ? Range(beginCandidates[candidateIndex + 1].range, in: content)
                : nil
            while endCandidateIndex < endCandidates.count,
                  endCandidates[endCandidateIndex].range.location <= candidate.range.location {
                endCandidateIndex += 1
            }
            let firstEndCandidate = endCandidateIndex < endCandidates.count
                ? endCandidates[endCandidateIndex]
                : nil
            let firstEndRange = firstEndCandidate.flatMap { Range($0.range, in: content) }
            let firstEndLabel = firstEndCandidate.flatMap { Range($0.range(at: 1), in: content) }
                .map { String(content[$0]) }
            let isSuppressed = malformedSuppressionEnd.map { beginRange.lowerBound < $0 } ?? false
            if isSuppressed { continue }
            let hasNestedBegin = nextBeginRange.map { nextBegin in
                firstEndRange.map { nextBegin.lowerBound < $0.lowerBound } ?? true
            } ?? false
            let isCorrectEnd = firstEndLabel == String(content[labelRange])
            let isWithinBound = firstEndRange.map { $0.upperBound <= searchLimit } ?? false

            guard !hasNestedBegin, isCorrectEnd, isWithinBound,
                  let endRange = firstEndRange else {
                let malformedEnd = firstEndRange?.upperBound ?? searchLimit
                let malformedRange = beginRange.lowerBound..<max(beginRange.upperBound, malformedEnd)
                malformedSuppressionEnd = max(malformedSuppressionEnd ?? beginRange.upperBound, malformedEnd)
                matches.removeAll { $0.range.overlaps(malformedRange) }
                matchedRanges.remove(malformedRange, in: content)
                matches.append(DetectedMatch(
                    type: .sshPrivateKey,
                    value: String(content[beginRange]),
                    range: malformedRange,
                    line: 1,
                    advisory: .malformedPrivateKey
                ))
                matchedRanges.insert(malformedRange, in: content)
                continue
            }

            let blockRange = beginRange.lowerBound..<endRange.upperBound
            guard !matchedRanges.overlaps(blockRange, in: content) else { continue }

            let value = String(content[blockRange])
            matches.append(DetectedMatch(
                type: .sshPrivateKey,
                value: value,
                range: blockRange,
                line: 1
            ))
            matchedRanges.insert(blockRange, in: content)
        }
    }

    // WO-479: JSON structure proves context; only private_key and private_key_id
    // values become mutation-authorized matches. The service-account marker remains.
    private static func scanGCPServiceAccountSecrets(
        _ content: String,
        config: PastewatchConfig,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges
    ) {
        guard config.isTypeEnabled(.gcpServiceAccount),
              (try? JSONSerialization.jsonObject(with: Data(content.utf8))) != nil else { return }
        var parser = JSONSourceRangeParser(content: content)
        guard let root = parser.parseDocument() else { return }
        var authorizedRanges: [Range<String.Index>] = []
        collectGCPServiceAccountRanges(root, into: &authorizedRanges)

        for valueRange in authorizedRanges where !matchedRanges.overlaps(valueRange, in: content) {
            let encoded = String(content[valueRange])
            matches.append(DetectedMatch(
                type: .gcpServiceAccount,
                value: encoded,
                range: valueRange,
                line: 1
            ))
            matchedRanges.insert(valueRange, in: content)
        }
    }

    // WO-479: collect source ranges from the same object that carries the direct
    // service-account marker; equal decoded values elsewhere grant no authority.
    private static func collectGCPServiceAccountRanges(
        _ value: JSONSourceValue,
        into result: inout [Range<String.Index>]
    ) {
        switch value {
        case .object(let members):
            let directType = members.last { $0.key == "type" }?.value.stringValue
            if directType?.decoded == "service_account" {
                for member in members where member.key == "private_key" || member.key == "private_key_id" {
                    if let secret = member.value.stringValue, !secret.decoded.isEmpty {
                        result.append(secret.contentRange)
                    }
                }
            }
            for member in members {
                collectGCPServiceAccountRanges(member.value, into: &result)
            }
        case .array(let values):
            for child in values {
                collectGCPServiceAccountRanges(child, into: &result)
            }
        case .string, .scalar:
            break
        }
    }

    private struct JSONSourceString {
        let decoded: String
        let contentRange: Range<String.Index>
    }

    private struct JSONSourceMember {
        let key: String
        let value: JSONSourceValue
    }

    private indirect enum JSONSourceValue {
        case object([JSONSourceMember])
        case array([JSONSourceValue])
        case string(JSONSourceString)
        case scalar

        var stringValue: JSONSourceString? {
            guard case .string(let value) = self else { return nil }
            return value
        }
    }

    // WO-479: JSONSerialization proves validity; this deterministic companion
    // parser retains exact raw string ranges needed for context-bound mutation.
    private struct JSONSourceRangeParser {
        let content: String
        var index: String.Index

        init(content: String) {
            self.content = content
            self.index = content.startIndex
        }

        mutating func parseDocument() -> JSONSourceValue? {
            skipWhitespace()
            guard let value = parseValue() else { return nil }
            skipWhitespace()
            return index == content.endIndex ? value : nil
        }

        private mutating func parseValue() -> JSONSourceValue? {
            skipWhitespace()
            guard index < content.endIndex else { return nil }
            switch content[index] {
            case "{": return parseObject()
            case "[": return parseArray()
            case "\"": return parseString().map(JSONSourceValue.string)
            default: return parseScalar()
            }
        }

        private mutating func parseObject() -> JSONSourceValue? {
            advance()
            skipWhitespace()
            var members: [JSONSourceMember] = []
            if consume("}") { return .object(members) }

            while true {
                guard let key = parseString() else { return nil }
                skipWhitespace()
                guard consume(":") else { return nil }
                guard let value = parseValue() else { return nil }
                members.append(JSONSourceMember(key: key.decoded, value: value))
                skipWhitespace()
                if consume("}") { return .object(members) }
                guard consume(",") else { return nil }
                skipWhitespace()
            }
        }

        private mutating func parseArray() -> JSONSourceValue? {
            advance()
            skipWhitespace()
            var values: [JSONSourceValue] = []
            if consume("]") { return .array(values) }

            while true {
                guard let value = parseValue() else { return nil }
                values.append(value)
                skipWhitespace()
                if consume("]") { return .array(values) }
                guard consume(",") else { return nil }
                skipWhitespace()
            }
        }

        private mutating func parseString() -> JSONSourceString? {
            guard consume("\"") else { return nil }
            let contentStart = index
            while index < content.endIndex {
                let character = content[index]
                if character == "\"" {
                    let range = contentStart..<index
                    advance()
                    guard let decoded = decodeJSONStringContent(String(content[range])) else { return nil }
                    return JSONSourceString(decoded: decoded, contentRange: range)
                }
                if character == "\\" {
                    advance()
                    guard index < content.endIndex else { return nil }
                }
                advance()
            }
            return nil
        }

        private mutating func parseScalar() -> JSONSourceValue? {
            let start = index
            while index < content.endIndex,
                  ![",", "]", "}", " ", "\t", "\r", "\n"].contains(content[index]) {
                advance()
            }
            return start == index ? nil : .scalar
        }

        private mutating func skipWhitespace() {
            while index < content.endIndex, [" ", "\t", "\r", "\n"].contains(content[index]) {
                advance()
            }
        }

        private mutating func consume(_ expected: Character) -> Bool {
            guard index < content.endIndex, content[index] == expected else { return false }
            advance()
            return true
        }

        private mutating func advance() {
            index = content.index(after: index)
        }
    }

    private static func decodeJSONStringContent(_ encoded: String) -> String? {
        let wrapped = "\"\(encoded)\""
        return (try? JSONSerialization.jsonObject(
            with: Data(wrapped.utf8),
            options: [.fragmentsAllowed]
        )) as? String
    }

    /// WO-124: scan file IO using built-ins plus shared/generated pattern artifacts.
    public static func scanFileIO(_ content: String, config: PastewatchConfig) -> [DetectedMatch] {
        scanFileIOResult(content, config: config).matches
    }

    /// WO-595@v2: reject oversized files before callers allocate and decode their contents.
    public static func validateFileSize(
        atPath path: String,
        limits: ScanInputLimits = .current()
    ) throws {
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        guard let size = (attributes[.size] as? NSNumber)?.intValue else { return }
        guard size <= limits.maximumFileBytes else {
            throw ScanInputLimitError.fileBytes(
                actual: size,
                maximum: limits.maximumFileBytes
            )
        }
    }

    /// WO-595@v2: cap bytes during reads so metadata races cannot bypass the file limit.
    public static func readBoundedInputData(
        from handle: FileHandle,
        limits: ScanInputLimits = .current()
    ) throws -> Data {
        let probeLimit = limits.maximumFileBytes == Int.max
            ? Int.max
            : limits.maximumFileBytes + 1
        var data = Data()
        data.reserveCapacity(min(limits.maximumFileBytes, inputReadChunkBytes))

        while data.count < probeLimit {
            let readCount = min(inputReadChunkBytes, probeLimit - data.count)
            guard let chunk = try handle.read(upToCount: readCount),
                  !chunk.isEmpty else {
                break
            }
            data.append(chunk)
        }

        guard data.count <= limits.maximumFileBytes else {
            throw ScanInputLimitError.fileBytes(
                actual: data.count,
                maximum: limits.maximumFileBytes
            )
        }
        return data
    }

    /// WO-595@v2: file reads combine an early metadata refusal with a bounded stream.
    public static func readBoundedFileData(
        atPath path: String,
        limits: ScanInputLimits = .current()
    ) throws -> Data {
        try validateFileSize(atPath: path, limits: limits)
        let handle = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? handle.close() }
        return try readBoundedInputData(from: handle, limits: limits)
    }

    /// WO-595@v2: bound decoded input and individual lines before detector regexes run.
    public static func validateFileInput(
        _ content: String,
        limits: ScanInputLimits = .current()
    ) throws {
        let byteCount = content.utf8.count
        guard byteCount <= limits.maximumFileBytes else {
            throw ScanInputLimitError.fileBytes(
                actual: byteCount,
                maximum: limits.maximumFileBytes
            )
        }

        var line = 1
        var lineBytes = 0
        var previousWasCarriageReturn = false
        for byte in content.utf8 {
            if byte == 0x0A {
                if previousWasCarriageReturn {
                    previousWasCarriageReturn = false
                    continue
                }
                line += 1
                lineBytes = 0
                continue
            }
            if byte == 0x0D {
                line += 1
                lineBytes = 0
                previousWasCarriageReturn = true
                continue
            }
            previousWasCarriageReturn = false
            lineBytes += 1
            guard lineBytes <= limits.maximumLineBytes else {
                throw ScanInputLimitError.lineBytes(
                    line: line,
                    actual: lineBytes,
                    maximum: limits.maximumLineBytes
                )
            }
        }
    }

    // WO-689@v2: carry optional file evidence through both built-in and custom-rule scan paths.
    /// WO-126: scan file IO while preserving configured shared-pattern load diagnostics.
    public static func scanFileIOResult(
        _ content: String,
        config: PastewatchConfig,
        customRules: [CustomRule] = [],
        fileFormat: CredentialFileFormat? = nil
    ) -> FileIOScanResult {
        let sharedRuleSet = SharedSecretPatternSource.fileIORuleSet(for: config)
        let fileIORules = sharedRuleSet.rules + customRules
        guard !fileIORules.isEmpty else {
            return FileIOScanResult(
                matches: scan(content, config: config, fileFormat: fileFormat),
                sharedPatternErrors: sharedRuleSet.errors
            )
        }
        return FileIOScanResult(
            matches: scan(content, config: config, customRules: fileIORules, fileFormat: fileFormat),
            sharedPatternErrors: sharedRuleSet.errors
        )
    }

    /// WO-126: file IO scan output with fail-closed diagnostics for callers that return content.
    public struct FileIOScanResult {
        public let matches: [DetectedMatch]
        public let sharedPatternErrors: [SharedSecretPatternLoadError]

        public var hasSharedPatternErrors: Bool {
            !sharedPatternErrors.isEmpty
        }
    }

    // WO-689@v2: callers without file evidence keep their current behaviour through the nil default.
    /// WO-126: fail closed on configured shared pattern load errors.
    public static func scanFileIOOrThrow(
        _ content: String,
        config: PastewatchConfig,
        customRules: [CustomRule] = [],
        limits: ScanInputLimits = .current(),
        fileFormat: CredentialFileFormat? = nil
    ) throws -> [DetectedMatch] {
        try validateFileInput(content, limits: limits)
        let result = scanFileIOResult(content, config: config, customRules: customRules, fileFormat: fileFormat)
        guard !result.hasSharedPatternErrors else {
            throw sharedPatternLoadError(from: result.sharedPatternErrors)
        }
        return result.matches
    }

    /// WO-128: let scanner surfaces fail before returning partial shared-pattern coverage.
    public static func ensureSharedPatternsLoaded(config: PastewatchConfig) throws {
        let errors = SharedSecretPatternSource.fileIORuleSet(for: config).errors
        guard errors.isEmpty else {
            throw sharedPatternLoadError(from: errors)
        }
    }

    private static func sharedPatternLoadError(from errors: [SharedSecretPatternLoadError]) -> SharedSecretPatternLoadError {
        SharedSecretPatternLoadError(
            path: "sharedPatternFiles",
            message: errors.map(\.localizedDescription).joined(separator: "; ")
        )
    }

    // WO-478: malformed container evidence overrides overlapping mutation rules.
    // WO-689@v2: explicit custom rules do not erase the file context of built-in keyword findings.
    /// Scan with allowlist filtering and custom rules.
    public static func scan(
        _ content: String,
        config: PastewatchConfig,
        allowlist: Allowlist = Allowlist(),
        customRules: [CustomRule] = [],
        knownSecretValues: Set<String> = [],
        fileFormat: CredentialFileFormat? = nil
    ) -> [DetectedMatch] {
        var matches: [DetectedMatch] = []
        var matchedRanges = ClaimedRanges()

        // WO-538: exact evidence is independent of detector enablement and claims
        // its complete literal range before broader pattern families run.
        scanExactKnownSecrets(
            content,
            knownSecretValues: knownSecretValues,
            matches: &matches,
            matchedRanges: &matchedRanges
        )

        // WO-404: custom rules are explicit operator approval, so they promote
        // overlapping uncertain built-ins into mutation-safe matches.
        for rule in customRules {
            let nsRange = NSRange(content.startIndex..., in: content)
            let regexMatches = rule.regex.matches(in: content, options: [], range: nsRange)

            for match in regexMatches {
                guard let range = Range(match.range, in: content) else { continue }

                if let index = matches.firstIndex(where: { $0.range == range }) {
                    let value = String(content[range])
                    let customMatch = DetectedMatch(
                        type: rule.type,
                        value: value,
                        range: range,
                        line: 1,
                        customRuleName: rule.name,
                        customSeverity: rule.severity
                    )
                    matches[index] = customMatch.addingMutationAuthorizationSources(
                        matches[index].mutationAuthorizationSources
                    )
                    continue
                }
                if matchedRanges.overlaps(range, in: content) { continue }

                let value = String(content[range])
                matches.append(DetectedMatch(
                    type: rule.type,
                    value: value,
                    range: range,
                    line: 1,
                    customRuleName: rule.name,
                    customSeverity: rule.severity
                ))
                matchedRanges.insert(range, in: content)
            }
        }

        for match in scan(content, config: config, fileFormat: fileFormat) {
            // WO-478: malformed private-key evidence overrides overlapping custom
            // matches so malformed input cannot be reported as successful mutation.
            if match.advisory != nil {
                matches.removeAll { $0.range.overlaps(match.range) }
                matchedRanges.remove(match.range, in: content)
            } else if let index = matches.firstIndex(where: { $0.range == match.range }) {
                // WO-454: an exact built-in/custom overlap retains evidence from both
                // detectors instead of allowing deduplication to weaken authorization.
                matches[index] = matches[index].addingMutationAuthorizationSources(
                    match.mutationAuthorizationSources
                )
                continue
            } else if matchedRanges.overlaps(match.range, in: content) {
                continue
            }
            matches.append(match)
            matchedRanges.insert(match.range, in: content)
        }

        // Apply allowlist filtering
        if !allowlist.values.isEmpty || !allowlist.patterns.isEmpty {
            matches = allowlist.filter(matches)
        }

        return assigningLineNumbers(matches, in: content)
    }

    /// WO-538: longest-first matching protects complete known values when entries overlap.
    private static func scanExactKnownSecrets(
        _ content: String,
        knownSecretValues: Set<String>,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges
    ) {
        let orderedValues = knownSecretValues
            .filter { !$0.isEmpty }
            .sorted { lhs, rhs in
                if lhs.count == rhs.count { return lhs < rhs }
                return lhs.count > rhs.count
            }
        for value in orderedValues {
            var searchStart = content.startIndex
            while searchStart < content.endIndex,
                  let range = content.range(
                    of: value,
                    range: searchStart..<content.endIndex
                  ) {
                if !matchedRanges.overlaps(range, in: content) {
                    matches.append(DetectedMatch(
                        type: .credential,
                        value: value,
                        range: range,
                        line: 1,
                        mutationAuthorizationSources: [.exactKnownSecret]
                    ))
                    matchedRanges.insert(range, in: content)
                }
                searchStart = range.upperBound
            }
        }
    }

    /// Check if a value should be excluded from detection.
    private static func shouldExclude(_ value: String) -> Bool {
        for pattern in exclusionPatterns {
            let nsRange = NSRange(value.startIndex..., in: value)
            if pattern.firstMatch(in: value, options: [], range: nsRange) != nil {
                return true
            }
        }
        return false
    }

    // WO-661@v2: Phone validation also receives context to distinguish slices of UUID identifiers.
    // WO-652@v2: only the raw Credential rule needs the candidate's following declaration syntax.
    // WO-689@v2: other validators ignore the file-format evidence used for keyword references.
    /// Additional validation for specific types.
    private static func isValidMatch(
        _ value: String, type: SensitiveDataType, config: PastewatchConfig,
        following: Substring? = nil, preceding: Substring? = nil, fileFormat: CredentialFileFormat? = nil
    ) -> Bool {
        switch type {
        case .ipAddress:   return isValidIP(value, config: config)
        // WO-661@v2: a candidate is excluded only when a canonical UUID contains its complete range.
        case .phone:       return isValidPhone(value, following: following, preceding: preceding)
        case .creditCard:  return isValidLuhn(value)
        case .email:       return isValidEmail(value)
        case .hostname:    return isValidHostname(value, config: config)
        case .filePath:    return isValidFilePath(value)
        case .uuid:        return isValidUUID(value)
        // WO-652@v2: type references are excluded before the shared value-only validator.
        case .credential:  return isValidCredential(value, following: following, preceding: preceding, fileFormat: fileFormat)
        default:           return true
        }
    }

    // WO-668@v1: quote syntax separates literal credential values from assigned code expressions.
    // WO-651@v2: an escape-terminated source value excludes its unmatched opening quote before validation.
    // WO-652@v2: declarations carry types rather than assigned values, without changing parsed config values.
    // WO-689@v2: unquoted config values at end of line are not evidence of a source reference.
    /// Validate credential key=value matches.
    /// Rejects common English words, documentation labels, and placeholders.
    private static func isValidCredential(
        _ fullMatch: String, following: Substring?, preceding: Substring?, fileFormat: CredentialFileFormat?
    ) -> Bool {
        // Extract just the value part (after = or :)
        guard let separatorRange = fullMatch.range(of: #"(?::=|[=:])\s*"#, options: .regularExpression) else {
            return true
        }
        let key = String(fullMatch[..<separatorRange.lowerBound])
            .trimmingCharacters(in: .whitespaces)
        let separator = String(fullMatch[separatorRange])
        // WO-651@v2: a quote is syntax even when extraction ends before its closing delimiter.
        var value = String(fullMatch[separatorRange.upperBound...])
            .trimmingCharacters(in: .whitespaces)
        // WO-668@v1: retain quoting before normalizing a truncated source literal.
        let isQuoted = value.first == "\"" || value.first == "'" || value.first == "`"
        // WO-668@v1: first-literal shape, not the callee name, distinguishes reference calls from stored values.
        if !isQuoted, let literal = credentialCallLiteral(in: (value + String(following ?? ""))[...]) {
            // WO-695@v1: later punctuation cutsets are not values; first-literal constructor coverage stays intact.
            let isCutset = literal.hasEarlierArgument && !literal.value.contains(where: { $0.isLetter || $0.isNumber })
            return !isCutset && !isCredentialArgumentReference(literal.value) && isValidCredentialValue(literal.value)
        }
        // WO-668@v1: calls need only their opening delimiter; capture may stop before arguments close.
        if !isQuoted && isCredentialCodeExpression(value, separator: separator, following: following) {
            return false
        }
        // WO-652@v2: check before quote normalization so actual quoted literals stay eligible.
        if isCredentialTypeReference(value, separator: separator, following: following, preceding: preceding) {
            return false
        }
        if let first = value.first, first == "\"" || first == "'", value.last != first {
            value = String(value.dropFirst())
        }

        // WO-390@v2: source assignments and schema labels can carry code references,
        // while values with deterministic secret evidence must remain detectable.
        // WO-668@v1: stripping quotes must not turn a real literal into a source reference.
        // WO-689@v2: keep every earlier exclusion and bypass only WO-390 with explicit config and end-of-line evidence.
        let isConfigLineValue = fileFormat == .configuration
            && (following?.prefix { !$0.isNewline }.allSatisfy { $0.isWhitespace } ?? true)
        if !isQuoted && !isConfigLineValue && isLikelyStructFieldReference(key: key, separator: separator, value: value) {
            return false
        }

        // WO-714@v3: raw and parsed keyword candidates share the same workflow placeholder rules.
        return isValidCredentialKeyValue(key: key, value: value)
    }

    // WO-688@v1: colon expressions require same-line source delimiters; assignment discrimination stays unchanged.
    private static func isCredentialCodeExpression(
        _ value: String, separator: String, following: Substring?
    ) -> Bool {
        let separatorText = separator.trimmingCharacters(in: .whitespaces)
        guard ["=", ":=", ":"].contains(separatorText),
              let identifier = value.range(
                of: #"^[A-Za-z_][A-Za-z0-9_]*(?:(?:::|\.)[A-Za-z_][A-Za-z0-9_]*)*"#,
                options: .regularExpression
              ) else { return false }
        let suffix = value[identifier.upperBound...]
        // WO-688@v1: following text retains delimiters and balanced call arguments outside the regex capture.
        if separatorText == ":" {
            return isDelimitedKeyedCredentialExpression(
                String(suffix) + String(following ?? ""), isSelector: value[identifier].contains(".")
            )
        }
        // WO-709@v2: an indexed reference is code only when its balanced expression ends at a statement boundary.
        if isCredentialIndexExpression((String(suffix) + String(following ?? ""))[...]) { return true }
        let tail = suffix.isEmpty ? following ?? "" : suffix
        if tail.drop(while: { $0.isWhitespace && !$0.isNewline }).first == "(" { return true }
        // Namespace paths without a call are references; punctuation is restricted to statement boundaries.
        return value[identifier].contains("::") && suffix.allSatisfy { ",;)]}".contains($0) }
    }

    // WO-709@v2: same-line bracket balancing avoids excluding malformed values or chained trailing expressions.
    private static func isCredentialIndexExpression(_ tail: Substring) -> Bool {
        guard tail.first == "[" else { return false }
        let line = tail.prefix { !$0.isNewline }
        var depth = 0
        for index in line.indices {
            if line[index] == "[" { depth += 1 }
            if line[index] == "]" {
                depth -= 1
                if depth == 0 {
                    let after = line[line.index(after: index)...].drop { $0.isWhitespace }
                    return after.first.map { ";),".contains($0) } ?? true
                }
            }
        }
        return false
    }

    // WO-688@v1: only a balanced same-line call or selector followed by source punctuation justifies exclusion.
    private static func isDelimitedKeyedCredentialExpression(_ tail: String, isSelector: Bool) -> Bool {
        let line = tail.prefix { !$0.isNewline }.drop { $0.isWhitespace }
        guard line.first == "(" else {
            // WO-688@v1: a closing parenthesis also delimits a Swift named-selector argument.
            return isSelector && line.first.map { ",})".contains($0) } == true
        }
        var depth = 0
        for index in line.indices {
            let character = line[index]
            if character == "(" {
                depth += 1
            } else if character == ")" {
                depth -= 1
                if depth == 0 {
                    let after = line[line.index(after: index)...].drop { $0.isWhitespace }
                    return after.first.map { ",})".contains($0) } == true
                }
            } else if "\"'#".contains(character) || line[index...].hasPrefix("//") || line[index...].hasPrefix("/*") {
                return false
            }
        }
        return false
    }

    // WO-668@v1: retain the first quoted argument's value and original source boundary.
    private struct CredentialCallLiteral {
        let value: String
        let upperBound: String.Index
        // WO-695@v1: retain argument position so a literal constructor is never mistaken for a cutset.
        var hasEarlierArgument = false
    }

    // WO-668@v1: recognize calls structurally and inspect their first literal without a callee vocabulary.
    private static func credentialCallLiteral(in expression: Substring) -> CredentialCallLiteral? {
        let pattern = #"^(?:new[ \t]+)?[A-Za-z_][A-Za-z0-9_]*(?:(?:::|\.)[A-Za-z_][A-Za-z0-9_]*)*[ \t\r\n]*\("#
        guard let call = expression.range(of: pattern, options: .regularExpression) else { return nil }
        var depth = 1
        var index = call.upperBound
        while index < expression.endIndex {
            let character = expression[index]
            if character == "\"" || character == "'" {
                // WO-695@v1: only a preceding argument separator permits the punctuation-cutset exclusion.
                var literal = credentialArgumentLiteral(in: expression, quoteAt: index)
                literal?.hasEarlierArgument = expression[call.upperBound..<index].contains(",")
                return literal
            }
            if character == "(" { depth += 1 }
            if character == ")" { depth -= 1 }
            if depth == 0 { return nil }
            index = expression.index(after: index)
        }
        return nil
    }

    // WO-668@v1: escaped delimiters do not terminate the first argument or extend it across a source line.
    private static func credentialArgumentLiteral(in expression: Substring, quoteAt start: String.Index) -> CredentialCallLiteral? {
        let quote = expression[start]
        let lower = expression.index(after: start)
        var index = lower
        var escaped = false
        while index < expression.endIndex {
            let character = expression[index]
            if character.isNewline { return nil }
            if escaped { escaped = false } else if character == "\\" { escaped = true } else if character == quote {
                return CredentialCallLiteral(value: String(expression[lower..<index]), upperBound: expression.index(after: index))
            }
            index = expression.index(after: index)
        }
        return nil
    }

    // WO-668@v1: path-shaped and all-caps literals are accepted false negatives under the pinned reference rule.
    private static func isCredentialArgumentReference(_ value: String) -> Bool {
        if ["/", "./", "../", "~/"].contains(where: value.hasPrefix) { return true }
        if value.range(of: #"^[A-Za-z]:[\\/]"#, options: .regularExpression) != nil { return true }
        if value.contains("/") || value.contains("\\"),
           value.range(of: #"\.[A-Za-z0-9]{1,5}$"#, options: .regularExpression) != nil { return true }
        return value.range(of: #"^[A-Z][A-Z0-9_]*$"#, options: .regularExpression) != nil
    }

    // WO-652@v2: colon identifiers are types only under the pinned C/builtin or same-line declaration rules.
    private static func isCredentialTypeReference(
        _ value: String, separator: String, following: Substring?, preceding: Substring?
    ) -> Bool {
        guard separator.trimmingCharacters(in: .whitespaces) == ":",
              let identifierRange = value.range(of: #"^[A-Za-z_][A-Za-z0-9_]*"#, options: .regularExpression)
        else { return false }
        let identifier = String(value[identifierRange])
        let remainder = value[identifierRange.upperBound...]
        let tail = (remainder.isEmpty ? following ?? "" : remainder)
            .drop { $0.isWhitespace && !$0.isNewline }
        let isDeclarationBoundary = tail.first.map { "),={".contains($0) } == true || tail.hasPrefix("->")
        guard remainder.isEmpty || isDeclarationBoundary else { return false }
        if identifier.range(of: #"^[A-Za-z_][A-Za-z0-9_]*_t$"#, options: .regularExpression) != nil {
            return true
        }
        let builtinTypes: Set<String> = ["String", "Int", "Data", "Bool", "string", "number"]
        if builtinTypes.contains(identifier) { return true }
        // WO-652@v2: punctuation alone cannot erase a real value outside a declaration.
        guard isDeclarationBoundary, let preceding else { return false }
        let start = preceding.lastIndex(where: \.isNewline).map { preceding.index(after: $0) }
            ?? preceding.startIndex
        let prefix = preceding[start...]
        // WO-652@v2: comma declarations require a parameter list, not a mapping or array enclosing the key.
        if prefix.range(of: #"\b(?:let|var|val|const)\s+$"#, options: .regularExpression) != nil { return true }
        guard nearestUnclosedCredentialBracket(prefix) == "(" else { return false }
        let declarationPattern = #"[,(]\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)?$"#
        return prefix.range(of: declarationPattern, options: .regularExpression) != nil
    }

    // WO-652@v2: quoted punctuation cannot turn an object value into a parameter declaration.
    private static func nearestUnclosedCredentialBracket(_ prefix: Substring) -> Character? {
        var brackets: [Character] = []
        var quote: Character?
        var escaped = false
        let closingBrackets: [Character: Character] = [")": "(", "]": "[", "}": "{"]
        for character in prefix {
            if let currentQuote = quote {
                if escaped {
                    escaped = false
                } else if character == "\\" {
                    escaped = true
                } else if character == currentQuote {
                    quote = nil
                }
                continue
            }
            if "\"'`".contains(character) { quote = character } else if "([{".contains(character) {
                brackets.append(character)
            } else if let opening = closingBrackets[character] {
                guard brackets.popLast() == opening else { return nil }
            }
        }
        return brackets.last
    }

    // WO-390@v2: classify source-language references by value shape, not key casing.
    private static func isLikelyStructFieldReference(key: String, separator: String, value: String) -> Bool {
        let separatorText = separator.trimmingCharacters(in: .whitespaces)
        guard [":", "=", ":="].contains(separatorText), !key.isEmpty else { return false }

        let trailingSyntax = CharacterSet.whitespacesAndNewlines
            .union(CharacterSet(charactersIn: ",;\"'`"))
        let cleanedValue = value.trimmingCharacters(in: trailingSyntax)
        let identifierPattern = #"^[A-Za-z_][A-Za-z0-9_]*$"#
        let dottedIdentifierPattern = #"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$"#
        let callPattern = #"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\([^)]*\)$"#

        if cleanedValue.range(of: callPattern, options: .regularExpression) != nil ||
            cleanedValue.range(of: dottedIdentifierPattern, options: .regularExpression) != nil {
            return true
        }

        guard cleanedValue.range(of: identifierPattern, options: .regularExpression) != nil else {
            return false
        }
        return !hasDeterministicCredentialEvidence(cleanedValue)
    }

    // WO-390@v2: preserve generic credential findings only when the value itself
    // carries deterministic evidence beyond being a source-language identifier.
    private static func hasDeterministicCredentialEvidence(_ value: String) -> Bool {
        let lowerValue = value.lowercased()
        // WO-390@v2: high entropy remains credential evidence regardless of identifier prefix.
        if value.count >= minimumEntropyLength && shannonEntropy(value) >= entropyThreshold {
            return true
        }

        // WO-390@v2: parser option/local names remain code identifiers even when versioned.
        let sourceIdentifierPrefixes = ["arg_", "args_", "opt_", "opts_", "option_", "options_"]
        if sourceIdentifierPrefixes.contains(where: lowerValue.hasPrefix) {
            return false
        }

        // WO-568: crypto algorithm/scheme/curve names are digit-bearing but are a
        // closed non-secret vocabulary (Ed25519, RS256, ...). A bare algorithm token
        // as a value is not credential evidence; a real secret still trips the earlier
        // entropy check or the marker check below.
        if Self.isCryptoAlgorithmName(value) {
            return false
        }

        let hasDigit = value.contains(where: \.isNumber)
        if hasDigit {
            return true
        }

        let credentialMarkers = ["password", "passwd", "secret", "token", "api_key", "apikey"]
        // WO-555@v2: credential-shaped identifiers remain evidence only when their
        // underscore-delimited value contains an explicit credential marker.
        if value.contains("_"),
           credentialMarkers.contains(where: { Self.containsCredentialMarker(value, keyword: $0) }) {
            return true
        }

        return false
    }

    // WO-568: closed vocabulary of well-known cryptographic algorithm, signature-
    // scheme, curve, and primitive names. These are digit-bearing identifiers that
    // legitimately appear as config/comment values (e.g. Auth: Ed25519, alg: RS256)
    // and must never be treated as secrets. Exact-token match only.
    private static let cryptoAlgorithmNames: Set<String> = [
        "ed25519", "ed448", "x25519", "x448", "curve25519", "curve448",
        "secp256k1", "secp256r1", "secp384r1", "secp521r1", "p-256", "p-384",
        "p-521", "prime256v1", "rsa", "dsa", "ecdsa", "eddsa",
        "dh", "ecdh", "ecdhe", "dhe", "rs256", "rs384",
        "rs512", "ps256", "ps384", "ps512", "es256", "es256k",
        "es384", "es512", "hs256", "hs384", "hs512", "sha1",
        "sha224", "sha256", "sha384", "sha512", "sha3", "sha3-256",
        "sha3-384", "sha3-512", "md5", "blake2b", "blake2s", "blake3",
        "aes", "aes128", "aes192", "aes256", "aes-128", "aes-192",
        "aes-256", "aes128-gcm", "aes256-gcm", "aes-256-gcm", "aes-128-gcm", "chacha20",
        "chacha20-poly1305", "poly1305", "gcm", "cbc", "ctr", "hmac",
        "hkdf", "pbkdf2", "scrypt", "argon2", "argon2id", "argon2i",
        "bcrypt",
        // WO-569: digit-bearing auth-scheme / protocol identifiers (same closed-vocab
        // class as the algorithm names; e.g. auth: oauth2).
        "oauth2", "oauth2.0", "fido2", "webauthn", "pkce", "base64", "base32", "utf8", "utf-8",
    ]

    // WO-568: true iff the value is exactly one known crypto algorithm token,
    // after trimming trailing syntax. Case-insensitive; exact match, not substring.
    static func isCryptoAlgorithmName(_ value: String) -> Bool {
        let trailingSyntax = CharacterSet.whitespacesAndNewlines
            .union(CharacterSet(charactersIn: ",;\"'`"))
        let token = value.trimmingCharacters(in: trailingSyntax).lowercased()
        return cryptoAlgorithmNames.contains(token)
    }

    /// Check if a key name (from JSON/YAML/properties) indicates a credential.
    /// Used by DirectoryScanner for key-aware detection in structured formats.
    public static func isCredentialKeyName(_ key: String) -> Bool {
        let keywords = [
            "password", "passwd", "secret", "token", "api_key", "apikey",
            "auth_token", "access_key", "secret_key", "private_key",
            "credential", "dsn", "connection_string",
        ]
        // WO-555@v2: anchored segment matching — prevents false positives where
        // the keyword is a substring of an unrelated identifier (e.g. "nextPageToken",
        // "widgetsnackbar"). Splits on camelCase boundaries and separators.
        return keywords.contains(where: { Self.matchesCredentialSegment(key, keyword: $0) })
    }

    /// WO-555@v2: match credential names after deterministic camel/acronym/separator
    /// normalization. Pagination tokens are data cursors, not credentials.
    private static func matchesCredentialSegment(_ key: String, keyword: String) -> Bool {
        let segments = credentialKeySegments(key)
        guard !segments.isEmpty else { return false }

        let normalizedKey = segments.joined()
        if ["pagetoken", "nextpagetoken"].contains(where: normalizedKey.hasPrefix) {
            return false
        }

        if keyword == "apikey" || keyword == "api_key" {
            return segments.contains("apikey") ||
                containsContiguousSegments(["api", "key"], in: segments)
        }
        if keyword.contains("_") {
            let keywordSegments = keyword.split(separator: "_").map(String.init)
            return containsContiguousSegments(keywordSegments, in: segments)
        }
        return segments.contains(keyword)
    }

    private static func containsContiguousSegments(
        _ needle: [String],
        in haystack: [String]
    ) -> Bool {
        guard !needle.isEmpty, needle.count <= haystack.count else { return false }
        for start in 0...(haystack.count - needle.count)
            where Array(haystack[start..<(start + needle.count)]) == needle {
            return true
        }
        return false
    }

    /// WO-555@v2: value-side evidence may contain a credential marker in the middle
    /// (`my_api_secret_xyz`); this is intentionally broader than key-name matching.
    private static func containsCredentialMarker(_ value: String, keyword: String) -> Bool {
        let segments = credentialKeySegments(value)
        let normalized = segments.joined(separator: "_")
        if keyword == "apikey" {
            return segments.contains("apikey") || normalized.contains("api_key")
        }
        if keyword.contains("_") {
            return normalized.contains(keyword)
        }
        return segments.contains(keyword)
    }

    /// WO-555@v2: preserve acronym boundaries such as APIKey while also splitting
    /// camelCase, snake_case, kebab-case, and dotted configuration keys.
    private static func credentialKeySegments(_ key: String) -> [String] {
        let scalarPattern = #"([a-z0-9])([A-Z])|([A-Z]+)([A-Z][a-z])"#
        guard let boundaryRegex = try? NSRegularExpression(pattern: scalarPattern) else {
            return []
        }

        let fullRange = NSRange(key.startIndex..., in: key)
        let separated = boundaryRegex.stringByReplacingMatches(
            in: key,
            range: fullRange,
            withTemplate: "$1$3_$2$4"
        )
        return separated
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .map { $0.lowercased() }
    }

    // WO-714@v3: permission vocabulary is key-specific, while whole placeholder segments apply to any credential key.
    static func isValidCredentialKeyValue(key: String, value: String) -> Bool {
        let candidate = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if key == "id-token",
           candidate.range(of: #"^(?:read|write|none)(?:[ \t]+#.*)?$"#, options: .regularExpression) != nil {
            return false
        }
        let unquoted = candidate.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if unquoted.split(whereSeparator: { $0 == "-" || $0 == "_" })
            .contains(where: { $0.lowercased() == "placeholder" }) {
            return false
        }
        return isValidCredentialValue(value)
    }

    // WO-651@v2: short keyword values are too weak to justify blocking regardless of surrounding syntax.
    private static let credentialMinValueLength = 8

    // WO-648@v2: keyword placeholders reuse the DSN vocabulary without changing DSN password evidence.
    // WO-651@v2: raw and structured keyword detection share one floor without weakening intrinsic evidence.
    /// Validate a credential value in isolation (used by key-aware detection for JSON/YAML).
    public static func isValidCredentialValue(_ value: String) -> Bool {
        // WO-122: matched shell quotes should not hide env-var references from the prefix gate.
        let credentialValue: String
        if value.count >= 2,
           let first = value.first,
           let last = value.last,
           first == last,
           first == "\"" || first == "'" {
            credentialValue = String(value.dropFirst().dropLast())
        } else {
            credentialValue = value
        }

        // WO-708@v3: bounded ASCII environment-variable names are references rather than stored values.
        if credentialValue.contains("_"),
           credentialValue.range(of: #"^[A-Z][A-Z0-9_]{2,127}$"#, options: .regularExpression) != nil {
            return false
        }

        // WO-651@v2: a numeric literal or a value below the fixed floor is never a keyword Credential.
        if credentialValue.count < credentialMinValueLength || credentialValue.allSatisfy({ $0.isNumber }) {
            return false
        }

        // WO-648@v2: whole templates and placeholder words are non-secrets; mixed real values stay eligible.
        if isDSNPlaceholderPassword(credentialValue, config: .defaultConfig) { return false }
        let referencePattern = #"^(?::[A-Za-z_][A-Za-z0-9_]*|your-[A-Za-z0-9_-]+)$"#
        if credentialValue.range(of: referencePattern, options: [.regularExpression, .caseInsensitive]) != nil {
            return false
        }

        // Skip env var references ($VAR, ${VAR}, %VAR%)
        if credentialValue.hasPrefix("$") || credentialValue.hasPrefix("%") { return false }

        // Skip common documentation/prose words after credential keywords
        let lowerValue = credentialValue.lowercased()
        let proseWords: Set<String> = [
            "rotated", "rotation", "required", "optional", "changed", "updated",
            "expired", "revoked", "generated", "managed", "stored", "provided",
            "configured", "enabled", "disabled", "deprecated", "removed",
            "encrypted", "hashed", "salted", "secured", "protected",
            "string", "value", "field", "method", "type", "format",
            "authentication", "authorization", "mechanism", "provider",
            "userpass", "kubernetes", "ldap", "oauth", "saml", "oidc",
            "file", "path", "directory", "location", "manager",
            "policy", "rule", "check", "validate", "verify",
            "outside", "inside", "above", "below", "here", "there",
            "please", "should", "would", "could", "must", "needs",
            "based", "using", "from", "with", "that", "this",
            "post", "get", "put", "delete", "patch", "head", "options",
            "https://", "http://", "ftp://",
        ]
        // Check first word of the value
        let firstWord = lowerValue.split(separator: " ").first.map(String.init) ?? lowerValue
        let cleanFirstWord = firstWord.trimmingCharacters(in: CharacterSet.alphanumerics.inverted)
        if proseWords.contains(cleanFirstWord) { return false }

        // Skip URLs without auth (no user:pass@ segment)
        if (lowerValue.hasPrefix("https://") || lowerValue.hasPrefix("http://"))
            && !lowerValue.contains("@") { return false }

        // Require some complexity — pure lowercase alpha words are likely prose
        let hasDigit = credentialValue.contains(where: { $0.isNumber })
        let hasUpper = credentialValue.contains(where: { $0.isUppercase })
        let hasSpecial = credentialValue.contains(where: { "!@#$%^&*()_+-=[]{}|;:',.<>?/`~".contains($0) })
        let isAllLowerAlpha = credentialValue.allSatisfy { $0.isLowercase || $0 == "-" || $0 == "_" }

        // Pure lowercase word without digits or special chars is likely prose
        if isAllLowerAlpha && !hasDigit && !hasSpecial && credentialValue.count < 20 { return false }

        // At least two of: digits, uppercase, special chars → likely a real secret
        let complexityScore = (hasDigit ? 1 : 0) + (hasUpper ? 1 : 0) + (hasSpecial ? 1 : 0)
        if complexityScore == 0 && credentialValue.count < 20 { return false }

        return true
    }

    private static func isValidIP(_ value: String, config: PastewatchConfig) -> Bool {
        // sensitiveIPPrefixes override all exclusions (highest precedence)
        for prefix in config.sensitiveIPPrefixes where value.hasPrefix(prefix) {
            return true
        }

        let excluded: Set<String> = [
            "0.0.0.0", "127.0.0.1", "255.255.255.255",
            "8.8.8.8", "8.8.4.4",         // Google DNS
            "1.1.1.1", "1.0.0.1",         // Cloudflare DNS
            "9.9.9.9",                     // Quad9 DNS
            "208.67.222.222", "208.67.220.220", // OpenDNS
            "169.254.169.254",             // Cloud metadata endpoint
        ]
        if excluded.contains(value) { return false }

        // RFC 5737 documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x)
        if value.hasPrefix("192.0.2.") || value.hasPrefix("198.51.100.") || value.hasPrefix("203.0.113.") {
            return false
        }

        // Multicast (224.x-239.x) and broadcast
        if let first = value.split(separator: ".").first, let octet = Int(first), octet >= 224 {
            return false
        }

        return true
    }

    // WO-683@v1: optional trailing separators do not belong to a Phone's exact value or source span.
    private static func phoneMatchRange(_ rawRange: Range<String.Index>, in content: String) -> Range<String.Index> {
        let scalars = content[rawRange].unicodeScalars
        guard let first = scalars.firstIndex(where: { !CharacterSet.whitespacesAndNewlines.contains($0) }),
              let last = scalars.lastIndex(where: { CharacterSet.decimalDigits.contains($0) }),
              first <= last else { return rawRange }
        return first..<scalars.index(after: last)
    }

    // WO-667@v1: contextual numeric rejection retains the existing UUID and phone digit cutsets.
    // WO-661@v2: contextual UUID rejection preserves the existing phone digit cutsets.
    private static func isValidPhone(_ value: String, following: Substring?, preceding: Substring?) -> Bool {
        let digitsOnly = value.filter { $0.isNumber }
        guard digitsOnly.count >= 10 else { return false }

        // WO-571@v2: a bare, unformatted digit run is not a phone number. Canonical
        // digit sequences (0123456789), all-identical runs (0000000000, the nil UUID
        // zeros), and monotonic ascending/descending runs appear constantly in source
        // as character sets / cutsets (strings.TrimRight(k, "0123456789")) and are a
        // canonical false positive. A real phone carries formatting context: a leading
        // +, grouping separators (space/-/.), parentheses, a tel: URI, or an adjacent
        // phone/mobile/fax/cell keyword. If none of that context is present AND the
        // digit run is a canonical/degenerate sequence, reject it.
        // A degenerate digit sequence is never a phone number, with or without
        // separators (a UUID's 0000-0000 segments must not match either).
        if isDegenerateDigitRun(digitsOnly) { return false }
        // WO-661@v2: reject identifier fragments without suppressing another phone on the same line.
        if isPhoneFragmentOfCanonicalUUID(value, following: following, preceding: preceding) { return false }
        // WO-667@v1: local-number regexes can also claim only the fractional digits of a decimal.
        if isPhoneFragmentOfDecimal(value, following: following, preceding: preceding) { return false }
        return true
    }

    // WO-667@v1: one decimal point distinguishes numeric literals from multi-group dotted phones.
    private static func isPhoneFragmentOfDecimal(
        _ value: String, following: Substring?, preceding: Substring?
    ) -> Bool {
        let numeric: (Character) -> Bool = { $0 == "." || ("0"..."9").contains($0) }
        guard value.allSatisfy(numeric) else { return false }
        let before = preceding.map { String($0.reversed().prefix(while: numeric).reversed()) } ?? ""
        let after = following.map { String($0.prefix(while: numeric)) } ?? ""
        let parts = (before + value + after).split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 2 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy { ("0"..."9").contains($0) } }
    }

    // WO-661@v2: UUIDs have 36 ASCII characters; retain one additional character to test word boundaries.
    private static let uuidContextLength = 37
    // WO-661@v2: only the canonical hexadecimal UUID grammar excludes a Phone match.
    private static let canonicalUUIDRegex = try? NSRegularExpression(
        pattern: #"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"#,
        options: .caseInsensitive
    )

    // WO-661@v2: a bounded context window locates the containing UUID using UTF-16 regex ranges.
    private static func isPhoneFragmentOfCanonicalUUID(
        _ value: String, following: Substring?, preceding: Substring?
    ) -> Bool {
        guard let regex = canonicalUUIDRegex else { return false }
        let before = preceding.map { String($0.suffix(uuidContextLength)) } ?? ""
        let after = following.map { String($0.prefix(uuidContextLength)) } ?? ""
        let context = before + value + after
        let candidate = NSRange(location: before.utf16.count, length: value.utf16.count)
        return regex.matches(in: context, range: NSRange(context.startIndex..., in: context)).contains {
            $0.range.location <= candidate.location && NSMaxRange(candidate) <= NSMaxRange($0.range)
        }
    }

    // WO-571@v2: true iff the digit string is a degenerate sequence that is never a real
    // phone number: all-identical digits, or a strictly monotonic ascending/descending
    // run of consecutive digits (e.g. 0123456789, 9876543210).
    private static func isDegenerateDigitRun(_ digits: String) -> Bool {
        let chars = Array(digits)
        guard chars.count >= 2 else { return false }
        let values = chars.compactMap { $0.wholeNumberValue }
        guard values.count == chars.count else { return false }
        // all identical
        if Set(values).count == 1 { return true }
        // strictly ascending consecutive (each digit exactly +1 the previous)
        var ascending = true, descending = true
        for i in 1..<values.count {
            if values[i] != values[i - 1] + 1 { ascending = false }
            if values[i] != values[i - 1] - 1 { descending = false }
        }
        return ascending || descending
    }

    private static func isValidEmail(_ value: String) -> Bool {
        guard value.contains("@") && value.contains(".") else { return false }
        let lower = value.lowercased()
        let safeEmails: Set<String> = [
            "noreply@github.com", "no-reply@github.com",
            "dependabot[bot]@users.noreply.github.com",
            "actions@github.com", "github-actions[bot]@users.noreply.github.com",
            "noreply@example.com",
        ]
        if safeEmails.contains(lower) { return false }
        if lower.hasPrefix("noreply@") || lower.hasPrefix("no-reply@") { return false }
        if lower.hasSuffix("@users.noreply.github.com") { return false }
        return true
    }

    private static func isValidHostname(_ value: String, config: PastewatchConfig) -> Bool {
        let hostLower = value.lowercased()
        // sensitiveHosts always flag (highest precedence, exact + suffix)
        if hostMatches(hostLower, in: config.sensitiveHosts) { return true }
        // Built-in safe hosts (exact only) + user safe hosts (exact + suffix)
        if safeHosts.contains(hostLower) || hostMatches(hostLower, in: config.safeHosts) { return false }
        if value.allSatisfy({ $0 == "." || $0.isNumber }) { return false }
        // WO-390@v2: Go method chains such as node.HostStartedAt.IsZero match the
        // FQDN regex shape but include mixed-case code identifiers.
        if isLikelyDottedCodeIdentifier(value) { return false }
        return true
    }

    private static func isLikelyDottedCodeIdentifier(_ value: String) -> Bool {
        let segments = value.split(separator: ".")
        guard segments.count >= 3 else { return false }
        return segments.contains { segment in
            let scalars = segment.unicodeScalars
            let hasUppercase = scalars.contains { CharacterSet.uppercaseLetters.contains($0) }
            let hasLowercase = scalars.contains { CharacterSet.lowercaseLetters.contains($0) }
            return hasUppercase && hasLowercase
        }
    }

    // Regex for 2-segment hostnames (e.g., nas.local, printer.lan).
    // swiftlint:disable:next force_try
    private static let twoSegmentHostRegex = try! NSRegularExpression(
        pattern: #"\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}\b"#
    )

    /// Scan for 2-segment hostnames and flag only those matching sensitiveHosts.
    private static func scanTwoSegmentHosts(
        _ content: String,
        config: PastewatchConfig,
        matches: inout [DetectedMatch],
        matchedRanges: inout ClaimedRanges
    ) {
        let nsRange = NSRange(content.startIndex..., in: content)
        let regexMatches = twoSegmentHostRegex.matches(in: content, options: [], range: nsRange)

        for match in regexMatches {
            guard let range = Range(match.range, in: content) else { continue }
            if matchedRanges.overlaps(range, in: content) { continue }

            let value = String(content[range])
            // Only flag if it matches a sensitiveHosts entry
            guard hostMatches(value.lowercased(), in: config.sensitiveHosts) else { continue }

            matches.append(DetectedMatch(type: .hostname, value: value, range: range, line: 1))
            matchedRanges.insert(range, in: content)
        }
    }

    /// Check if a hostname matches any entry in a list (exact or suffix with leading dot).
    private static func hostMatches(_ host: String, in list: [String]) -> Bool {
        let hostLower = host.lowercased()
        for entry in list {
            let entryLower = entry.lowercased()
            if entryLower.hasPrefix(".") {
                if hostLower.hasSuffix(entryLower) { return true }
            } else {
                if hostLower == entryLower { return true }
            }
        }
        return false
    }

    private static func isValidFilePath(_ value: String) -> Bool {
        let components = value.split(separator: "/").filter { !$0.isEmpty }
        if components.count < 3 { return false }
        let safePaths: Set<String> = [
            "/dev/null", "/dev/zero", "/dev/stdin", "/dev/stdout", "/dev/stderr",
            "/dev/random", "/dev/urandom",
            "/bin/sh", "/bin/bash", "/bin/zsh",
            "/usr/bin/env", "/usr/bin/make", "/usr/bin/git",
            "/usr/local/bin", "/usr/local/lib",
            "/etc/hosts", "/etc/resolv.conf", "/etc/passwd",
            "/tmp", "/var/tmp",
        ]
        if safePaths.contains(value) { return false }
        if value.hasPrefix("/usr/bin/") || value.hasPrefix("/usr/lib/") { return false }
        return true
    }

    private static func isValidUUID(_ value: String) -> Bool {
        let nilUUIDs: Set<String> = [
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
        ]
        return !nilUUIDs.contains(value.lowercased())
    }

    /// Compute 1-based line number for a string index.
    static func lineNumber(of index: String.Index, in content: String) -> Int {
        var line = 1
        var current = content.startIndex
        while current < index {
            if content[current] == "\n" {
                line += 1
            }
            current = content.index(after: current)
        }
        return line
    }

    // WO-639: line-number copies must preserve optional mutation targeting.
    /// WO-595@v2: one ordered sweep replaces per-match prefix walks without storing every newline.
    private static func assigningLineNumbers(
        _ matches: [DetectedMatch],
        in content: String
    ) -> [DetectedMatch] {
        guard !matches.isEmpty else { return [] }

        let orderedMatchIndices = matches.indices.sorted {
            matches[$0].range.lowerBound < matches[$1].range.lowerBound
        }
        var lineNumbers = Array(repeating: 1, count: matches.count)
        var contentIndex = content.startIndex
        var line = 1
        for matchIndex in orderedMatchIndices {
            let matchStart = matches[matchIndex].range.lowerBound
            while contentIndex < matchStart {
                if content[contentIndex].isNewline {
                    line += 1
                }
                contentIndex = content.index(after: contentIndex)
            }
            lineNumbers[matchIndex] = line
        }

        return matches.enumerated().map { matchIndex, match in
            return DetectedMatch(
                type: match.type,
                value: match.value,
                range: match.range,
                line: lineNumbers[matchIndex],
                filePath: match.filePath,
                customRuleName: match.customRuleName,
                customSeverity: match.customSeverity,
                advisory: match.advisory,
                mutationAuthorizationSources: match.mutationAuthorizationSources,
                // WO-639: keep targeting attached when rebuilding the match for its line number.
                obfuscateRuleIdentifier: match.obfuscateRuleIdentifier,
                mutationSubrange: match.mutationSubrange
            )
        }
    }

    // MARK: - Entropy detection

    private static let minimumEntropyLength = 20
    private static let entropyThreshold = 4.0

    /// Shannon entropy in bits per character.
    static func shannonEntropy(_ s: String) -> Double {
        guard !s.isEmpty else { return 0.0 }
        var freq: [Character: Int] = [:]
        for char in s { freq[char, default: 0] += 1 }
        let length = Double(s.count)
        var entropy = 0.0
        for count in freq.values {
            let p = Double(count) / length
            entropy -= p * (log(p) / log(2.0))
        }
        return entropy
    }

    /// Tokenize content for entropy scanning — split on delimiters.
    static func tokenizeForEntropy(_ content: String) -> [(token: String, range: Range<String.Index>)] {
        let delimiters = CharacterSet.whitespacesAndNewlines
            .union(CharacterSet(charactersIn: "\"'`=:;,(){}[]<>"))
        var results: [(String, Range<String.Index>)] = []
        var tokenStart: String.Index?

        for i in content.indices {
            let char = content[i]
            let isDelimiter = char.unicodeScalars.allSatisfy { delimiters.contains($0) }

            if isDelimiter {
                if let start = tokenStart {
                    let token = String(content[start..<i])
                    if !token.isEmpty {
                        results.append((token, start..<i))
                    }
                    tokenStart = nil
                }
            } else if tokenStart == nil {
                tokenStart = i
            }
        }

        // Handle last token
        if let start = tokenStart {
            let token = String(content[start..<content.endIndex])
            if !token.isEmpty {
                results.append((token, start..<content.endIndex))
            }
        }

        return results
    }

    /// Check if a string has at least 2 of: uppercase, lowercase, digits.
    private static func hasCharacterMix(_ s: String) -> Bool {
        var hasUpper = false
        var hasLower = false
        var hasDigit = false
        for char in s {
            if char.isUppercase {
                hasUpper = true
            } else if char.isLowercase {
                hasLower = true
            } else if char.isNumber {
                hasDigit = true
            }
        }
        let classes = [hasUpper, hasLower, hasDigit].filter { $0 }.count
        return classes >= 2
    }

    /// Check if a string looks like a git SHA (40 hex chars).
    private static func isLikelyGitSHA(_ s: String) -> Bool {
        guard s.count == 40 else { return false }
        return s.allSatisfy { $0.isHexDigit }
    }

    /// Luhn algorithm for credit card validation.
    private static func isValidLuhn(_ value: String) -> Bool {
        let digits = value.compactMap { $0.wholeNumberValue }
        guard digits.count >= 13 else { return false }

        var sum = 0
        for (index, digit) in digits.reversed().enumerated() {
            if index % 2 == 1 {
                let doubled = digit * 2
                sum += doubled > 9 ? doubled - 9 : doubled
            } else {
                sum += digit
            }
        }
        return sum % 10 == 0
    }
}
