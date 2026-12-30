//! Secret redaction engine for nsh.
//!
//! Built-in secret patterns are derived from Amp's secret detection system.
//! Used with permission from Amp Inc. Copyright © Amp Inc. (<https://ampcode.com>)
//! Pattern definitions may be updated periodically to match upstream changes.

use std::sync::LazyLock;

use crate::config::RedactionConfig;

struct SecretPattern {
    id: &'static str,
    pattern: &'static str,
    keywords: &'static [&'static str],
    case_insensitive: bool,
}

struct CompiledSecretPattern {
    id: &'static str,
    regex: regex::Regex,
    keywords: &'static [&'static str],
    case_insensitive: bool,
}

const BUILTIN_PATTERNS: &[SecretPattern] = &[
    // Sourcegraph
    SecretPattern {
        id: "sourcegraph-access-token-v3",
        pattern: r"(sgp_(?:[a-fA-F0-9]{16}|local)_[a-fA-F0-9]{40})",
        keywords: &["sgp_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-access-token-v2",
        pattern: r"(sgp_[a-fA-F0-9]{40})",
        keywords: &["sgp_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-dotcom-user-gateway",
        pattern: r"(sgd_[a-fA-F0-9]{64})",
        keywords: &["sgd_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-license-key",
        pattern: r"(slk_[a-fA-F0-9]{64})",
        keywords: &["slk_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-enterprise-subscription",
        pattern: r"(sgs_[a-fA-F0-9]{64})",
        keywords: &["sgs_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-amp",
        pattern: r"(sgamp_user_[A-Z0-9]{26}_[a-f0-9]{64})",
        keywords: &["sgamp_user_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-amp-auth-bypass",
        pattern: r"(sgamp_user_auth-bypass_[a-zA-Z0-9_-]+)",
        keywords: &["sgamp_user_auth-bypass_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sourcegraph-workspace-token",
        pattern: r"(sgp_ws[a-fA-F0-9]{32}_[a-fA-F0-9]{40})",
        keywords: &["sgp_ws"],
        case_insensitive: false,
    },
    // GitHub
    SecretPattern {
        id: "github-pat",
        pattern: r"(ghp_[0-9a-zA-Z]{36})",
        keywords: &["ghp_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "github-oauth",
        pattern: r"(gho_[0-9a-zA-Z]{36})",
        keywords: &["gho_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "github-app-token",
        pattern: r"((ghu|ghs)_[0-9a-zA-Z]{36})",
        keywords: &["ghu_", "ghs_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "github-refresh-token",
        pattern: r"(ghr_[0-9a-zA-Z]{76})",
        keywords: &["ghr_"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "github-fine-grained-pat",
        pattern: r"(github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})",
        keywords: &["github_pat_"],
        case_insensitive: false,
    },
    // GitLab
    SecretPattern {
        id: "gitlab-pat",
        pattern: r"(glpat-[0-9a-zA-Z_-]{20})",
        keywords: &["glpat-"],
        case_insensitive: false,
    },
    // AWS
    SecretPattern {
        id: "aws-access-key-id",
        pattern: r"((A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16})",
        keywords: &[
            "AKIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASIA",
        ],
        case_insensitive: false,
    },
    SecretPattern {
        id: "aws-secret-access-key",
        pattern: r#"(?i)secret[_-]?(?:access[_-]?)?key["'\\\s:=>,_-]{1,10}(?P<secret>[a-z0-9/+=]{40,})"#,
        keywords: &["secret"],
        case_insensitive: true,
    },
    // Hugging Face
    SecretPattern {
        id: "hugging-face-access-token",
        pattern: r"(hf_[A-Za-z0-9]{34,40})",
        keywords: &["hf_"],
        case_insensitive: false,
    },
    // Asymmetric Private Key. The body can have header lines, a line number or a
    // diff sign on each line, and \n in place of line breaks (JSON).
    SecretPattern {
        id: "private-key",
        pattern: r"(?i)-----\s*?BEGIN[ A-Z0-9_-]*?PRIVATE KEY(?: BLOCK)?\s*?-----(?:\s|\\[nr])*(?P<secret>(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID): [^\r\n\\]*|[a-z0-9=+/\s\\:|│>-])+?)(?:\s|\\[nr])*-----\s*?END[ A-Z0-9_-]*? PRIVATE KEY(?: BLOCK)?\s*?-----",
        keywords: &["-----"],
        case_insensitive: true,
    },
    // A private key with its end cut off, and one with its start cut off.
    SecretPattern {
        id: "private-key",
        pattern: r"(?i)-----\s*?BEGIN[ A-Z0-9_-]*?PRIVATE KEY(?: BLOCK)?\s*?-----(?:\s|\\[nr])*(?P<secret>(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID): [^\r\n\\]*(?:\s|\\[nr])*)*(?:(?:[\d:|│>+-][ \t\d:|│>+-]*)?[a-z0-9+/=]{20,}(?:\s|\\[nr])*)+)",
        keywords: &["private key"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "private-key",
        pattern: r"(?i)(?P<secret>(?:(?:[\d:|│>+-][ \t\d:|│>+-]*)?[a-z0-9+/=]{20,}(?:\s|\\[nr])+)+(?:(?:[\d:|│>+-][ \t\d:|│>+-]*)?[a-z0-9+/=]{1,19}(?:\s|\\[nr])+){0,2})[\s\d:|│>+-]*?-----\s*?END[ A-Z0-9_-]*? PRIVATE KEY(?: BLOCK)?\s*?-----",
        keywords: &["private key"],
        case_insensitive: true,
    },
    // Shopify
    SecretPattern {
        id: "shopify-token",
        pattern: r"(shp(ss|at|ca|pa)_[a-fA-F0-9]{32})",
        keywords: &["shpss_", "shpat_", "shpca_", "shppa_"],
        case_insensitive: false,
    },
    // Slack
    SecretPattern {
        id: "slack-access-token",
        pattern: r"((xox[baoprs]-|xapp-|xwfp-)([0-9a-zA-Z-]{10,100}))",
        keywords: &[
            "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xoxo-", "xapp-", "xwfp-",
        ],
        case_insensitive: false,
    },
    SecretPattern {
        id: "slack-config-refresh-token",
        pattern: r"(?i)(xoxe-\d-[a-zA-Z0-9]{146})",
        keywords: &["xoxe-"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "slack-config-access-token",
        pattern: r"(?i)(xoxe.xox[bp]-\d-[A-Z0-9]{163,166})",
        keywords: &["xoxe.xoxb-", "xoxe.xoxp-"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "slack-web-hook",
        pattern: r"(?i)(https://hooks\.slack\.com/(services|triggers|workflows)/[A-Za-z0-9+/]{43,56})",
        keywords: &["hooks.slack.com"],
        case_insensitive: true,
    },
    // Stripe
    SecretPattern {
        id: "stripe-secret-token",
        pattern: r"(?i)(sk_(test|live)_[0-9a-z]{10,99})",
        keywords: &["sk_test_", "sk_live_"],
        case_insensitive: true,
    },
    // Supabase
    SecretPattern {
        id: "supabase-service-key",
        pattern: r"(sbp_[a-fA-F0-9]{40})",
        keywords: &["sbp_"],
        case_insensitive: false,
    },
    // PyPI
    SecretPattern {
        id: "pypi-upload-token",
        pattern: r"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000})",
        keywords: &["pypi-AgEIcHlwaS5vcmc"],
        case_insensitive: false,
    },
    // Heroku
    SecretPattern {
        id: "heroku-api-key",
        pattern: r#"(?i)(?:heroku[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"](\d[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})['"]"#,
        keywords: &["heroku"],
        case_insensitive: true,
    },
    // Twilio
    SecretPattern {
        id: "twilio-api-key",
        pattern: r"(SK[0-9a-fA-F]{32})",
        keywords: &["SK"],
        case_insensitive: false,
    },
    // Age
    SecretPattern {
        id: "age-secret-key",
        pattern: r"(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})",
        keywords: &["AGE-SECRET-KEY-1"],
        case_insensitive: false,
    },
    // JWT
    SecretPattern {
        id: "jwt-token",
        pattern: r"(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9/\\_-]{17,}\.(?:[a-zA-Z0-9/\\_-]{10,}={0,2})?)",
        keywords: &[".eyJ"],
        case_insensitive: false,
    },
    // npm
    SecretPattern {
        id: "npm-access-token",
        pattern: r"(?i)(npm_[a-z0-9]{36})",
        keywords: &["npm_"],
        case_insensitive: true,
    },
    // SendGrid
    SecretPattern {
        id: "sendgrid-api-token",
        pattern: r"(?i)(SG\.[a-z0-9_.-]{66})",
        keywords: &["SG."],
        case_insensitive: true,
    },
    // Docker
    SecretPattern {
        id: "dockerconfig-secret",
        pattern: r"(?i)((\.dockerconfigjson|dockercfg):\s*\|*\s*((ey|ew)+[A-Za-z0-9/+=]+))",
        keywords: &["dockerc"],
        case_insensitive: true,
    },
    // Linear
    SecretPattern {
        id: "linear-api-token",
        pattern: r"(?i)(lin_api_[a-z0-9]{40})",
        keywords: &["lin_api_"],
        case_insensitive: true,
    },
    // Sendinblue
    SecretPattern {
        id: "sendinblue-api-token",
        pattern: r"(?i)(xkeysib-[a-f0-9]{64}-[a-z0-9]{16})",
        keywords: &["xkeysib-"],
        case_insensitive: true,
    },
    // PlanetScale
    SecretPattern {
        id: "planetscale-api-token",
        pattern: r"(?i)(pscale_tkn_[a-z0-9_.-]{43})",
        keywords: &["pscale_tkn_"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "planetscale-password",
        pattern: r"(?i)(pscale_pw_[a-z0-9_.-]{43})",
        keywords: &["pscale_pw_"],
        case_insensitive: true,
    },
    // Doppler
    SecretPattern {
        id: "doppler-api-token",
        pattern: r"(?i)(dp\.pt\.[a-z0-9]{43})",
        keywords: &["dp.pt."],
        case_insensitive: true,
    },
    // Discord
    SecretPattern {
        id: "discord-api-token",
        pattern: r#"(?i)(?:discord[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-h0-9]{64})['"]"#,
        keywords: &["discord"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "discord-client-id",
        pattern: r#"(?i)(?:discord[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([0-9]{18})['"]"#,
        keywords: &["discord"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "discord-client-secret",
        pattern: r#"(?i)(?:discord[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9=_-]{32})['"]"#,
        keywords: &["discord"],
        case_insensitive: true,
    },
    // Pulumi
    SecretPattern {
        id: "pulumi-api-token",
        pattern: r"(pul-[a-f0-9]{40})",
        keywords: &["pul-"],
        case_insensitive: false,
    },
    // Postman
    SecretPattern {
        id: "postman-api-token",
        pattern: r"(?i)(PMAK-[a-f0-9]{24}-[a-f0-9]{34})",
        keywords: &["PMAK-"],
        case_insensitive: true,
    },
    // Facebook
    SecretPattern {
        id: "facebook-token",
        pattern: r#"(?i)(?:facebook[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-f0-9]{32})['"]"#,
        keywords: &["facebook"],
        case_insensitive: true,
    },
    // Twitter
    SecretPattern {
        id: "twitter-token",
        pattern: r#"(?i)(?:twitter[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-f0-9]{35,44})['"]"#,
        keywords: &["twitter"],
        case_insensitive: true,
    },
    // Adobe
    SecretPattern {
        id: "adobe-client-id",
        pattern: r#"(?i)(?:adobe[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-f0-9]{32})['"]"#,
        keywords: &["adobe"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "adobe-client-secret",
        pattern: r"(?i)(p8e-[a-z0-9]{32})",
        keywords: &["p8e-"],
        case_insensitive: true,
    },
    // Alibaba
    SecretPattern {
        id: "alibaba-access-key-id",
        pattern: r"(?i)((LTAI)[a-z0-9]{20})",
        keywords: &["LTAI"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "alibaba-secret-key",
        pattern: r#"(?i)(?:alibaba[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{30})['"]"#,
        keywords: &["alibaba"],
        case_insensitive: true,
    },
    // Asana
    SecretPattern {
        id: "asana-client-id",
        pattern: r#"(?i)(?:asana[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([0-9]{16})['"]"#,
        keywords: &["asana"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "asana-client-secret",
        pattern: r#"(?i)(?:asana[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{32})['"]"#,
        keywords: &["asana"],
        case_insensitive: true,
    },
    // Atlassian
    SecretPattern {
        id: "atlassian-api-token",
        pattern: r#"(?i)(?:atlassian[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{24})['"]"#,
        keywords: &["atlassian"],
        case_insensitive: true,
    },
    // Beamer
    SecretPattern {
        id: "beamer-api-token",
        pattern: r#"(?i)(?:beamer[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"](b_[a-z0-9=_-]{44})['"]"#,
        keywords: &["beamer"],
        case_insensitive: true,
    },
    // Buildkite
    SecretPattern {
        id: "buildkite-agent-token",
        pattern: r"(bkua_[a-fA-F0-9]{40})",
        keywords: &["bkua_"],
        case_insensitive: false,
    },
    // Clojars
    SecretPattern {
        id: "clojars-api-token",
        pattern: r"(?i)(CLOJARS_[a-z0-9]{60})",
        keywords: &["CLOJARS_"],
        case_insensitive: true,
    },
    // Contentful
    SecretPattern {
        id: "contentful-delivery-api-token",
        pattern: r#"(?i)(?:contentful[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9=_-]{43})['"]"#,
        keywords: &["contentful"],
        case_insensitive: true,
    },
    // Databricks
    SecretPattern {
        id: "databricks-api-token",
        pattern: r"(dapi[a-h0-9]{32})",
        keywords: &["dapi"],
        case_insensitive: false,
    },
    // Dropbox
    SecretPattern {
        id: "dropbox-api-secret",
        pattern: r#"(?i)(?:dropbox[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{15})['"]"#,
        keywords: &["dropbox"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "dropbox-short-lived-api-token",
        pattern: r#"(?i)(?:dropbox[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"](sl\.[a-z0-9=_-]{135})['"]"#,
        keywords: &["dropbox"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "dropbox-long-lived-api-token",
        pattern: r#"(?i)(?:dropbox[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{11}(AAAAAAAAAA)[a-z0-9_=-]{43})['"]"#,
        keywords: &["dropbox"],
        case_insensitive: true,
    },
    // Duffel
    SecretPattern {
        id: "duffel-api-token",
        pattern: r"(?i)(duffel_(test|live)_[a-z0-9_-]{43})",
        keywords: &["duffel_test_", "duffel_live_"],
        case_insensitive: true,
    },
    // Dynatrace
    SecretPattern {
        id: "dynatrace-api-token",
        pattern: r"(?i)(dt0c01\.[a-z0-9]{24}\.[a-z0-9]{64})",
        keywords: &["dt0c01."],
        case_insensitive: true,
    },
    // EasyPost
    SecretPattern {
        id: "easypost-api-token",
        pattern: r"(?i)(EZ[AT]K[a-z0-9]{54})",
        keywords: &["EZAK", "EZAT"],
        case_insensitive: true,
    },
    // Fastly
    SecretPattern {
        id: "fastly-api-token",
        pattern: r#"(?i)(?:fastly[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9=_-]{32})['"]"#,
        keywords: &["fastly"],
        case_insensitive: true,
    },
    // Finicity
    SecretPattern {
        id: "finicity-client-secret",
        pattern: r#"(?i)(?:finicity[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{20})['"]"#,
        keywords: &["finicity"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "finicity-api-token",
        pattern: r#"(?i)(?:finicity[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-f0-9]{32})['"]"#,
        keywords: &["finicity"],
        case_insensitive: true,
    },
    // Flutterwave
    SecretPattern {
        id: "flutterwave-public-key",
        pattern: r"(?i)(FLW(PUB|SEC)K_TEST-[a-h0-9]{32}-X)",
        keywords: &["FLWSECK_TEST-", "FLWPUBK_TEST-"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "flutterwave-enc-key",
        pattern: r"(FLWSECK_TEST[a-h0-9]{12})",
        keywords: &["FLWSECK_TEST"],
        case_insensitive: false,
    },
    // Frame.io
    SecretPattern {
        id: "frameio-api-token",
        pattern: r"(?i)(fio-u-[a-z0-9_=-]{64})",
        keywords: &["fio-u-"],
        case_insensitive: true,
    },
    // GoCardless
    SecretPattern {
        id: "gocardless-api-token",
        pattern: r"(?i)(live_[a-z0-9_=-]{40})",
        keywords: &["live_"],
        case_insensitive: true,
    },
    // Grafana
    SecretPattern {
        id: "grafana-api-token",
        pattern: r"(?i)(eyJrIjoi[a-z0-9_=-]{72,92})",
        keywords: &["eyJrIjoi"],
        case_insensitive: true,
    },
    // HashiCorp
    SecretPattern {
        id: "hashicorp-tf-api-token",
        pattern: r"(?i)([a-z0-9]{14}\.atlasv1\.[a-z0-9_=-]{60,70})",
        keywords: &["atlasv1."],
        case_insensitive: true,
    },
    // HubSpot
    SecretPattern {
        id: "hubspot-api-token",
        pattern: r#"(?i)(?:hubspot[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-h0-9]{8}-[a-h0-9]{4}-[a-h0-9]{4}-[a-h0-9]{4}-[a-h0-9]{12})['"]"#,
        keywords: &["hubspot"],
        case_insensitive: true,
    },
    // Intercom
    SecretPattern {
        id: "intercom-api-token",
        pattern: r#"(?i)(?:intercom[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9=_]{60})['"]"#,
        keywords: &["intercom"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "intercom-client-secret",
        pattern: r#"(?i)(?:intercom[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-h0-9]{8}-[a-h0-9]{4}-[a-h0-9]{4}-[a-h0-9]{4}-[a-h0-9]{12})['"]"#,
        keywords: &["intercom"],
        case_insensitive: true,
    },
    // Ionic
    SecretPattern {
        id: "ionic-api-token",
        pattern: r#"(?i)(?:ionic[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"](ion_[a-z0-9]{42})['"]"#,
        keywords: &["ionic"],
        case_insensitive: true,
    },
    // Linear (client secret)
    SecretPattern {
        id: "linear-client-secret",
        pattern: r#"(?i)(?:linear[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-f0-9]{32})['"]"#,
        keywords: &["linear"],
        case_insensitive: true,
    },
    // Lob
    SecretPattern {
        id: "lob-api-key",
        pattern: r#"(?i)(?:lob[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]((live|test)_[a-f0-9]{35})['"]"#,
        keywords: &["lob"],
        case_insensitive: true,
    },
    // Mailchimp
    SecretPattern {
        id: "mailchimp-api-key",
        pattern: r#"(?i)(?:mailchimp[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-f0-9]{32}-us20)['"]"#,
        keywords: &["mailchimp"],
        case_insensitive: true,
    },
    // Mailgun
    SecretPattern {
        id: "mailgun-token",
        pattern: r#"(?i)(?:mailgun[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]((pub)?key-[a-f0-9]{32})['"]"#,
        keywords: &["mailgun"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "mailgun-signing-key",
        pattern: r#"(?i)(?:mailgun[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-h0-9]{32}-[a-h0-9]{8}-[a-h0-9]{8})['"]"#,
        keywords: &["mailgun"],
        case_insensitive: true,
    },
    // Mapbox
    SecretPattern {
        id: "mapbox-api-token",
        pattern: r"(?i)(pk\.[a-z0-9]{60}\.[a-z0-9]{22})",
        keywords: &["pk."],
        case_insensitive: true,
    },
    // MessageBird
    SecretPattern {
        id: "messagebird-api-token",
        pattern: r#"(?i)(?:messagebird[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{25})['"]"#,
        keywords: &["messagebird"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "messagebird-client-id",
        pattern: r#"(?i)(?:messagebird[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-h0-9]{8}-[a-h0-9]{4}-[a-h0-9]{4}-[a-h0-9]{4}-[a-h0-9]{12})['"]"#,
        keywords: &["messagebird"],
        case_insensitive: true,
    },
    // New Relic
    SecretPattern {
        id: "new-relic-user-api-key",
        pattern: r"(NRAK-[A-Z0-9]{27})",
        keywords: &["NRAK-"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "new-relic-user-api-id",
        pattern: r#"(?i)(?:newrelic[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([A-Z0-9]{64})['"]"#,
        keywords: &["newrelic"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "new-relic-browser-api-token",
        pattern: r"(NRJS-[a-f0-9]{19})",
        keywords: &["NRJS-"],
        case_insensitive: false,
    },
    // Private Packagist
    SecretPattern {
        id: "private-packagist-token",
        pattern: r"(?i)(packagist_[ou][ru]t_[a-f0-9]{68})",
        keywords: &["packagist_uut_", "packagist_ort_", "packagist_out_"],
        case_insensitive: true,
    },
    // RubyGems
    SecretPattern {
        id: "rubygems-api-token",
        pattern: r"(rubygems_[a-f0-9]{48})",
        keywords: &["rubygems_"],
        case_insensitive: false,
    },
    // Shippo
    SecretPattern {
        id: "shippo-api-token",
        pattern: r"(shippo_(live|test)_[a-f0-9]{40})",
        keywords: &["shippo_live_", "shippo_test_"],
        case_insensitive: false,
    },
    // LinkedIn
    SecretPattern {
        id: "linkedin-client-secret",
        pattern: r#"(?i)(?:linkedin[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z]{16})['"]"#,
        keywords: &["linkedin"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "linkedin-client-id",
        pattern: r#"(?i)(?:linkedin[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{14})['"]"#,
        keywords: &["linkedin"],
        case_insensitive: true,
    },
    // Twitch
    SecretPattern {
        id: "twitch-api-token",
        pattern: r#"(?i)(?:twitch[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}['"]([a-z0-9]{30})['"]"#,
        keywords: &["twitch"],
        case_insensitive: true,
    },
    // Typeform
    SecretPattern {
        id: "typeform-api-token",
        pattern: r"(?i)(?:typeform[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:).{0,5}(tfp_[a-z0-9_.=-]{59})",
        keywords: &["typeform"],
        case_insensitive: true,
    },
    // Todoist
    SecretPattern {
        id: "todoist-api-token",
        pattern: r#"(?i)(?:todoist[a-z0-9_ .,-]{0,25})(?:=|>|:=|\|\|:|<=|=>|:)[\s'"]{0,3}([0-9a-f]{40})"#,
        keywords: &["todoist"],
        case_insensitive: true,
    },
    // OpenAI
    SecretPattern {
        id: "openai-api-key",
        pattern: r"(sk-[a-zA-Z0-9]{40,})",
        keywords: &["sk-"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "openai-api-key-project",
        pattern: r"(?i)(sk-(?:proj|svcacct|admin)-[a-z0-9_-]{20,})",
        keywords: &["sk-proj-", "sk-svcacct-", "sk-admin-"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "openai-api-key-env",
        pattern: r"(?i)(sk-(?:live|test)-[A-Za-z0-9]{24}-[A-Za-z0-9]{40,128})",
        keywords: &["sk-live-", "sk-test-"],
        case_insensitive: true,
    },
    // Anthropic
    SecretPattern {
        id: "anthropic-api-key",
        pattern: r"(sk-ant-([a-zA-Z0-9]{1,10}-)?[a-zA-Z0-9_-]{32,128})",
        keywords: &["sk-ant-"],
        case_insensitive: false,
    },
    // Google
    SecretPattern {
        id: "google-api-key",
        pattern: r"(AIza[a-zA-Z0-9_-]{35})",
        keywords: &["AIza"],
        case_insensitive: false,
    },
    // Groq
    SecretPattern {
        id: "groq-api-key",
        pattern: r"(gsk_[a-zA-Z0-9]{32,})",
        keywords: &["gsk_"],
        case_insensitive: false,
    },
    // npm registry credentials in .npmrc
    SecretPattern {
        id: "npm-registry-auth",
        pattern: r#"(?im)(?:_authToken|(?:^|:)_auth)\s*=\s*['"]?(?P<secret>[a-z0-9+/=_-]{8,})(?:['"`\s\\\x00]|$)"#,
        keywords: &["_auth"],
        case_insensitive: true,
    },
    // Docker registry login and HTTP basic authentication; see is_login
    SecretPattern {
        id: "docker-registry-auth",
        pattern: r#""auth\\?"\s*:\s*\\?"(?P<login>[a-zA-Z0-9+/]{4,}={0,2})\\?""#,
        keywords: &["\"auth"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "basic-auth",
        pattern: r#"(?i)authorization\\?['"]?\s*[:=,]\s*\\?['"]?basic\s+(?P<login>[a-z0-9+/]{4,}={0,2})"#,
        keywords: &["authorization"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "authorization-token",
        pattern: r#"(?i)authorization\\?['"]?\s*[:=,]\s*\\?['"]?token\s+(?P<secret>[a-z0-9._=+/-]{16,})"#,
        keywords: &["authorization"],
        case_insensitive: true,
    },
    // Azure connection strings
    SecretPattern {
        id: "azure-account-key",
        pattern: r"(?i)(?:Account|SharedAccess)Key=(?P<secret>[a-z0-9+/]{40,}={0,2})",
        keywords: &["accountkey=", "sharedaccesskey="],
        case_insensitive: true,
    },
    // A password in a URL
    SecretPattern {
        id: "url-password",
        pattern: r#"://[^\s/:@'"]*:(?P<secret>[^\s/@'"?#$<{*\[][^\s/@'"?#]{2,})@"#,
        keywords: &["://"],
        case_insensitive: false,
    },
    // Passwords on the command line. In `docker run --name mysql -p3306:3306`
    // the -p is a port.
    SecretPattern {
        id: "mysql-password",
        pattern: r#"\b(?:mysql|mariadb)[\w.-]*\s(?:(?:\\\n|[^\n|;&])*?\s)?-p(?P<secret>'[^'\n]+'|"[^"$\n][^"\n]*"|[^\s'"`$<{\[:]+|[^\s'"`$<{\[][^\s'"`]*[^\s'"`\d:.][^\s'"`]*)(?:['"`\s]|$)"#,
        keywords: &["mysql", "mariadb"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "curl-password",
        pattern: r#"\bcurl\b(?:\\\n|[^\n|])*?\s(?:-[a-zA-Z]*[uU]\s*|--(?:proxy-)?user[\s=]+)['"]?[^\s:'"$]*:(?P<secret>[^\s'"$<{*\[/][^\s'"]*)"#,
        keywords: &["curl"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "command-password",
        pattern: r#"\b(?:sshpass\s+(?:-[a-zA-Z]+\s+)*-p\s*|redis-cli\s(?:[^\n|;&]*?\s)?(?:-a|--pass)\s+|(?:docker|podman)\s+login\s(?:[^\n|;&]*?\s)?(?:-p|--password)\s+)(?P<secret>'[^'\n]+'|"[^"$\n][^"\n]*"|[^\s'"`$<-][^\s'"`]*)"#,
        keywords: &["sshpass", "redis-cli", "login"],
        case_insensitive: false,
    },
    // Canva
    SecretPattern {
        id: "canva-token",
        pattern: r"\b(cnv[a-z0-9]{2}[A-Za-z0-9_=-]+[a-f0-9]{8})\b",
        keywords: &["cnv"],
        case_insensitive: false,
    },
    // Generic patterns. Upstream excludes placeholders with look-aheads, which the
    // `regex` crate rejects; `is_generic_false_positive` holds those rules instead.
    SecretPattern {
        id: "api-key",
        pattern: r#"(?i)api[-_](?:key|token)(?P<suffix>[a-z0-9_ .,-]{0,25})\\?['"]?(?P<assign>\s*(?:=>|:=|\|\|:|<=|[=>:])\s*\\?['"]?)(?P<secret>[a-z0-9+/_-]{6,128})(?:['"`\s;,\]})\\\x00]|$)"#,
        keywords: &["api-key", "api_key", "api-token", "api_token"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "webhook-secret",
        pattern: r#"(?i)webhook[-_]secret(?P<suffix>[a-z0-9_ .,-]{0,25})\\?['"]?(?P<assign>\s*(?:=>|:=|\|\|:|<=|[=>:])\s*\\?['"]?)(?P<secret>[a-z0-9+/=_-]{6,128})(?:['"`\s;,\]})\\\x00]|$)"#,
        keywords: &["webhook-secret", "webhook_secret"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "password",
        pattern: r#"(?i)password(?P<suffix>[a-z0-9_ .,-]{0,25})\\?['"]?(?P<assign>\s*(?:=>|:=|\|\|:|<=|[=>:])\s*\\?['"]?)(?P<secret>[a-z0-9+/=_-]{6,128})(?:['"`\s;,\]})\\\x00]|$)"#,
        keywords: &["password"],
        case_insensitive: true,
    },
    // Upper-case names only, as in .env files. In lower case these words are
    // mostly ordinary variables, and `PASS: name` is the output of a test. A
    // `..._KEY` can also name a cache entry or a column, so its value must look
    // random. A Unicode \b makes this search 100 times slower in text that is not
    // plain ASCII.
    SecretPattern {
        id: "secret-variable",
        pattern: r#"(?-u:\b)(?:[A-Z0-9]+_)*(?:SECRET(?:_KEY(?:_BASE)?)?|TOKEN|PASSWD|PASSPHRASE|[A-Z0-9]+_PASS|(?P<key>[A-Z0-9]+_KEY))(?P<suffix>)['"]?(?P<assign>\s*(?:[:?]?=|:)\s*(?:base64:)?)(?P<secret>"[^"\s$][^"\s]{7,}"|'[^'\s]{8,}'|[a-zA-Z0-9+/=_-]{8,})(?:(?P<type>\s+=)|['"`\s;,\\\x00]|$)"#,
        keywords: &["SECRET", "TOKEN", "PASS", "_KEY"],
        case_insensitive: false,
    },
    // The value must look random here too: `token` is also a word of a parser. Names such as
    // `next_page_token` do not fit, because a command may need their value.
    SecretPattern {
        id: "access-token",
        pattern: r#"(?i)(?P<key>(?:(?:access|refresh|id|auth|oauth|session|bot)[-_]?|(?-u:\b))token|(?-u:\b)secret)(?P<suffix>)\\?['"]?(?P<assign>\s*(?:=>|[:?]?=|:)\s*\\?['"]?)(?P<secret>[a-z0-9+/=_.~-]{20,})(?:['"`\s;,\]})\\\x00]|$)"#,
        keywords: &["token", "secret"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "client-secret",
        pattern: r#"(?i)client[-_]?secret(?P<suffix>[a-z0-9_ .,-]{0,25})\\?['"]?(?P<assign>\s*(?:=>|:=|\|\|:|<=|[=>:])\s*\\?['"]?)(?P<secret>[a-z0-9+/=_~-]{6,128})(?:['"`\s;,\]})\\\x00]|$)"#,
        keywords: &["client-secret", "client_secret", "clientsecret"],
        case_insensitive: true,
    },
    // `define('DB_PASSWORD', '...')`, as in wp-config.php
    SecretPattern {
        id: "defined-secret",
        pattern: r#"(?i)define\(\s*['"][a-z0-9_]*(?:password|passwd|secret|token|salt|_key)[a-z0-9_]*['"]\s*,\s*(?P<secret>'[^'\n]+'|"[^"$\n]+")"#,
        keywords: &["define("],
        case_insensitive: true,
    },
    // `<password>...</password>`, as in the settings.xml of Maven
    SecretPattern {
        id: "xml-password",
        pattern: r"(?i)<[a-z0-9_.:-]*(?:password|passwd|passphrase)>\s*(?P<secret>[^<\s${][^<\s]{3,})\s*</",
        keywords: &["password>", "passwd>", "passphrase>"],
        case_insensitive: true,
    },
    SecretPattern {
        id: "sql-password",
        pattern: r#"(?i)(?:user|role|@)[^;\n]{0,200}?\s(?:identified\s+(?:with\s+\S+\s+)?by(?:\s+password)?|password)\s+(?P<secret>'[^'\n]{4,}'|"[^"\n]{4,}")"#,
        keywords: &["identified", "password"],
        case_insensitive: true,
    },
    // `machine host login name password ...`. The lines can have numbers
    SecretPattern {
        id: "netrc-password",
        pattern: r"(?i)machine\s+\S+[\s\d:]+login\s+\S+[\s\d:]+password\s+(?P<secret>\S+)",
        keywords: &["machine"],
        case_insensitive: true,
    },
    // `-----BEGIN ... PRIVATE KEY` in base64, as in the files of Kubernetes
    SecretPattern {
        id: "private-key",
        pattern: r"(LS0tLS1CRUdJTiB(?:QUklWQVRF|SU0EgUFJJ|FQyBQUklW|EU0EgUFJJ|FTkNSWVBURUQgUFJJ|PUEVOU1NIIFBSSVZB)[A-Za-z0-9+/=]+)",
        keywords: &["LS0tLS1CRUdJTiB"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "telegram-bot-token",
        pattern: r"(?-u:\b)([0-9]{8,10}:AA[A-Za-z0-9_-]{33})(?-u:\b)",
        keywords: &[":AA"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "crates-io-token",
        pattern: r"(?-u:\b)(cio[A-Za-z0-9]{32})(?-u:\b)",
        keywords: &["cio"],
        case_insensitive: false,
    },
    SecretPattern {
        id: "sk-secret",
        pattern: r#"(?i)(?:^|['"\s])(sk(?:[-_][a-z0-9]{1,10})?[-_][a-z0-9]{10,99})(?:$|['"\s])"#,
        keywords: &["sk-", "sk_"],
        case_insensitive: true,
    },
];

/// Broader patterns, which leave the configured replacement and not a marker with a name.
const DEFAULT_PATTERNS: &[&str] = &[
    r"sk-[a-zA-Z0-9]{20,}",
    r"ghp_[a-zA-Z0-9]{36}",
    r"gho_[a-zA-Z0-9]{36}",
    r"AKIA[A-Z0-9]{16}",
    r"xoxb-[a-zA-Z0-9-]+",
    r"xoxp-[a-zA-Z0-9-]+",
    r"glpat-[a-zA-Z0-9-]+",
    r"ghu_[a-zA-Z0-9]+",
    r"Bearer [a-zA-Z0-9._-]{20,}",
    r"-----BEGIN[A-Z ]*PRIVATE KEY-----",
    r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
    r"sk_live_[a-zA-Z0-9]{24,}",
    r"rk_live_[a-zA-Z0-9]{24,}",
    r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",
    r#"(?i)(password|passwd|pwd)\s*[=:]\s*("(\\.|[^"\\\n])*"|'[^'\n]*'|\S+)"#,
    r"mongodb(\+srv)?://[^\s]+@",
    r"postgres(ql)?://[^\s]+@",
    r"mysql://[^\s]+@",
    r"sk-ant-[a-zA-Z0-9-]{20,}",
    r"sk-or-v1-[a-zA-Z0-9]{20,}",
    r"npm_[a-zA-Z0-9]{36}",
];

static COMPILED_BUILTINS: LazyLock<Vec<CompiledSecretPattern>> = LazyLock::new(|| {
    BUILTIN_PATTERNS
        .iter()
        .filter_map(|p| {
            let flags = if p.case_insensitive { "(?i)" } else { "" };
            let full_pattern = if p.pattern.starts_with("(?i)") {
                p.pattern.to_string()
            } else {
                format!("{}{}", flags, p.pattern)
            };
            match regex::Regex::new(&full_pattern) {
                Ok(regex) => Some(CompiledSecretPattern {
                    id: p.id,
                    regex,
                    keywords: p.keywords,
                    case_insensitive: p.case_insensitive,
                }),
                Err(e) => {
                    tracing::warn!("Failed to compile secret pattern '{}': {e}", p.id);
                    None
                }
            }
        })
        .collect()
});

/// Whether a generic `name = value` match is a measurement (`password_length`), a
/// type (`password: string`) or a placeholder rather than a secret.
fn is_generic_false_positive(caps: &regex::Captures) -> bool {
    const MEASURES: &[&str] = &["length", "count", "max", "min"];
    const PLACEHOLDERS: &[&str] = &[
        "api",
        "key",
        "secret",
        "token",
        "pass",
        "pwd",
        "webhook",
        "foo",
        "example",
        "dummy",
        "fake",
        "placeholder",
        "12345",
        "abcde",
    ];
    let (Some(suffix), Some(assign), Some(secret)) = (
        caps.name("suffix"),
        caps.name("assign"),
        caps.name("secret"),
    ) else {
        return false;
    };
    let suffix = suffix.as_str().to_lowercase();
    let suffix = suffix.trim_start_matches(['_', '-']);
    let secret = secret.as_str().to_lowercase();
    let secret = secret.trim_matches(['"', '\'']);
    MEASURES.iter().any(|word| suffix.starts_with(word))
        || caps.name("type").is_some()
        || (caps.name("key").is_some() && !looks_random(secret))
        || (assign.as_str().trim() == ":" && secret.bytes().all(|b| b.is_ascii_alphabetic()))
        || (!looks_random(secret) && PLACEHOLDERS.iter().any(|word| secret.contains(word)))
}

/// Whether a value has a long part with digits, unlike `linux-x86_64-modules`.
/// One random secret in 200 contains a word such as `key` by chance.
fn looks_random(secret: &str) -> bool {
    secret.len() >= 20
        && secret
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part.len() >= 12 && part.bytes().any(|b| b.is_ascii_digit()))
}

/// Whether the value is base64 of `user:password`. An ordinary word can stand in
/// the same place, as in `"auth": "required"`.
fn is_login(value: &str) -> bool {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(value.trim_end_matches('='))
        .is_ok_and(|login| login.contains(&b':'))
}

/// Put the marker on every line of a secret, so that the text keeps its line
/// numbers.
fn mask_lines(secret: &str, marker: &str) -> String {
    secret
        .split('\n')
        .map(|line| if line.trim().is_empty() { line } else { marker })
        .collect::<Vec<_>>()
        .join("\n")
}

fn compiled_builtins() -> &'static [CompiledSecretPattern] {
    &COMPILED_BUILTINS
}

fn strip_invisible_unicode(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !('\u{E0000}'..='\u{E007F}').contains(&c)
                && c != '\u{200B}'
                && c != '\u{200C}'
                && c != '\u{200D}'
                && c != '\u{FEFF}'
                && c != '\u{00AD}'
        })
        .collect()
}

/// Puts the name of the pattern in place of each secret that `BUILTIN_PATTERNS` finds.
fn redact_named_secrets(text: String) -> String {
    let mut result = text;
    for pat in compiled_builtins() {
        let text_check = if pat.case_insensitive {
            result.to_lowercase()
        } else {
            result.clone()
        };
        let has_keyword = pat.keywords.iter().any(|kw| {
            if pat.case_insensitive {
                text_check.contains(&kw.to_lowercase())
            } else {
                text_check.contains(kw)
            }
        });
        if !has_keyword {
            continue;
        }
        result = pat
            .regex
            .replace_all(&result, |caps: &regex::Captures| {
                let full = &caps[0];
                let ordinary_word = caps
                    .name("login")
                    .is_some_and(|login| !is_login(login.as_str()));
                if is_generic_false_positive(caps) || ordinary_word {
                    return full.to_string();
                }
                let secret = caps
                    .name("secret")
                    .or_else(|| caps.get(1))
                    .map_or(full, |m| m.as_str());
                let marker = format!("[REDACTED:{}]", pat.id);
                full.replace(secret, &mask_lines(secret, &marker))
            })
            .to_string();
    }
    result
}

pub fn redact_secrets(text: &str, config: &RedactionConfig) -> String {
    if !config.enabled {
        return text.to_string();
    }

    let mut result = strip_invisible_unicode(text);

    if !config.disable_builtin {
        result = redact_named_secrets(result);
    }

    static DEFAULTS: LazyLock<Vec<regex::Regex>> = LazyLock::new(|| {
        let compiled = DEFAULT_PATTERNS.iter().map(|text| regex::Regex::new(text));
        compiled.collect::<Result<_, _>>().unwrap()
    });
    let defaults = DEFAULTS.iter().filter(|_| !config.disable_builtin).cloned();
    // The config accepts only valid patterns
    let custom = config.patterns.iter().filter_map(|text| regex::Regex::new(text).ok());
    for pattern in defaults.chain(custom) {
        result = pattern
            .replace_all(&result, |caps: &regex::Captures| {
                let mut marker = String::new();
                caps.expand(&config.replacement, &mut marker);
                mask_lines(&caps[0], &marker)
            })
            .into_owned();
    }

    result
}

/// The first mark in `text` that `redact_secrets` could have put there.
/// A tool that wrote it to a file would overwrite the real secret.
pub fn find_marker<'a>(text: &'a str, config: &'a RedactionConfig) -> Option<&'a str> {
    static MARKER: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\[REDACTED(:[a-zA-Z0-9_-]+)?\]").unwrap());
    let configured = config.replacement.as_str();
    MARKER.find(text).map(|found| found.as_str()).or_else(|| {
        (!configured.is_empty() && text.contains(configured)).then_some(configured)
    })
}

#[cfg(test)]
const SENSITIVE_URL_PARAMS: &[&str] = &[
    "token",
    "key",
    "api_key",
    "apikey",
    "access_token",
    "secret",
    "password",
    "auth",
    "authorization",
    "bearer",
    "jwt",
    "session",
    "sessionid",
    "sid",
];

#[cfg(test)]
pub fn redact_url(url: &str) -> String {
    if let Some(qmark) = url.find('?') {
        let (base, query) = url.split_at(qmark);
        let query = &query[1..]; // skip '?'
        let mut parts: Vec<String> = Vec::new();
        for param in query.split('&') {
            if let Some(eq) = param.find('=') {
                let key = &param[..eq];
                let key_lower = key.to_lowercase();
                if SENSITIVE_URL_PARAMS.iter().any(|s| key_lower == *s) {
                    parts.push(format!("{key}=[REDACTED]"));
                } else {
                    parts.push(param.to_string());
                }
            } else {
                parts.push(param.to_string());
            }
        }
        format!("{base}?{}", parts.join("&"))
    } else if url.contains("://") {
        // Strip credentials from URL (user:pass@host)
        if let Some(scheme_end) = url.find("://") {
            let after_scheme = &url[scheme_end + 3..];
            if let Some(at) = after_scheme.find('@') {
                let host_and_rest = &after_scheme[at + 1..];
                format!("{}://[REDACTED]@{}", &url[..scheme_end], host_and_rest)
            } else {
                url.to_string()
            }
        } else {
            url.to_string()
        }
    } else {
        url.to_string()
    }
}

/// A detected secret with metadata for routing to Knowledge Vault.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct DetectedSecret {
    pub label: String,
    pub value: String,
    pub position: usize,
}

/// Detect secrets in text and return structured matches for Knowledge Vault routing.
/// Unlike `redact_secrets` which replaces matches, this returns the matched values
/// and their pattern labels so the memory ingestion can route them to encrypted storage.
#[allow(dead_code)]
pub fn detect_secrets_for_vault(text: &str) -> Vec<DetectedSecret> {
    let mut detected = Vec::new();
    let text_lower = text.to_lowercase();

    for pattern in compiled_builtins() {
        let check_text = if pattern.case_insensitive {
            &text_lower
        } else {
            text
        };
        let has_keyword = pattern.keywords.iter().any(|kw| {
            if pattern.case_insensitive {
                check_text.contains(&kw.to_lowercase())
            } else {
                text.contains(kw)
            }
        });
        if !has_keyword {
            continue;
        }

        for mat in pattern.regex.find_iter(text) {
            detected.push(DetectedSecret {
                label: pattern.id.to_string(),
                value: mat.as_str().to_string(),
                position: mat.start(),
            });
        }
    }

    detected
}

#[cfg(test)]
pub(crate) mod samples {
    /// The body of a private key. Every secret here is made up.
    const KEY: &str = "\
atws8phP9nhFyJfm5di4PzJ59FHz5r1pY4OjE2jBMptUsGr7CmY+uCu3ZR1zTOlU
cR64cXQLioDnkHIfxIq2HZt/PlJhx2jIclHkCiHp6bR1IqfEouHgxzNNAL5wIScG
ebcy8F5n3/YNBDRzrZSgqbjG3uhkWKFLf6xuI5aHUQPFeNBTxaQWk8JzFalHlsZf
YcMMDktXP/tKsf2rcDkdfr==";

    /// Formats that secrets come in. `{}` stands for the secret. Known prefixes
    /// are in two pieces, so that secret scanners do not report this file.
    #[rustfmt::skip]
    const FORMATS: &[(&str, &str)] = &[
        ("AWS_SECRET_ACCESS_KEY={}", "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyVmihA+"),
        ("aws_secret_access_key = {}", "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyVmihA+"),
        ("aws configure set aws_secret_access_key {}", "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyVmihA+"),
        (r#"  "SecretAccessKey": "{}","#, "PtYgjmUhBel31iEl2hpChYgCfrL1spNxnyVmihA+"),
        (r#"client = OpenAI("{}")"#, concat!("sk-", "proj-2O76UMFxFkM-R5Kjp1vRt_1fjORS-6ilI8ihN5KXSc7Tvo-hBKqFYY-kv5ZJr3J1TWDtkwtDDb_xHKas1VOq")),
        ("OPENAI={}", concat!("sk-", "svcacct-g6YYZYn9ZhyiA4uoRgnatmUdjAWtGSU8po_799NksnRH9ucAUs")),
        ("https://maps.example.com/js?key={}&v=3", concat!("AI", "zadMlHUvTCQCyEZDz-TddJ8HyS5SUkCnD8zRA")),
        ("groq = Groq({})", concat!("gs", "k_EN5N1aE6PwZPf1Qh6yYTWmE4lBYOvfZ8UzDzV8fUkkibjL5DZPjN")),
        ("REDIS_URL=redis://default:{}@cache.internal:6379/0", "s3cretPw"),
        ("CELERY_BROKER=amqps://:{}@mq.internal", "s3cretPw"),
        ("git clone https://bob:{}@git.example.com/shop.git", "hunter22"),
        ("//npm.example.com/:_authToken={}", concat!("0a1b2c3d", "-1111-2222-3333-444455556666")),
        ("//npm.example.com/:_auth={}", "YXBwOnMzY3JldFB3"),
        (r#"    "npm.example.com": { "auth": "{}" }"#, "dXNlcjpzM2NyZXRQdw=="),
        (r#"{\"ghcr.io\":{\"auth\":\"{}\"}}"#, "dXNlcjphYmNk"),
        ("mysql -h db -u root -p{} shop", "S3cretPw99"),
        ("docker exec db mysqldump -uroot -p'{}' shop > shop.sql", "S3cret:Pw 99"),
        ("mysql --protocol=tcp \\\n  -p{}", "20071203"),
        ("curl -s -u admin:{} 'https://example.com/?a=1&b=2'", "S3cretPw99"),
        ("curl 'https://example.com/?a=1&b=2' --user 'admin:{}'", "S3cretPw99"),
        ("JWT_SECRET={}", "k3j4h5k3j4h5kj34h5kj3h45kjh345kjh34"),
        ("SECRET_KEY = '{}'", "#4&wj99iba_^g7=i1mnbqns6p+@uq80id=w3&@706i8j76b2)l"),
        ("  - SMTP_PASS={}", "S3cretPw99"),
        ("ENCRYPTION_KEY={}", "e80a9c222670bbe4f4c54977656cf2d1"),
        ("APP_KEY=base64:{}", "B9E8RH4zBR7u+Vpg5WFD1sQ7ytdsAIqbCmtfyTMVSm0="),
        ("AccountName=shop;AccountKey={};EndpointSuffix=core.windows.net", "5+7nYV7zXzDkm0guFcrnUAcgHhJhew/tp+Fkd5b/AivqjtAqgqF1kw8jN803lMUiCABtaxrwwMvWJWWKrCyfqg=="),
        ("curl -H 'Authorization: Basic {}' https://example.com", "dXNlcjpzM2NyZXRQdw=="),
        ("curl -H 'Authorization: token {}' https://example.com", "3f786850e387550fdab836ed7e6dc881de23001b"),
        ("sshpass -p {} ssh root@db", "S3cretPw99"),
        ("sshpass -p'{}' ssh root@db", "S3cret Pw99"),
        ("redis-cli -h cache -a {} ping", "S3cretPw99"),
        ("docker login -u bob --password {} ghcr.io", "S3cretPw99"),
        ("-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----", KEY),
        ("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,7F2A\n\n{}\n-----END RSA PRIVATE KEY-----", KEY),
        ("-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2.0.22 (GNU/Linux)\n\n{}\n=q8Yh\n-----END PGP PRIVATE KEY BLOCK-----", KEY),
        ("$ head -n 5 id_ed25519\n-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n$ ls", KEY),
        ("$ tail -n 5 key.pem\n{}\n-----END PRIVATE KEY-----\n$ ls", KEY),
    ];

    /// Each format with its secret in place, and the secret.
    pub(crate) fn all() -> Vec<(String, &'static str)> {
        let mut all: Vec<_> = FORMATS
            .iter()
            .map(|(text, secret)| (text.replace("{}", secret), *secret))
            .collect();
        let in_json = KEY.replace('\n', "\\n");
        all.push((
            format!(
                r#"  "private_key": "-----BEGIN PRIVATE KEY-----\n{in_json}\n-----END PRIVATE KEY-----\n","#
            ),
            KEY,
        ));
        all
    }

    /// A part of the secret, eight characters long, that the output still shows.
    pub(crate) fn leak(output: &str, secret: &str) -> Option<String> {
        let chars: Vec<char> = secret.chars().collect();
        chars
            .windows(chars.len().min(8))
            .map(String::from_iter)
            .find(|part| output.contains(part))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> RedactionConfig {
        RedactionConfig {
            enabled: true,
            patterns: vec![],
            replacement: "[REDACTED]".into(),
            disable_builtin: false,
        }
    }

    #[test]
    fn common_formats_are_redacted() {
        let mut leaks = Vec::new();
        for (text, secret) in samples::all() {
            let output = redact_secrets(&text, &test_config());
            if samples::leak(&output, secret).is_some() {
                leaks.push(output);
            }
        }
        assert!(leaks.is_empty(), "{}", leaks.join("\n\n"));
    }

    #[test]
    fn a_quoted_password_with_spaces_is_redacted() {
        for text in [
            r#"export DB_PASSWORD="correct horse battery staple""#,
            r#"password = "correct \"horse\" battery staple""#,
            "pwd: 'correct horse battery staple'",
        ] {
            let output = redact_secrets(text, &RedactionConfig::default());
            assert!(!output.contains("staple"), "{output}");
        }
    }

    #[test]
    fn own_patterns_do_not_replace_the_ones_of_nsh() {
        let mut config = test_config();
        config.patterns = vec![r"blue-\w+".into()];
        let text = "blue-heron, Authorization: Bearer abcdefghijklmnopqrst, passwd=x";
        let output = redact_secrets(text, &config);
        assert_eq!(output, "[REDACTED], Authorization: [REDACTED], [REDACTED]");
        config.disable_builtin = true;
        assert_eq!(redact_secrets(text, &config), text.replace("blue-heron", "[REDACTED]"));
    }

    #[test]
    fn a_secret_at_the_end_of_a_quoted_text_is_redacted() {
        let mut samples = samples::all();
        for (name, secret) in [
            ("export STRIPE_API_KEY=", "a8f5f167f44f4964e6c9"),
            ("export DB_PASSWORD=", "hunter22"),
            ("webhook_secret=", "9f8e7d6c5b4a"),
            (r#"curl -d "{\"password\": \""#, "hunter22"),
        ] {
            samples.push((format!("{name}{secret}"), secret));
        }
        let mut leaks = Vec::new();
        for (text, secret) in samples {
            for text in [
                format!("Ran `{text}` (exit 0, no output)"),
                format!(r#"{{"output":"{text}\nnext line"}}"#),
                // /proc/1/environ
                format!("{text}\0NEXT=1"),
            ] {
                let output = redact_secrets(&text, &test_config());
                if samples::leak(&output, secret).is_some() {
                    leaks.push(output);
                }
            }
        }
        assert!(leaks.is_empty(), "{}", leaks.join("\n\n"));
    }

    #[test]
    fn private_keys_with_a_prefix_on_each_line_are_redacted() {
        let keys = samples::all()
            .into_iter()
            .filter(|(text, _)| text.contains("PRIVATE KEY"));
        for (key, secret) in keys {
            for prefix in ["+", "-", "> ", "    ", "  12\t", "  12: ", "12 │ "] {
                let text: String = key.lines().map(|l| format!("{prefix}{l}\n")).collect();
                let output = redact_secrets(&text, &test_config());
                assert_eq!(samples::leak(&output, secret), None, "{output}");
            }
        }
    }

    #[test]
    fn redaction_keeps_the_number_of_lines() {
        let mut config = test_config();
        config.patterns = vec!["(?s)<secret>.*?</secret>".into()];
        let mut texts: Vec<String> = samples::all().into_iter().map(|(text, _)| text).collect();
        texts.push("<secret>\none\n\ntwo\n</secret>\nend".into());
        for text in texts {
            let output = redact_secrets(&text, &config);
            assert_eq!(output.lines().count(), text.lines().count(), "{output}");
            assert_ne!(output, text);
        }
    }

    #[test]
    fn text_without_a_secret_stays() {
        for text in [
            "http://localhost:3000/@vite/client",
            "postgres://${DB_USER}:${DB_PASS}@db/app",
            "redis://:<password>@localhost",
            "https://example.com:8443/path?user=a@b.c",
            "ssh://git@example.com:2222/shop.git",
            r#"{"auth": "required", "mode": "clientCredentials"}"#,
            r#""auth": "clientCredentials""#,
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}",
            "mysql -u root -p mydb",
            "mysql -h db -P 3306 --protocol=tcp",
            "mysql -u root -p\"$MYSQL_PWD\" mydb",
            "docker run --name mysql -p3306:3306 mysql:8",
            "docker run --name mysql -p127.0.0.1:3306:3306 mysql:8",
            "curl -u admin https://example.com:8443/a",
            "curl -u \"$USER:$PASS\" https://example.com",
            "curl -sSU https://example.com/a:b",
            "gsk_renderer_new_for_surface(surface)",
            "MAX_TOKEN = 128000",
            "NEXT_TOKEN=$(get-next-token --all)",
            "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
            "EXPIRED_TOKEN = \"Your session has expired\"",
            "SECRET_KEY = os.environ[\"SECRET_KEY\"]",
            "pub const TASK_LOGON_TOKEN: TASK_LOGON_TYPE_2 = TASK_LOGON_TYPE_2(3);",
            "PASS: test-getaddrinfo-2",
            "PRIMARY_KEY = customer_id_and_order_id",
            "CACHE_KEY=linux-x86_64-node-modules",
            "Authorization: Basic authentication",
            "Authorization: Basic <credentials>",
            "Authorization: token <token>",
            "docker login -u bob --password-stdin ghcr.io",
            "docker login -u bob -p $REGISTRY_TOKEN ghcr.io",
            "sshpass -e ssh -p 2222 root@db",
            "redis-cli -h cache --pass \"$REDIS_PASS\" ping",
            "secret_access_key = var.secret_access_key",
            "The file starts with -----BEGIN PRIVATE KEY----- and has more lines.",
            "if text.contains(\"-----END PRIVATE KEY-----\") {",
            "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----",
        ] {
            assert_eq!(redact_named_secrets(text.into()), text);
        }
    }

    #[test]
    fn find_marker_knows_every_replacement() {
        let mut config = test_config();
        for (text, expected) in [
            ("key = [REDACTED:api-key]", Some("[REDACTED:api-key]")),
            ("key = [REDACTED:github_pat]", Some("[REDACTED:github_pat]")),
            ("DB_[REDACTED]", Some("[REDACTED]")),
            ("DB_<hidden>", None),
            ("normal text", None),
            ("[NOTREDACTED:foo]", None),
        ] {
            assert_eq!(find_marker(text, &config), expected);
        }

        config.replacement = "<hidden>".into();
        assert_eq!(find_marker("DB_<hidden>", &config), Some("<hidden>"));
        config.replacement = String::new();
        assert_eq!(find_marker("normal text", &config), None);
    }

    #[test]
    fn every_builtin_pattern_compiles() {
        assert_eq!(compiled_builtins().len(), BUILTIN_PATTERNS.len());
    }

    #[test]
    fn generic_assignments_are_redacted() {
        for (text, expected) in [
            (
                "export API_KEY=a8f5f167f44f4964e6c9",
                "export API_KEY=[REDACTED:api-key]",
            ),
            ("api_token: 'zx81QQrt99'", "api_token: '[REDACTED:api-key]'"),
            (
                "DB_PASSWORD=hunter22 make up",
                "DB_PASSWORD=[REDACTED:password] make up",
            ),
            (
                r#"{"password": "correct-horse", "user": "bob"}"#,
                r#"{"password": "[REDACTED:password]", "user": "bob"}"#,
            ),
            (
                "webhook_secret = 9f8e7d6c5b4a",
                "webhook_secret = [REDACTED:webhook-secret]",
            ),
        ] {
            assert_eq!(redact_named_secrets(text.into()), expected);
        }
    }

    #[test]
    fn secrets_in_config_files_and_replies_are_redacted() {
        for (text, expected) in [
            (r#"{"access_token":"ya29.a0AfB_byC7dKq92mXz4T1w","expires_in":3599}"#, r#"{"access_token":"[REDACTED:access-token]","expires_in":3599}"#),
            ("    token: 7Hq2LmX9vTbR4cZkW8sNpD3f", "    token: [REDACTED:access-token]"),
            ("token = \"7Hq2LmX9vTbR4cZkW8sNpD3f\"", "token = \"[REDACTED:access-token]\""),
            ("client_secret: GOCSPX-4bT9xQ", "client_secret: [REDACTED:client-secret]"),
            ("clientSecret: 'a8f5f167f44f',", "clientSecret: '[REDACTED:client-secret]',"),
            ("define( 'DB_PASSWORD', 'my pass, word' );", "define( 'DB_PASSWORD', [REDACTED:defined-secret] );"),
            ("<password>hunter22</password>", "<password>[REDACTED:xml-password]</password>"),
            ("CREATE USER 'app'@'%' IDENTIFIED BY 'hunter22';", "CREATE USER 'app'@'%' IDENTIFIED BY [REDACTED:sql-password];"),
            ("ALTER ROLE app WITH LOGIN PASSWORD 'hunter22';", "ALTER ROLE app WITH LOGIN PASSWORD [REDACTED:sql-password];"),
            ("   1: machine example.com\n   2:   login me\n   3:   password hunter22\n", "   1: machine example.com\n   2:   login me\n   3:   password [REDACTED:netrc-password]\n"),
            ("client-key-data: LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1IY0NB", "client-key-data: [REDACTED:private-key]"),
            ("BOT=1234567890:AAHq2LmX9vTbR4cZkW8sNpD3fG6hJ1kL5mQ", "BOT=[REDACTED:telegram-bot-token]"),
            (concat!("ci", "o7Hq2LmX9vTbR4cZkW8sNpD3fG6hJ1kL5"), "[REDACTED:crates-io-token]"),
        ] {
            assert_eq!(redact_named_secrets(text.into()), expected);
        }
    }

    #[test]
    fn ordinary_tokens_and_secrets_stay() {
        for text in [
            "\"next_page_token\": \"CAUQAA7Hq2LmX9vTbR4cZk\"",
            "let token = parse_next_token_of_the_stream;",
            "token: ${{ secrets.GITHUB_TOKEN }}",
            "clientSecret: process.env.CLIENT_SECRET,",
            "client_secret: String,",
            "define('WP_DEBUG_LOG', 'yes');",
            "<password>${env.REPO_PASSWORD}</password>",
            "certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUM=",
            "the machine asks for a login name and a password",
        ] {
            assert_eq!(redact_named_secrets(text.into()), text);
        }
    }

    #[test]
    fn a_random_value_with_a_word_in_it_is_redacted() {
        for text in [
            "JWT_SECRET=kX9vFoO3mQ27bLr8TzW1yPc5HnDs0JgA",
            "export API_KEY=7hKeY2Qz91mVb4Tn8RwLx0Pd",
            "db_password: '9sPwD4rT71xQmZ28vLkB06nC'",
        ] {
            let output = redact_named_secrets(text.into());
            assert!(output.contains("[REDACTED:"), "{output}");
        }
    }

    #[test]
    fn generic_assignments_skip_what_is_not_a_secret() {
        for text in [
            "password_length = 128000",
            "api_key_max: 1000000",
            "API_KEY=your-api-key-here",
            "password=changeme-placeholder",
            "password: string;",
            "pub api_key: String,",
        ] {
            assert_eq!(redact_named_secrets(text.into()), text);
        }
    }

    #[test]
    fn test_redact_github_pat() {
        let config = test_config();
        let input = "token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:github-pat]"),
            "should redact GitHub PAT, got: {result}"
        );
        assert!(!result.contains("ghp_ABCDEF"));
    }

    #[test]
    fn test_redact_openai_key() {
        let config = test_config();
        let input = "key: sk-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuv12";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:"),
            "should redact OpenAI key, got: {result}"
        );
    }

    #[test]
    fn test_redact_anthropic_key() {
        let config = test_config();
        let input = "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:anthropic-api-key]"),
            "should redact Anthropic key, got: {result}"
        );
    }

    #[test]
    fn test_redact_aws_key() {
        let config = test_config();
        let input = "AKIAIOSFODNN7EXAMPLE";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:aws-access-key-id]"),
            "should redact AWS key, got: {result}"
        );
    }

    #[test]
    fn test_redact_disabled() {
        let mut config = test_config();
        config.enabled = false;
        let input = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let result = redact_secrets(input, &config);
        assert_eq!(result, input, "redaction should be skipped when disabled");
    }

    #[test]
    fn test_redact_no_secrets_unchanged() {
        let config = test_config();
        let input = "just a normal string with no secrets";
        let result = redact_secrets(input, &config);
        assert_eq!(result, input, "text without secrets should be unchanged");
    }

    #[test]
    fn test_disable_builtin_patterns() {
        let config = RedactionConfig {
            enabled: true,
            patterns: vec![],
            replacement: "[REDACTED]".into(),
            disable_builtin: true,
        };
        let input = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let result = redact_secrets(input, &config);
        assert_eq!(
            result, input,
            "builtin patterns should be skipped when disable_builtin is true"
        );
    }

    #[test]
    fn test_user_custom_patterns() {
        let config = RedactionConfig {
            enabled: true,
            patterns: vec![r"my_secret_\w+".into()],
            replacement: "[CUSTOM_REDACTED]".into(),
            disable_builtin: true,
        };
        let input = "value: my_secret_token123";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[CUSTOM_REDACTED]"),
            "custom pattern should work, got: {result}"
        );
    }

    #[test]
    fn test_strip_invisible_unicode() {
        let input = "hello\u{E0001}\u{E0020}world";
        let result = strip_invisible_unicode(input);
        assert_eq!(result, "helloworld");
    }

    #[test]
    fn test_strip_invisible_unicode_zero_width() {
        let input = "sk-ant\u{200B}-api\u{200D}03\u{200C}-key\u{FEFF}val\u{00AD}ue";
        let result = strip_invisible_unicode(input);
        assert_eq!(result, "sk-ant-api03-keyvalue");
    }

    #[test]
    fn test_redact_url_query_params() {
        let url = "https://api.example.com/v1?token=secret123&format=json";
        let result = redact_url(url);
        assert!(result.contains("token=[REDACTED]"));
        assert!(result.contains("format=json"));
    }

    #[test]
    fn test_redact_url_credentials() {
        let url = "postgres://admin:password123@db.example.com:5432/mydb";
        let result = redact_url(url);
        assert!(result.contains("[REDACTED]@db.example.com"));
        assert!(!result.contains("password123"));
    }

    #[test]
    fn test_redact_url_no_sensitive() {
        let url = "https://example.com/path?page=1&size=10";
        let result = redact_url(url);
        assert_eq!(result, url);
    }

    #[test]
    fn test_redact_private_key() {
        let config = test_config();
        let input = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef\n-----END RSA PRIVATE KEY-----";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:private-key]"),
            "should redact private key, got: {result}"
        );
    }

    #[test]
    fn test_redact_slack_token() {
        let config = test_config();
        let input = "xoxb-1234567890-abcdefghij";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:slack-access-token]"),
            "should redact Slack token, got: {result}"
        );
    }

    #[test]
    fn test_redact_empty_input() {
        let config = test_config();
        let result = redact_secrets("", &config);
        assert_eq!(result, "");
    }

    #[test]
    fn test_redact_plain_text_unchanged() {
        let config = test_config();
        let input = "Hello, this is a normal log line with no secrets at all.";
        let result = redact_secrets(input, &config);
        assert_eq!(result, input);
    }

    #[test]
    fn test_redact_gitlab_pat() {
        let config = test_config();
        let input = "glpat-abcdefghij0123456789";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:gitlab-pat]"),
            "should redact GitLab PAT, got: {result}"
        );
    }

    #[test]
    fn test_redact_stripe_secret() {
        let config = test_config();
        let input = "sk_test_abc123def456ghi789jklmnopqrst";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:"),
            "should redact Stripe secret, got: {result}"
        );
    }

    #[test]
    fn test_redact_npm_token() {
        let config = test_config();
        let input = "npm_abcdefghijklmnopqrstuvwxyz0123456789";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:npm-access-token]"),
            "should redact npm token, got: {result}"
        );
    }

    #[test]
    fn test_redact_jwt_token() {
        let config = test_config();
        let input = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:jwt-token]"),
            "should redact JWT, got: {result}"
        );
    }

    #[test]
    fn test_redact_multiple_secrets_in_one_string() {
        let config = test_config();
        let gh_pat = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let aws_key = "AKIAIOSFODNN7EXAMPLE";
        let input = format!("keys: {gh_pat} and {aws_key}");
        let result = redact_secrets(&input, &config);
        assert!(result.contains("[REDACTED:github-pat]"));
        assert!(result.contains("[REDACTED:aws-access-key-id]"));
    }

    #[test]
    fn test_redact_disabled_returns_original_2() {
        let config = RedactionConfig {
            enabled: false,
            patterns: vec![],
            replacement: "[GONE]".into(),
            disable_builtin: false,
        };
        let gh = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let result = redact_secrets(gh, &config);
        assert_eq!(result, gh);
    }

    #[test]
    fn test_redact_url_no_query_no_credentials() {
        let url = "https://example.com/path";
        assert_eq!(redact_url(url), url);
    }

    #[test]
    fn test_redact_url_multiple_sensitive_params() {
        let url = "https://api.example.com/v1?token=abc&secret=def&page=1";
        let result = redact_url(url);
        assert!(result.contains("token=[REDACTED]"));
        assert!(result.contains("secret=[REDACTED]"));
        assert!(result.contains("page=1"));
    }

    #[test]
    fn test_strip_invisible_unicode_clean_input() {
        let input = "hello world";
        assert_eq!(strip_invisible_unicode(input), "hello world");
    }

    #[test]
    fn test_strip_invisible_unicode_empty() {
        assert_eq!(strip_invisible_unicode(""), "");
    }

    #[test]
    fn test_redact_hugging_face_token() {
        let config = test_config();
        let input = "hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345678901";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:hugging-face-access-token]"),
            "should redact HF token, got: {result}"
        );
    }
}

#[cfg(test)]
mod extra_tests {
    use super::*;

    fn test_config() -> RedactionConfig {
        RedactionConfig {
            enabled: true,
            patterns: vec![],
            replacement: String::new(),
            disable_builtin: false,
        }
    }

    #[test]
    fn test_redact_url_query_param_without_equals() {
        let url = "https://example.com/path?bare_param&token=secret";
        let result = redact_url(url);
        assert!(result.contains("bare_param"));
        assert!(result.contains("token="));
    }

    #[test]
    fn test_redact_url_no_query_no_scheme() {
        let url = "/just/a/path";
        let result = redact_url(url);
        assert_eq!(result, url);
    }

    #[test]
    fn test_redact_twilio_api_key() {
        let config = test_config();
        let input = "SK0123456789abcdef0123456789abcdef";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("REDACTED"),
            "should redact Twilio key, got: {result}"
        );
    }

    #[test]
    fn test_redact_url_scheme_no_credentials() {
        let url = "ftp://files.example.com/data";
        let result = redact_url(url);
        assert_eq!(result, url);
    }

    #[test]
    fn test_redact_url_credentials_with_port_and_path() {
        let url = "mysql://root:s3cret@localhost:3306/mydb";
        let result = redact_url(url);
        assert!(
            result.contains("[REDACTED]@localhost"),
            "should redact credentials, got: {result}"
        );
        assert!(!result.contains("s3cret"));
    }

    #[test]
    fn test_redact_user_pattern_invalid_regex_ignored() {
        let config = RedactionConfig {
            enabled: true,
            patterns: vec![r"[invalid".into()],
            replacement: "[GONE]".into(),
            disable_builtin: true,
        };
        let input = "some text";
        let result = redact_secrets(input, &config);
        assert_eq!(result, input);
    }

    #[test]
    fn test_strip_invisible_unicode_tag_characters() {
        let input = "abc\u{E0001}\u{E0041}\u{E007F}def";
        let result = strip_invisible_unicode(input);
        assert_eq!(result, "abcdef");
    }

    #[test]
    fn test_redact_no_keyword_match_skips_regex() {
        let config = RedactionConfig {
            enabled: true,
            patterns: vec![],
            replacement: "[REDACTED]".into(),
            disable_builtin: false,
        };
        let input = "no keywords here at all, just plain text";
        let result = redact_secrets(input, &config);
        assert_eq!(result, input);
    }

    #[test]
    fn test_redact_case_insensitive_keyword_match() {
        let config = test_config();
        let input = "SK_TEST_abc123def456ghi789jklmnopqrst";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:"),
            "case-insensitive keyword should trigger pattern, got: {result}"
        );
    }

    #[test]
    fn test_redact_sourcegraph_v3_token() {
        let config = test_config();
        let input = "sgp_1234567890abcdef_1234567890abcdef1234567890abcdef12345678";
        let result = redact_secrets(input, &config);
        assert!(
            result.contains("[REDACTED:sourcegraph-access-token-v3]"),
            "should redact SG v3 token, got: {result}"
        );
    }

    #[test]
    fn test_strip_invisible_unicode_soft_hyphen() {
        let input = "pass\u{00AD}word";
        let result = strip_invisible_unicode(input);
        assert_eq!(result, "password");
    }

    #[test]
    fn test_strip_invisible_unicode_feff_bom() {
        let input = "\u{FEFF}hello";
        let result = strip_invisible_unicode(input);
        assert_eq!(result, "hello");
    }

    #[test]
    fn test_redact_url_unreachable_else_branch() {
        let url = "notascheme_no_at_sign";
        let result = redact_url(url);
        assert_eq!(result, url);
    }

    #[test]
    fn test_redact_url_scheme_with_at_sign() {
        let url = "https://user:pass@host.com/path";
        let result = redact_url(url);
        assert!(result.contains("[REDACTED]@host.com"));
        assert!(!result.contains("user:pass"));
    }

    #[test]
    fn test_redact_builtin_pattern_no_capture_group_fallback() {
        let pat = CompiledSecretPattern {
            id: "test-no-group",
            regex: regex::Regex::new(r"SECRET[0-9]{4}").unwrap(),
            keywords: &["SECRET"],
            case_insensitive: false,
        };
        let input = "token SECRET1234 here";
        let text_check = input.to_string();
        let has_keyword = pat.keywords.iter().any(|kw| text_check.contains(kw));
        assert!(has_keyword);
        let result = pat
            .regex
            .replace_all(input, |caps: &regex::Captures| {
                if let Some(m) = caps.get(1) {
                    let full = caps.get(0).unwrap().as_str();
                    full.replace(m.as_str(), &format!("[REDACTED:{}]", pat.id))
                } else {
                    format!("[REDACTED:{}]", pat.id)
                }
            })
            .to_string();
        assert!(
            result.contains("[REDACTED:test-no-group]"),
            "should use fallback when no capture group 1, got: {result}"
        );
    }
}
