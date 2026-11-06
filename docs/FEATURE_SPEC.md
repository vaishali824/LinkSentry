# LinkSentry URL-Only Feature Specification

**Scope:** deterministic lexical extraction from one raw URL string. The extractor does not fetch the URL, resolve names, open sockets, access WHOIS/RDAP, inspect HTML, or consult live reputation services. Features are observable string properties and are not a safety verdict.

## Parsing and output contract

- `extract_features(url: str) -> dict[str, float | int | bool]` always returns the same fixed schema. Malformed inputs return `parse_failed=True` with structural defaults; the raw character length is retained when the input is a string.
- Only explicit `http` and `https` URLs with an authority and host are parsed. Empty input, missing schemes, unsupported schemes, control/whitespace characters, malformed ports/brackets, ambiguous backslashes in the authority, and URLs longer than 65,536 characters are parse failures.
- `hostname_length` uses the parser's hostname text without IPv6 brackets. URL and component lengths count Python Unicode code points, not encoded bytes.
- The extractor imports the same offline `tldextract` extractor and bundled PSL snapshot used by the split tooling: `tldextract 5.3.0`, snapshot `2025-04-07_15-51-09_UTC`, SHA-256 `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38`, private suffixes enabled, network fetching disabled.
- Counts named as raw URL counts include the entire input string, including the scheme and separators. A malformed URL has zero structural features (except `url_length`) rather than partially trusted parse results.

## Feature definitions

| Feature | Definition | Why it may matter | Limitations |
|---|---|---|---|
| `url_length` | Number of Unicode code points in the raw URL string. | Very long URLs can carry nested or obfuscated content. | Long legitimate URLs are common; length alone is not a threat signal. |
| `hostname_length` | Number of code points in the parsed hostname, without IPv6 brackets. | Unusually long hosts can indicate nested labels or obfuscation. | Long internationalized names and legitimate service hosts occur. |
| `path_length` | Character count of the parsed path; excludes query and fragment. | Path structure may carry routing or lure text. | Applications can use long legitimate paths and opaque identifiers. |
| `query_length` | Character count of the parsed query; excludes the leading `?`. | Long query strings may contain tracking or redirect parameters. | Many benign applications use long signed or encoded queries. |
| `dot_count` | Number of `.` characters in the full raw URL. | Many dots can reflect nested host labels or encoded-looking structures. | Counts dots in every component; it does not mean subdomain count. |
| `hyphen_count` | Number of `-` characters in the full raw URL. | Hyphen-heavy text can be used in generated or lookalike names. | Hyphens are normal in names, paths, and identifiers. |
| `digit_count` | Number of Unicode characters for which `str.isdigit()` is true in the URL. | Numeric-heavy strings can appear in generated URLs or IP-like forms. | Unicode digits and benign IDs contribute; this is not restricted to ASCII digits. |
| `subdomain_count` | Number of labels in the PSL-derived subdomain before the registrable domain; 0 for IPs or unrecognized suffixes. | Deep subdomains can obscure the registrable domain. | Shared hosting/private suffix policy changes the boundary; label depth is not maliciousness. |
| `at_sign_count` | Number of `@` characters in the full URL. | Userinfo can make a trusted-looking string precede the actual host. | `@` may occur in path/query text; use `userinfo_present` for authority interpretation. |
| `double_slash_count` | Number of literal `//` substrings in the full URL. | Repeated separators can be associated with confusing or nested strings. | A normal `http(s)://` URL already contributes one. |
| `percent_sign_count` | Number of literal `%` characters in the full URL. | Percent encoding can obscure visible delimiters or text. | Includes malformed escapes and counts signs, not decoded bytes. |
| `equals_count` | Number of `=` characters in the full URL. | Often indicates query assignments. | Can occur in paths or fragments and is common in legitimate URLs. |
| `ampersand_count` | Number of `&` characters in the full URL. | Often separates query components. | Can occur outside the query and is common in legitimate URLs. |
| `question_mark_count` | Number of `?` characters in the full URL. | A query delimiter or repeated question marks may be notable. | Counts raw characters, including any in path/query text; not a URL validity test. |
| `underscore_count` | Number of `_` characters in the full URL. | May characterize generated or obfuscated strings. | Common in application paths and identifiers. |
| `host_is_ip` | True for a standard IP literal or a hostname that matches a documented decimal/hex/octal legacy-IP-looking syntax. | Numeric host forms can be interpreted differently by URL consumers. | Legacy forms are lexical heuristics only; no browser-specific resolution is attempted. |
| `host_is_ipv4` | True when `ipaddress.ip_address()` recognizes the hostname as standard IPv4. | IP-literal URLs bypass ordinary DNS naming. | Does not establish destination ownership or reachability. |
| `host_is_ipv6` | True when `ipaddress.ip_address()` recognizes the hostname as standard IPv6. | IPv6 literals can be visually difficult to inspect. | Does not validate routing or destination safety. |
| `host_is_noncanonical_ip_like` | True if decimal, hexadecimal, or octal legacy-IP-looking syntax is detected after standard IP parsing. | Flags numeric forms that may be interpreted as addresses by some clients. | Parser/browser handling differs; the flag does not claim what a browser will resolve. |
| `host_ip_decimal_form` | True for a bounded single decimal integer or a noncanonical dotted decimal host pattern. | Some URL consumers accept integer or abbreviated IPv4 forms. | Heuristic; not a canonical address parser. |
| `host_ip_hex_form` | True for a hexadecimal `0x` host or dotted `0x` components. | Some legacy parsers accept hexadecimal address notation. | Heuristic; not a resolution result. |
| `host_ip_octal_form` | True for dotted octal-looking components with a leading zero. | Some legacy parsers accept octal address components. | Heuristic; strings such as invalid octal digits may still be flagged only by related numeric patterns. |
| `host_has_punycode` | True if a hostname label begins with `xn--`, case-insensitively. | Indicates an ASCII-compatible IDN encoding. | Punycode is legitimate; Unicode homographs may not use a visible `xn--` input form. |
| `host_has_non_ascii` | True if the parsed hostname contains any code point above ASCII. | Highlights Unicode hostname text that may contain visually confusable characters. | Does not detect confusability or normalize Unicode equivalence. |
| `scheme_is_https` | True only when the parsed scheme is `https`. | Records a transport-scheme choice. | HTTPS does **not** imply legitimacy, safe content, valid identity, or a trusted destination. |
| `percent_escape_count` | Count of valid `%HH` triplets in the full URL, case-insensitive. | Percent-encoded bytes may obscure text and delimiters. | Does not decode or infer server-side interpretation. |
| `percent_encoding_ratio` | Valid `%HH` triplet count divided by raw URL character length; 0 for empty input. | Normalizes the escape count by string size. | Character-based ratio, not byte coverage or semantic obfuscation. |
| `malformed_percent_escape_count` | Count of `%` characters not followed by two hexadecimal digits. | Malformed escapes may trigger parser differences. | A parser may preserve malformed text; count is lexical only. |
| `query_parameter_count` | Count of non-empty `&`-separated components in the parsed query; 0 when absent/empty. | Many query components may encode redirects, tokens, or tracking. | Repeated keys count separately; semicolon separators are not treated as `&`; order is ignored. |
| `host_shannon_entropy` | Shannon entropy in bits per character over the lowercased parsed hostname. | High character diversity can characterize generated labels. | Length and character distribution are not intent; short labels make estimates unstable. |
| `url_shannon_entropy` | Shannon entropy in bits per character over the raw URL. | Summarizes character diversity in the full string. | Components have different normal distributions; query tokens can dominate. |
| `non_default_port_present` | True when an explicit parsed port differs from HTTP 80 or HTTPS 443. | Unusual ports can be relevant to manual inspection. | Legitimate applications use non-default ports; no connection is attempted. |
| `userinfo_present` | True if the authority contains `@`, including empty userinfo. | `trusted.example@attacker.example` can visually mislead. | Userinfo can have legitimate uses; display parsing must still identify the actual hostname. |
| `tld_in_suspicious_snapshot` | True when the final label of the PSL suffix is in `config/suspicious_tlds.json`. | Adds a fixed, reviewable TLD-context indicator. | This config snapshots Spamhaus' top 20 TLDs associated with observed botnet C&C domains for Jul–Dec 2025; that is not a phishing list or a per-domain verdict. It includes common `.com` and `.net`, so it is deliberately a weak, potentially broad feature. |
| `brand_token_in_subdomain_or_path` | True when an exact configured brand token occurs in a PSL subdomain label or path token. | A brand word outside its registrable domain can merit closer inspection. | Legitimate paths/subdomains may contain these words; exact matching misses spelling and visual variants. |
| `brand_token_in_registrable_domain` | True when an exact configured brand token occurs in the registrable domain's domain label (not its suffix). | Records whether the brand-like token is in the registered name itself. | A token match does not prove ownership or impersonation. |
| `brand_token_off_domain_count` | Number of distinct configured brand tokens found in subdomain labels or path tokens. | Indicates how many known tokens appear outside the registrable name. | Repeated occurrences count once; no context or trademark relation is inferred. |
| `brand_token_registrable_domain_count` | Number of distinct configured brand tokens found in the registrable domain label. | Distinguishes tokens located in the registered name from path/subdomain text. | Same tokenization limitations; the list is small and manually curated. |
| `parse_failed` | True if input is empty, non-string, over 65,536 characters, contains whitespace/control characters, lacks an explicit supported scheme/host, or has malformed authority/port syntax. | Makes parser limits explicit to downstream code. | It records this implementation's narrow grammar, not standards compliance. Parse failure defaults can hide other lexical signals. |

## Static heuristic configuration

- `config/suspicious_tlds.json` is an offline snapshot of the top 20 TLDs in Spamhaus' *Botnet Threat Update, July–December 2025*, table “Most abused top-level domains - number of domains.” Source: [Spamhaus Botnet Threat Update Jul–Dec 2025](https://content.spamhaus.org/30bc0262-14ee-42d9-93bb-31985ef89497.pdf). Spamhaus describes observed botnet C&C domains, not phishing. This list is historical and has no runtime refresh.
- `config/brand_tokens.json` is a small manually curated LinkSentry list used for examples and tests. No external lookups are made. It is not a complete list of brands or an identity/reputation database.
- Both flags are ordinary features. No URL is classified as malicious because either flag is set.

## Signals not reliably available from URL text alone

The extractor cannot establish current DNS answers, IP ownership/reputation, domain registration age or registrant identity, certificate validity or TLS configuration, redirects/final destination, live availability, page content/DOM/scripts, server behavior, downloaded payloads, account context, user intent, brand authorization, campaign linkage, or current threat-feed status. These require external evidence or visiting content and are outside this offline feature module.
