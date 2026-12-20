# Email authentication and phishing indicators

## SPF (Sender Policy Framework)
SPF is a DNS-based mechanism that lets a domain publish which mail servers are authorized to send mail for it. A receiving server compares the sending infrastructure with the domain's SPF policy. `pass` is a positive signal; `fail` or `softfail` deserves investigation. SPF alone does not prove the visible From address is legitimate, and forwarding can affect SPF results.

## DKIM (DomainKeys Identified Mail)
DKIM adds a cryptographic signature to selected message headers and body content. The receiver checks the signature using a public key published in DNS. A valid signature indicates that signed content has not been changed since signing and that the signing domain authorized the signature. It does not guarantee the sender's intent is benign.

## DMARC (Domain-based Message Authentication, Reporting and Conformance)
DMARC aligns the visible From domain with SPF and/or DKIM authenticated domains and lets domain owners publish handling and reporting policies. A DMARC failure can be a spoofing signal. A pass is useful but not a guarantee that the email is safe.

## Header checks
- `From`: displayed sender identity; can be spoofed.
- `Reply-To`: where replies are directed. A different domain from From can be suspicious.
- `Return-Path`: envelope sender used for bounce handling; differences can be legitimate but warrant context.
- `Received`: trace added by mail servers. Read the chain from bottom to top and trust only headers added by systems you control.
- `Authentication-Results`: SPF/DKIM/DMARC verdicts from a receiving system. An attacker can insert fake-looking header text before delivery, so trust the result only if it was added by your mail provider.

## Body and link indicators
- Urgent threats, account suspension, and pressure to act immediately.
- Requests for passwords, one-time codes, payment card details, or bank credentials.
- Lookalike domains, brand names embedded in unrelated domains, raw IP addresses, URL shorteners, and unusual punycode/hyphenated domains.
- Unexpected payment-account changes, gift-card requests, or unusual transfer instructions.

## Good practice
1. Hover over links without opening them; inspect the real destination.
2. Navigate to services using a saved bookmark or typed address rather than email links.
3. Verify payment changes and urgent requests using a known phone number or independent channel.
4. Report suspected phishing to your IT/security team.
5. Do not rely on a single signal. Consider sender history, context, authentication, and business process.

## Tool limitations
This training script does not perform DNS lookups, SPF/DKIM cryptographic verification, attachment scanning, URL fetching, reputation checks, or full RFC-compliant forensic analysis. It reads authentication verdict text from headers and uses configurable keyword/domain heuristics. An exported email without authentication results is marked `not stated`, not automatically failed.
