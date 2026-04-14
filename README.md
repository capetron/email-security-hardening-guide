# Email Security Hardening Guide

A comprehensive email security checklist with real DNS record examples for SPF, DKIM, DMARC, MTA-STS, BIMI, and DANE configuration. Covers anti-phishing, anti-spoofing, and email authentication hardening for organizations of all sizes.

## Table of Contents

- [Why Email Security Matters](#why-email-security-matters)
- [SPF (Sender Policy Framework)](#spf-sender-policy-framework)
- [DKIM (DomainKeys Identified Mail)](#dkim-domainkeys-identified-mail)
- [DMARC (Domain-based Message Authentication)](#dmarc-domain-based-message-authentication)
- [MTA-STS (Mail Transfer Agent Strict Transport Security)](#mta-sts-mail-transfer-agent-strict-transport-security)
- [BIMI (Brand Indicators for Message Identification)](#bimi-brand-indicators-for-message-identification)
- [DANE (DNS-based Authentication of Named Entities)](#dane-dns-based-authentication-of-named-entities)
- [Anti-Phishing Controls](#anti-phishing-controls)
- [Anti-Spoofing Controls](#anti-spoofing-controls)
- [Microsoft 365 Email Security](#microsoft-365-email-security)
- [Google Workspace Email Security](#google-workspace-email-security)
- [Email Security Audit Checklist](#email-security-audit-checklist)
- [About Petronella Technology Group](#about-petronella-technology-group)

## Why Email Security Matters

Email remains the primary attack vector for phishing, business email compromise (BEC), and malware delivery. Over 90% of cyberattacks start with a phishing email. BEC attacks alone caused over $2.7 billion in losses in a single year according to FBI IC3 reports.

Proper email authentication prevents domain spoofing, improves deliverability, and protects your organization's reputation. This guide walks through each layer of email security with real configuration examples.

## SPF (Sender Policy Framework)

SPF tells receiving mail servers which IP addresses and hosts are authorized to send email on behalf of your domain.

### How SPF Works

1. You publish a TXT record in DNS listing authorized senders
2. Receiving servers check the sending IP against your SPF record
3. Messages from unauthorized IPs fail SPF validation

### SPF Record Examples

**Basic SPF for Microsoft 365:**
```dns
example.com.  TXT  "v=spf1 include:spf.protection.outlook.com -all"
```

**SPF for Google Workspace:**
```dns
example.com.  TXT  "v=spf1 include:_spf.google.com -all"
```

**SPF with multiple senders (M365 + Mailchimp + custom server):**
```dns
example.com.  TXT  "v=spf1 include:spf.protection.outlook.com include:servers.mcsv.net ip4:203.0.113.25 -all"
```

### SPF Best Practices

- [ ] Use `-all` (hard fail) instead of `~all` (soft fail) once you have confirmed all legitimate senders
- [ ] Keep DNS lookups under 10 (SPF has a 10-lookup limit)
- [ ] Use `include:` for third-party services rather than listing individual IPs
- [ ] Do not use the `ptr` mechanism (deprecated and slow)
- [ ] Audit SPF records quarterly to remove decommissioned services
- [ ] Use an SPF flattening tool if you approach the 10-lookup limit

### Checking Your SPF Record

```bash
# Query SPF record
dig +short TXT example.com | grep spf

# Test SPF lookup count
nslookup -type=txt example.com
```

## DKIM (DomainKeys Identified Mail)

DKIM adds a cryptographic signature to outgoing emails, allowing receivers to verify the message was not altered in transit and was sent from an authorized system.

### How DKIM Works

1. Your mail server signs outgoing messages with a private key
2. The public key is published as a DNS TXT record
3. Receiving servers verify the signature against the public key

### DKIM DNS Record Example

```dns
selector1._domainkey.example.com.  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2K..."
```

### DKIM Best Practices

- [ ] Use 2048-bit RSA keys minimum (1024-bit keys can be cracked)
- [ ] Rotate DKIM keys annually
- [ ] Sign with a domain-specific selector (e.g., `selector1._domainkey.example.com`)
- [ ] Enable DKIM for all sending sources (primary mail, marketing platforms, transactional email)
- [ ] Test DKIM signatures using [mail-tester.com](https://www.mail-tester.com/) or `dkimvalidator.com`

### Verifying DKIM

```bash
# Check DKIM record for Microsoft 365
dig +short TXT selector1._domainkey.example.com

# Check DKIM record for Google Workspace
dig +short TXT google._domainkey.example.com
```

## DMARC (Domain-based Message Authentication)

DMARC builds on SPF and DKIM by telling receiving servers what to do when authentication fails and where to send reports.

### How DMARC Works

1. Receiving server checks SPF and DKIM alignment
2. If both fail, the DMARC policy determines the action (none, quarantine, reject)
3. Aggregate and forensic reports are sent to specified addresses

### DMARC Record Examples

**Monitoring mode (start here):**
```dns
_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc-reports@example.com; ruf=mailto:dmarc-forensics@example.com; pct=100"
```

**Quarantine mode (after monitoring shows clean results):**
```dns
_dmarc.example.com.  TXT  "v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@example.com; pct=100"
```

**Reject mode (full enforcement):**
```dns
_dmarc.example.com.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com; pct=100; adkim=s; aspf=s"
```

### DMARC Implementation Roadmap

| Phase | Policy | Duration | Purpose |
|-------|--------|----------|---------|
| 1 | `p=none` | 2-4 weeks | Monitor and identify all legitimate senders |
| 2 | `p=quarantine; pct=25` | 2 weeks | Quarantine 25% of failing messages |
| 3 | `p=quarantine; pct=100` | 2 weeks | Quarantine all failing messages |
| 4 | `p=reject` | Ongoing | Reject all unauthenticated messages |

### DMARC Best Practices

- [ ] Start with `p=none` and analyze reports before enforcing
- [ ] Use a DMARC report analyzer (e.g., Postmark, Valimail, dmarcian) to parse XML reports
- [ ] Set `adkim=s` and `aspf=s` for strict alignment once all senders are compliant
- [ ] Configure `rua` for aggregate reports and `ruf` for forensic reports
- [ ] Apply DMARC to all domains you own, including parked domains
- [ ] Parked domains should use `v=DMARC1; p=reject; rua=mailto:dmarc@example.com`

## MTA-STS (Mail Transfer Agent Strict Transport Security)

MTA-STS forces sending servers to use TLS when delivering mail to your domain, preventing TLS downgrade attacks and man-in-the-middle interception.

### MTA-STS Setup

**Step 1: Create the policy file at `https://mta-sts.example.com/.well-known/mta-sts.txt`:**
```
version: STSv1
mode: enforce
mx: mail.example.com
mx: *.example.com
max_age: 604800
```

**Step 2: Publish the DNS record:**
```dns
_mta-sts.example.com.  TXT  "v=STSv1; id=20260401T000000"
```

**Step 3: Enable TLS reporting (TLS-RPT):**
```dns
_smtp._tls.example.com.  TXT  "v=TLSRPTv1; rua=mailto:tls-reports@example.com"
```

### MTA-STS Best Practices

- [ ] Start with `mode: testing` before switching to `mode: enforce`
- [ ] Update the `id` value in the DNS record whenever you change the policy file
- [ ] Ensure all MX hosts have valid TLS certificates
- [ ] Configure TLS-RPT to receive delivery failure notifications

## BIMI (Brand Indicators for Message Identification)

BIMI displays your brand logo next to authenticated emails in supported mail clients (Gmail, Apple Mail, Yahoo).

### BIMI Requirements

1. DMARC policy must be `p=quarantine` or `p=reject`
2. Logo must be in SVG Tiny PS format
3. A Verified Mark Certificate (VMC) is recommended for Gmail display

### BIMI DNS Record

```dns
default._bimi.example.com.  TXT  "v=BIMI1; l=https://example.com/brand/logo.svg; a=https://example.com/brand/vmc.pem"
```

## DANE (DNS-based Authentication of Named Entities)

DANE uses DNSSEC to associate TLS certificates with your mail server, providing an alternative to traditional certificate authorities.

### DANE Record Example

```dns
_25._tcp.mail.example.com.  TLSA  3 1 1 abc123def456...
```

### DANE Requirements

- [ ] DNSSEC must be enabled for your domain
- [ ] TLSA records must match the certificate on your mail server
- [ ] Monitor TLSA records for expiration alongside certificate renewal

## Anti-Phishing Controls

- [ ] **Enable Safe Links** -- URL rewriting and time-of-click verification (M365 Defender)
- [ ] **Enable Safe Attachments** -- Sandbox detonation for email attachments
- [ ] **External sender tagging** -- Add [EXTERNAL] tags or banners to emails from outside the organization
- [ ] **Display name spoofing protection** -- Alert on emails where the display name matches an executive but the address does not
- [ ] **Homoglyph detection** -- Block or flag emails from domains using lookalike characters
- [ ] **QR code phishing detection** -- Scan QR codes in email bodies and attachments
- [ ] **Link preview disabled** -- Prevent automatic URL fetching that may trigger malicious payloads
- [ ] **Report phishing button** -- Deploy a one-click phishing report button in all email clients

## Anti-Spoofing Controls

- [ ] **SPF, DKIM, and DMARC fully deployed** -- All three must be in place for effective anti-spoofing
- [ ] **Reject policy on all domains** -- Including parked and inactive domains
- [ ] **Inbound DMARC enforcement** -- Configure your mail gateway to honor DMARC reject policies from other senders
- [ ] **Lookalike domain monitoring** -- Use a domain monitoring service to detect typosquatting
- [ ] **Mail flow rules for impersonation** -- Block or quarantine emails impersonating executives or partners
- [ ] **Null MX for non-mail domains** -- Publish `example.com. MX 0 .` for domains that should never receive email

## Microsoft 365 Email Security

- [ ] Enable Microsoft Defender for Office 365 (Plan 2 recommended)
- [ ] Configure anti-phishing policies with mailbox intelligence
- [ ] Enable Safe Links for email, Teams, and Office apps
- [ ] Enable Safe Attachments with dynamic delivery
- [ ] Configure outbound spam policies with sending limits
- [ ] Enable audit logging for all mailbox activities
- [ ] Restrict mail forwarding rules (block auto-forwarding to external addresses)
- [ ] Configure connection filtering with IP allow/block lists

## Google Workspace Email Security

- [ ] Enable advanced phishing and malware protection in Admin Console
- [ ] Configure enhanced pre-delivery message scanning
- [ ] Enable security sandbox for attachments
- [ ] Restrict external email forwarding
- [ ] Enable Gmail confidential mode for sensitive communications
- [ ] Configure compliance rules for DLP (credit card numbers, SSNs)
- [ ] Enable email delegation audit logging

## Email Security Audit Checklist

| Control | Status | Priority |
|---------|--------|----------|
| SPF record with `-all` | | Critical |
| DKIM enabled for all senders | | Critical |
| DMARC at `p=reject` | | Critical |
| MTA-STS enforced | | High |
| TLS-RPT configured | | Medium |
| BIMI with VMC | | Low |
| External sender tagging | | High |
| Safe Links / URL protection | | High |
| Safe Attachments / sandbox | | High |
| Phishing report button deployed | | High |
| Auto-forwarding restricted | | Critical |
| Lookalike domain monitoring | | Medium |
| Parked domains with reject policy | | High |

## Additional Resources

- [Google DMARC Setup Guide](https://support.google.com/a/answer/2466580)
- [Microsoft 365 Email Authentication](https://learn.microsoft.com/en-us/microsoft-365/security/office-365-security/email-authentication-about)
- [MTA-STS RFC 8461](https://www.rfc-editor.org/rfc/rfc8461)
- [BIMI Group](https://bimigroup.org/)

## Contributing

Contributions are welcome. Please open an issue or submit a pull request with improvements, additional configurations, or corrections.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

## Professional IT Security Services

Need expert help hardening your email security? **Petronella Technology Group** provides:

- [Managed IT Services](https://petronellatech.com/managed-it-services/) - 24/7 monitoring and management
- [Cybersecurity Assessments](https://petronellatech.com/cybersecurity-assessment/) - Comprehensive security audits
- [Network Security](https://petronellatech.com/cybersecurity/network-security/) - Firewall, IDS/IPS, segmentation
- [AI-Powered Security](https://petronellatech.com/ai/ai-services/) - Next-gen threat detection

**Petronella Technology Group** is a CMMC-RP certified cybersecurity firm in Raleigh, NC. [Contact us](https://petronellatech.com/contact-us/) or call (919) 348-4912.

## About Petronella Technology Group

This guide is maintained by [Petronella Technology Group, Inc.](https://www.petronellatech.com/) -- a cybersecurity and IT services firm specializing in email security, compliance (CMMC, HIPAA, SOC 2, NIST), and managed IT for businesses across the United States.

- Website: [https://www.petronellatech.com](https://www.petronellatech.com/)
- Book a consultation: [https://book.petronella.ai](https://book.petronella.ai/)
- Phone: [(919) 348-4912](tel:9193484912)
- LinkedIn: [Petronella Technology Group](https://www.linkedin.com/company/petronella-computer-consultants-inc-)
