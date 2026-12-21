# TryHackMe — SOC Level 1: Phishing Analysis

## 1. Phishing Fundamentals
Core areas covered in email triage:
- Email addresses & spoofing
- Email delivery flow
- Email headers
- Email body analysis
- Types of phishing

## 2. Phishing Emails in Action

### Common Lure Scenarios
- **Cancel your order** — investigate shortened URLs using tools like **WhereGoes**
- **Track your package** — check for hyperlink tracking
- **Download document** — inspect links and attachments before opening

### Key Red Flags
- Spoofed email address
- Sense of urgency
- Brand impersonation
- Poor grammar and typos
- Suspicious attachments
- Recipient is **BCC'd**

## 3. Analysis Workflow & Tools

### Artifact Categories
- **Header artifacts**
- **Body analysis**

### Investigation Tools
| Tool / Command | Purpose |
| :--- | :--- |
| **MessageHeader** / **Message Header Analyzer** | Analyze email headers and delivery hops |
| **IPinfo** | Inspect sender IP details |
| **URLScan.io** | Scan and inspect suspicious URLs |
| **IP & Domain Reputation Center** | Check IP and domain reputation |
| **URL extraction tool** | Extract embedded links from email bodies |
| **CyberChef** | Decode, parse, and transform artifacts |
| **`sha256sum`** | Generate file hashes for attachments |
| **VirusTotal** | Check file hashes, URLs, IPs, and domains (high-priority triage tool) |

### Malware Sandboxes
- **ANY.RUN**
- **Hybrid Analysis**
- **Joe Sandbox**

### All-in-One Analysis
- **PhishTool** — integrates with **VirusTotal** and helps document investigation findings

## 4. Phishing Prevention

### Email Authentication Protocols
- **SPF (Sender Policy Framework)**
  - Used to authenticate the sender of an email (`pass` / `fail` / `reject`)
  - Checkers: **SPF Surveyor**, **Google Admin Toolbox Messageheader**
- **DKIM (DomainKeys Identified Mail)**
  - Example DNS record: `v=DKIM1; k=rsa; p=<public_key>`
- **DMARC (Domain-based Message Authentication, Reporting & Conformance)**
  - Example DNS record: `v=; p=; rua=`
  - Checker: **Domain Checker**
- **S/MIME (Secure/Multipurpose Internet Mail Extensions)**

### Technical Defenses
- Email filtering
- Secure Email Gateways (SEGs)
- Link rewriting
- Sandboxing

### User-Facing Tools & Training
- Trust and warning indicators
- Phishing reporting mechanisms
- User awareness training
- Phishing simulation exercises
