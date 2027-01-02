<!-- dotart-readme -->
<div align="center">

```
⣿⡇⠀⣼⡟⠀⠀⢠⣿⣷⠀⠀⠀⠿⢿⣿⠿⠇⠀⠸⠿⠿⣿⡿⠀⢀⣶⠟⠻⣷⡄⠀⠀⠀⠀⠀⠀⠀⢸⣿⠿⠿⣦⡀⠀⣿⡿⠿⠿⠗⠀⢿⡇⠀⠀⣿⠇⢀⣶⠟⠻⣷⡄⠀⣾⡿⠿⠿⠿⠀⢠⣾⠟⠻⣷⡄
⣿⣇⣼⡟⠀⠀⠀⣼⡇⢿⡆⠀⠀⠀⢸⣿⠀⠀⠀⠀⠀⣴⡿⠁⠀⢸⣿⠀⠀⣿⡇⠀⠀⠀⠀⠀⠀⠀⢸⣿⠀⠀⣿⡇⠀⣿⣇⣀⣀⡀⠀⠸⣿⠀⢸⡿⠀⠘⢿⣦⣄⣀⠀⠀⣿⣧⣀⣀⡀⠀⢸⣿⠀⠀⠈⠁
⣿⡏⠹⣷⡀⠀⢠⣿⣤⣼⣷⠀⠀⠀⢸⣿⠀⠀⠀⠀⣼⡟⠀⠀⠀⢸⣿⠀⠀⣿⡇⠀⠀⠀⠀⠀⠀⠀⢸⣿⠀⠀⣿⡇⠀⣿⡏⠉⠉⠁⠀⠀⢿⡆⣿⠇⠀⢀⡀⠉⠙⢻⡇⠀⣿⡏⠉⠉⠁⠀⢸⣿⠀⠀⢀⡀
⣿⡇⠀⢹⣷⠀⣼⡏⠀⠀⣿⡆⠀⣶⣾⣿⣶⡆⠀⢼⣿⣶⣶⣶⠀⠈⠿⣦⣴⡿⠃⠀⠀⠀⠀⠀⠀⠀⢸⣿⣶⣶⠟⠁⠀⣿⣷⣶⣶⡆⠀⠀⠸⣿⡿⠀⠀⠘⢿⣦⣴⡿⠃⠀⢿⣷⣶⣶⣶⠀⠘⢿⣦⣴⡿⠃
```

**Kaizo DevSec Framework (K-SEF) - Enterprise Developer Security CLI & Automated Guardrails**

`Node.js` · `Shell`

```
● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ● ○ ○ ●
```

</div>

## ● At a glance

| | |
|---|---|
| **Repo** | [kizo-88/Kaizo-DevSec-Framework-K-SEF-](https://github.com/kizo-88/Kaizo-DevSec-Framework-K-SEF-) |
| **Stack** | Node.js, Shell |

## ● Quick start

```bash
npm install
npm start
```

## ● What is where

| Path | Purpose |
|---|---|
| `.github/` | CI workflows |
| `assets/` | images and other assets |
| `package.json` | dependencies and scripts |

---

## ○ Full documentation
### Comprehensive Developer Security Architecture, SDLC Flow & Vulnerability Remediation Matrix

> **Author**: Kaizo (Software Developer)  
> **Target Audience**: Full-stack Developers, DevOps Engineers, Security Engineers  
> **Version**: 1.0.0  
> **Scope**: Secure Software Development Lifecycle (SSDLC), DAST/SAST Finding Remediation, Security Headers, Cryptography & State Management, Database Hardening, CI/CD Pipeline Gates.

---

<p align="center">
  <img src="./assets/k-sef-architecture.png" alt="Kaizo DevSec Framework (K-SEF) Architecture Pipeline" width="100%" />
</p>

---

## ⚡ Instant CLI Usage (One-Command Security)

Whenever you start a new codebase or want to audit an existing one, run the **K-SEF CLI** directly with a single command:

```bash
# 🚀 1. Scaffold security guardrails into any project (Interactive Wizard)
npx kaizo-devsec init

# 🔍 2. Audit current project for missing headers, leaked .env, & vulnerabilities
npx kaizo-devsec audit

# 🤖 2b. Use the audit as a CI gate (exit code 1 when the score is below 80)
npx kaizo-devsec audit --fail-under 80

# 🧾 2c. Machine-readable result
npx kaizo-devsec audit --json

# 🔐 3. Generate Subresource Integrity (SRI) hashes for CDN scripts
npx kaizo-devsec sri https://cdnjs.cloudflare.com/ajax/libs/axios/1.6.8/axios.min.js

# 📜 4. Instantly drop platform rules (supabase | firebase | docker | vm)
npx kaizo-devsec rules supabase
```

### 💻 One-Line Global Installation:

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/kizo-88/Kaizo-DevSec-Framework-K-SEF-/main/install.sh | bash

# Windows PowerShell
irm https://raw.githubusercontent.com/kizo-88/Kaizo-DevSec-Framework-K-SEF-/main/install.ps1 | iex
```

Once installed globally, simply run `k-sef init` in any terminal!

---

## 📊 How it scores

`audit` starts at 100 and subtracts points for each missing control. It never sends anything off your machine.

| Check | Points | Severity |
|---|---|---|
| `.env` exists but is not ignored by `.gitignore` | -25 | CRITICAL |
| No `.gitleaks.toml` | -15 | HIGH |
| No security-headers config (`src/config/security-headers.ts`, `src/middleware/security-bootstrap.ts` or `next.config.*`) | -15 | MEDIUM |
| Dockerfile runs as root | -10 | MEDIUM |
| No `.github/workflows/security-gate.yml` or `security.yml` | -10 | LOW |
| No `SECURITY.md` | -5 | LOW |
| `package.json` has dependencies but no lockfile | -5 | MEDIUM |
| A dependency is pinned to `*` or `latest` | -5 | MEDIUM |

Grades: 90 and above is A+, 75 to 89 is B, 60 to 74 is C, below 60 is F.

## 🤖 Use it in GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: kizo-88/Kaizo-DevSec-Framework-K-SEF-@v1
  with:
    fail-under: 80   # fail the job below this score (0 never fails)
```

Or without the action: `npx kaizo-devsec audit --fail-under 80`.

---

## 📑 Table of Contents

1. [Instant CLI Usage](#-instant-cli-usage-one-command-security)
2. [Executive Summary & Security Philosophy](#-executive-summary--security-philosophy)
3. [Framework Architecture & 7-Phase SDLC Flow](#-framework-architecture--7-phase-sdlc-flow)
4. [Vulnerability & Finding Matrix Overview](#-vulnerability--finding-matrix-overview)
5. [Directory & Documentation Structure](#-directory--documentation-structure)
6. [Quick Start & Developer Daily Workflow](#-quick-start--developer-daily-workflow)

---

## 🎯 Executive Summary & Security Philosophy

The **Kaizo DevSec Framework (K-SEF)** is engineered to bridge the gap between abstract cybersecurity policies and concrete developer-level execution. Security is not an afterthought or an obstacle at the end of a sprint—it is built into every architectural decision, commit, pull request, and deployment.

### Core Principles

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                            KAIZO DEVSEC PILLARS                             │
├───────────────────┬───────────────────┬──────────────────┬──────────────────┤
│ 1. Shift-Left     │ 2. Defense in     │ 3. Zero Trust &  │ 4. Deterministic │
│    Validation     │    Depth          │    Least Priv.   │    Remediation   │
│                   │                   │                  │                  │
│ Validate code,    │ Never rely on a   │ Never expose     │ Fix root causes  │
│ secrets, & deps   │ single control    │ services or data │ (CWEs) with      │
│ before git commit │ (CSP + SRI + CORS │ by default; gate │ repeatable code  │
│ and in CI builds. │ + Strict Headers).│ all network I/O. │ patterns.        │
└───────────────────┴───────────────────┴──────────────────┴──────────────────┘
```

---

## 🔄 Framework Architecture & 7-Phase SDLC Flow

```mermaid
flowchart TD
    subgraph Phase1["1. Requirements & Threat Model"]
        A1[User Stories & Arch] --> A2[STRIDE Threat Modeling]
        A2 --> A3[Security Acceptance Criteria]
    end

    subgraph Phase2["2. Secure Design & Architecture"]
        B1[Auth & AuthZ Architecture] --> B2[CORS / Cookie / Storage Strategy]
        B2 --> B3[Database & Network Isolation]
    end

    subgraph Phase3["3. Secure Coding (IDE / Pre-Commit)"]
        C1[Pre-Commit Secret Scanning] --> C2[Linting & Safe Coding Idioms]
        C2 --> C3[SRI Hashing for Client Assets]
    end

    subgraph Phase4["4. CI/CD Security Pipeline"]
        D1[Git Push / PR] --> D2[SAST & Secret Scanning - Gitleaks/Semgrep]
        D2 --> D3[SCA - Dependency Scanning]
        D3 --> D4[Container & IaC Scanning]
    end

    subgraph Phase5["5. Automated Testing & DAST Gates"]
        E1[Staging Deployment] --> E2[OWASP ZAP / DAST Automated Scans]
        E2 --> E3[Header & Cookie Verifications]
    end

    subgraph Phase6["6. Secure Deployment & Hardening"]
        F1[Nginx / Cloudflare Edge Hardening] --> F2[Database Firewall & Daemon Isolation]
        F2 --> F3[HSTS / CSP / Anti-Clickjacking Delivery]
    end

    subgraph Phase7["7. Runtime Monitoring & Caching"]
        G1[Cache-Control Verification] --> G2[WAF & Rate Limiting]
        G2 --> G3[Audit Logging & Incident Response]
    end

    Phase1 --> Phase2 --> Phase3 --> Phase4 --> Phase5 --> Phase6 --> Phase7
```

---

## 📊 Vulnerability & Finding Matrix Overview

| CWE | Vulnerability / Finding Description |
| :--- | :--- |
| `CWE-798` | Hardcoded Administrative Credentials in Client Assets |
| `CWE-284` | Public Exposure of Relational Database Daemon |
| `CWE-89` | SQL Injection (SQLi) - Unparameterized Queries |
| `CWE-79` | Cross-Site Scripting (XSS) - Reflected, Stored, DOM XSS |
| `CWE-78` | OS Command Injection - Shell Command Execution Flaws |
| `CWE-918` | Server-Side Request Forgery (SSRF) - Unvalidated External URL Fetches |
| `CWE-22` / `CWE-23` | Path Traversal - Arbitrary File System Read/Write |
| `CWE-639` / `CWE-862` | Broken Object Level Authorization (BOLA / IDOR) |
| `CWE-264` / `CWE-942` | Cross-Domain Misconfiguration (CORS) |
| `CWE-345` | Sub Resource Integrity (SRI) Attribute Missing |
| `CWE-693` | Content Security Policy (CSP) Header Not Set |
| `CWE-1021` | Missing Anti-clickjacking Header (X-Frame-Options / frame-ancestors) |
| `CWE-352` | Absence of Anti-CSRF Tokens |
| `CWE-384` | Session Fixation - Reusing Session Tokens Post-Login |
| `CWE-598` | Session ID & Sensitive Information in URL Query Strings |
| `CWE-1321` | Prototype Pollution - Object Prototype Hijacking |
| `CWE-362` | Race Conditions - Concurrent Execution / Financial Balance Exploits |
| `CWE-327` / `CWE-312` | Broken Cryptography & Plaintext Password Storage |
| `CWE-1333` | Regular Expression Denial of Service (ReDoS) |
| `CWE-943` | NoSQL Injection - MongoDB Query Operator Injection |
| `CWE-601` | Open URL Redirection to Untrusted Sites |
| `CWE-1426` | LLM Prompt Injection & Untrusted Prompt Boundary Bypass |
| `CWE-319` | Strict-Transport-Security (HSTS) Header Not Set |
| `CWE-693` | X-Content-Type-Options Header Missing (MIME Sniffing) |
| `CWE-201` | Big Redirect Detected (Sensitive Information Leak in 3xx Body) |
| `CWE-1275` | Cookie with SameSite Attribute None / Missing SameSite |
| `CWE-1004` | Cookie No HttpOnly Flag |
| `CWE-497` | Timestamp Disclosure - Unix Internal System Clocks |
| `CWE-829` | Cross-Domain JavaScript Source File Inclusion |
| `CWE-311` | HTTPS Content Available via Plaintext HTTP |
| `CWE-798` | Exposure of Firebase Web API Key |
| `CWE-359` | Information Disclosure - Sensitive Information in Browser localStorage |
| `CWE-525` | Retrieved from Cache & Re-examine Cache-control Directives |
| `CWE-565` | Loosely Scoped Cookie |
| — | Session Management Response Identified |
| — | User Agent Fuzzer Noise |

---

## 📁 Directory & Documentation Structure

```
.DevSecurity Framework/
├── README.md                                  # [THIS FILE] Core Blueprint & Navigation
├── 01-sdlc-security-flow/
│   ├── secure-sdlc-flow.md                    # Detailed 7-Phase Flow & Decision Gates
│   ├── threat-modeling-guide.md               # STRIDE Threat Modeling & Risk Scoring
│   └── cicd-security-gates.md                 # CI/CD Automated Pipelines (GitHub Actions/GitLab)
├── 02-vulnerability-matrix/
│   ├── vulnerability-catalog.md               # Complete Catalog of CWEs, CVSS, and Fixes
│   ├── advanced-cwe-playbooks.md              # Deep Dive: SQLi, XSS, Command Injection, SSRF, Path Traversal, ReDoS, BOLA
│   ├── critical-and-high-playbooks.md         # Deep Dive: CWE-798 & CWE-284 (DB & Hardcoded Secrets)
│   ├── medium-severity-playbooks.md           # Deep Dive: CORS, SRI, CSP, Clickjacking, CSRF, URL Session
│   ├── low-severity-playbooks.md              # Deep Dive: HSTS, Nosniff, Big Redirect, Cookies, Timestamps
│   └── informational-and-hygiene.md           # Deep Dive: Firebase Keys, localStorage, Caching, Scoping
├── 03-implementation-code/
│   ├── security-headers/
│   │   ├── nginx.conf                         # Hardened Nginx Production Config
│   │   ├── express-fastify-helmet.js          # Node.js / Express / Fastify Security Middleware
│   │   └── nextjs-security-headers.ts         # Next.js Modern App Router Config
│   ├── cookie-and-session/
│   │   └── session-cookie-config.ts           # Enterprise Secure Cookie & CSRF Utility
│   ├── database-hardening/
│   │   └── db-network-hardening.md            # PostgreSQL / MySQL / MongoDB Zero-Exposure Guide
│   └── client-security/
│       ├── safe-storage.ts                    # In-Memory & Encrypted Session Client Storage
│       └── sri-generator.sh                   # Automated SRI Subresource Integrity Generator
├── 04-checklists-and-playbooks/
│   ├── developer-pr-security-checklist.md     # Kaizo's Daily PR & Review Security Checklist
│   └── dast-zap-triage-guide.md               # OWASP ZAP & Scanner Triage Playbook
├── 05-automation-and-rules/
│   └── .gitleaks.toml                         # Pre-commit & CI Secret Scanning Rules
├── 06-new-project-bootstrap/
│   ├── new-project-security-starter-kit.md    # Day-0 Setup, Pre-Commit, Env Validation & Dockerfile
│   └── starter-templates/
│       ├── .env.example                       # Base environment variable template
│       ├── .gitignore                         # Secure baseline ignore file
│       └── security-bootstrap.ts              # Drop-in Node/Express/Next security initializer
├── 07-system-archetypes-focus/
│   └── system-types-security-blueprint.md     # Deep Dives for SaaS, E-Commerce, APIs, SPAs, AI/LLMs, Admin & WebSockets
├── 08-platform-security-modules/
│   ├── supabase-security-playbook.md          # Supabase RLS, Anon vs Service Role, Storage & Functions
│   ├── supabase-rls-templates.sql             # Battle-tested Supabase Postgres RLS SQL Policies
│   ├── firebase-security-playbook.md          # Firestore, Storage Rules, App Check & GCP API Key Hardening
│   ├── firestore.rules                        # Production Firestore Security Rules Template
│   ├── storage.rules                          # Production Firebase Storage Security Rules Template
│   ├── vm-linux-hardening-playbook.md         # Linux VM Hardening (SSH, UFW, Fail2ban, Sysctl, Docker)
│   └── vm-hardening-script.sh                 # One-click Ubuntu/Debian VM Automated Hardening Script
└── 09-framework-improvements-roadmap/
    └── framework-evolution-roadmap.md         # Strategic Enhancements: SBOM, Sigstore, Vault, eBPF & AI Guardrails
```

---

## ⚡ Quick Start & Developer Daily Workflow

As a software developer (Kaizo), follow this 5-step daily rhythm:

1. **Starting a new project (Day 0)**: Copy the baseline files from [`06-new-project-bootstrap/`](file:///d:/.Code/CyberSec/.DevSecurity%20Framework/06-new-project-bootstrap/new-project-security-starter-kit.md).
2. **Review System-Specific Focus**: Check the specialized checklist in [`07-system-archetypes-focus/`](file:///d:/.Code/CyberSec/.DevSecurity%20Framework/07-system-archetypes-focus/system-types-security-blueprint.md) (e.g., Multi-Tenant SaaS RLS, E-Commerce PCI/Webhook signatures, AI Prompt Injection/RAG ACLs).
3. **While writing code**: Apply the secure coding templates (`03-implementation-code/`). Never store secrets in client code or sensitive tokens in `localStorage`.
4. **Before opening PR**: Run local secret scanning (`gitleaks protect --staged`) and check the [Developer PR Security Checklist](04-checklists-and-playbooks/developer-pr-security-checklist.md).
5. **Before Production Release**: Verify all automated DAST findings against the [DAST Triage Guide](04-checklists-and-playbooks/dast-zap-triage-guide.md).

