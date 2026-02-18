

# Penetration Test Report


## test-report-with-findings


**Report Generated:** 2026-02-15T01:16:08.506368
**Report Version:** 1.0

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Engagement Metadata](#engagement-metadata)
3. [Scope](#scope)
4. [Methodology](#methodology)
5. [Findings Summary](#findings-summary)
6. [Detailed Findings](#detailed-findings)
7. [Evidence References](#evidence-references)
8. [Appendix](#appendix)

---

## Executive Summary


This report presents the findings from the penetration testing engagement for **test-report-with-findings**.


### Key Findings Overview

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High | 0 |
| Medium | 1 |
| Low | 1 |
| Info | 0 |
| **Total** | **3** |


During this engagement, **3** hosts were discovered and assessed.



**CRITICAL:** This engagement identified critical vulnerabilities that require immediate attention.




---

## Engagement Metadata

| Field | Value |
|-------|-------|
| **Engagement ID** | eng-2026-001 |
| **Name** | test-report-with-findings |
| **State** | initialized |
| **Current Phase** | reconnaissance |
| **Started At** | 2026-02-15 01:15:05.234386 |
| **Completed At** | None |
| **Last Updated** | 2026-02-15 01:16:08.477044 |


### Additional Metadata


- **name:** test-report-with-findings

- **scope:** 192.168.1.0/24

- **type:** network

- **started_at:** 2026-02-15T01:15:05.234386

- **engagement_id:** eng-2026-001



---

## Scope

### In-Scope Networks


No networks defined in scope.


### Excluded Hosts/Networks


No exclusions defined.


### Discovered Hosts


Total hosts discovered: **3**

<details>
<summary>Click to view host list</summary>


- 192.168.1.10

- 192.168.1.20

- 192.168.1.30


</details>


---

## Methodology


### Testing Approach

This penetration test was conducted using a structured methodology that includes:

1. **Reconnaissance** - Gathering information about the target environment
2. **Enumeration** - Identifying services, ports, and potential vulnerabilities
3. **Vulnerability Analysis** - Analyzing identified services for known vulnerabilities
4. **Exploitation** - Attempting to exploit identified vulnerabilities (where authorized)
5. **Post-Exploitation** - Assessing the impact of successful exploits
6. **Reporting** - Documenting findings and recommendations

### Testing Phases

| Phase | Description |
|-------|-------------|
| Uncredentialed Enumeration | Assessment without valid credentials |
| Credentialed Enumeration | Assessment with valid credentials (if applicable) |
| Vulnerability Validation | Confirming identified vulnerabilities |
| Exploitation | Controlled exploitation attempts |

### Tools Used


| Tool | Tasks |
|------|-------|







| nmap | 1 |




---

## Findings Summary



### Findings Overview Table

| ID | Severity | Title | Hosts | Status |
|----|----------|-------|-------|--------|

| FIND-003 | Critical | Critical Remote Code Execution Vulnerability | 192.168.1.30 | Confirmed |

| FIND-002 | Low | HTTP Server Information Disclosure | 192.168.1.20 | Pending Review |

| FIND-001 | Medium | SSH Server Supports Weak Ciphers | 192.168.1.10 | Pending Review |


### Statistics

- **Total Findings:** 3
- **Confirmed Findings:** 1
- **Pending Review:** 2
- **False Positives:** 0
- **Rejected:** 0

### Findings Grouped by Severity







#### Critical Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-003 | Critical Remote Code Execution Vulnerability | 192.168.1.30 | Confirmed |



#### High Findings (0)


*No high severity findings identified.*


#### Medium Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-001 | SSH Server Supports Weak Ciphers | 192.168.1.10 | Pending Review |



#### Low Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-002 | HTTP Server Information Disclosure | 192.168.1.20 | Pending Review |



#### Informational Findings (0)


*No informational findings identified.*




---

## Detailed Findings




### FIND-003: Critical Remote Code Execution Vulnerability

| Attribute | Value |
|-----------|-------|
| **Severity** | Critical |
| **Status** | confirmed |
| **Confidence** | 85% |
| **Created** | 2026-02-15 01:15:20 |
| **Last Updated** | 2026-02-15 01:16:08.477002 |

#### Description


A critical RCE vulnerability was identified on the target system allowing unauthenticated code execution.


#### Affected Hosts



- 192.168.1.30




#### Tags


`rce`, 

`critical`, 

`exploitable`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `custom exploit script` |

| **Terminal Output** | Command executed successfully |





---



### FIND-002: HTTP Server Information Disclosure

| Attribute | Value |
|-----------|-------|
| **Severity** | Low |
| **Status** | pending_review |
| **Confidence** | 95% |
| **Created** | 2026-02-15 01:15:15 |
| **Last Updated** | 2026-02-15 01:16:08.476991 |

#### Description


The web server on 192.168.1.20 discloses version information in HTTP headers.


#### Affected Hosts



- 192.168.1.20




#### Tags


`http`, 

`information-disclosure`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `curl -I http://192.168.1.20` |

| **Terminal Output** | Server: Apache/2.4.41 (Ubuntu) |





---



### FIND-001: SSH Server Supports Weak Ciphers

| Attribute | Value |
|-----------|-------|
| **Severity** | Medium |
| **Status** | pending_review |
| **Confidence** | 90% |
| **Created** | 2026-02-15 01:15:10 |
| **Last Updated** | 2026-02-15 01:16:08.476968 |

#### Description


The SSH server on 192.168.1.10 supports weak cipher suites that may be vulnerable to cryptographic attacks.


#### Affected Hosts



- 192.168.1.10




#### Tags


`ssh`, 

`cryptography`, 

`weak-cipher`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `nmap --script ssh2-enum-algos 192.168.1.10` |

| **Terminal Output** | arcfour128, arcfour supported |





---




---

## Evidence References

This section provides a consolidated view of all evidence collected during the engagement.





### Evidence by Finding

| Finding ID | Evidence Type | Location |
|------------|---------------|----------|


| FIND-001 | Terminal Output | arcfour128, arcfour supported |




| FIND-002 | Terminal Output | Server: Apache/2.4.41 (Ubuntu) |




| FIND-003 | Terminal Output | Command executed successfully |




### Evidence Integrity Verification

The following SHA256 hashes can be used to verify evidence integrity:

| Finding ID | SHA256 Hash |
|------------|-------------|











---

## Appendix

### A. Task Summary


| Task ID | Type | Status | Tool | Started | Completed |
|---------|------|--------|------|---------|-----------|

| TASK-001 | port_scan | completed | nmap | None | None |


**Task Statistics:**
- Total Tasks: 1
- Completed: 1
- Failed: 0
- Pending: 0
- Running: 0
- Skipped: 0


### B. Engagement Notes


No notes were recorded during this engagement.


---

*End of Report*