

# Penetration Test Report


## ACME Corp Penetration Test


**Report Generated:** 2026-02-15T01:01:46.867137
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


This penetration test engagement identified several security vulnerabilities requiring attention.


---

## Engagement Metadata

| Field | Value |
|-------|-------|
| **Engagement ID** | eng-2024-acme-001 |
| **Name** | ACME Corp Penetration Test |
| **State** | completed |
| **Current Phase** | reporting |
| **Started At** | 2024-01-15 09:00:00 |
| **Completed At** | 2024-01-19 17:00:00 |
| **Last Updated** | 2026-02-15 01:01:46.838277 |


### Additional Metadata


- **engagement_id:** eng-2024-acme-001

- **client:** ACME Corporation

- **test_type:** External Network Assessment

- **scope:** {'networks': ['192.168.1.0/24'], 'excluded': ['192.168.1.1']}

- **notes:** ['Initial reconnaissance completed', 'All critical findings validated']

- **started_at:** 2024-01-15T09:00:00

- **completed_at:** 2024-01-19T17:00:00



---

## Scope

### In-Scope Networks


| Network Range |
|---------------|

| 192.168.1.0/24 |



### Excluded Hosts/Networks


| Exclusion |
|-----------|

| 192.168.1.1 |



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


Testing was conducted following the PTES methodology.


---

## Findings Summary



### Findings Overview Table

| ID | Severity | Title | Hosts | Status |
|----|----------|-------|-------|--------|

| FIND-001 | Critical | Critical SQL Injection Vulnerability | 192.168.1.10 | Confirmed |

| FIND-002 | High | Outdated TLS Version | 192.168.1.10, 192.168.1.20 | Confirmed |

| FIND-005 | Info | Web Server Version Disclosure | 192.168.1.10 | Confirmed |

| FIND-004 | Low | Open SSH Port | 192.168.1.10, 192.168.1.20, 192.168.1.30 | Confirmed |

| FIND-003 | Medium | SMB Signing Not Required | 192.168.1.20 | Pending Review |


### Statistics

- **Total Findings:** 5
- **Confirmed Findings:** 4
- **Pending Review:** 1
- **False Positives:** 0
- **Rejected:** 0

### Findings Grouped by Severity







#### Critical Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-001 | Critical SQL Injection Vulnerability | 192.168.1.10 | Confirmed |



#### High Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-002 | Outdated TLS Version | 192.168.1.10, 192.168.1.20 | Confirmed |



#### Medium Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-003 | SMB Signing Not Required | 192.168.1.20 | Pending Review |



#### Low Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-004 | Open SSH Port | 192.168.1.10, 192.168.1.20, 192.168.1.30 | Confirmed |



#### Informational Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-005 | Web Server Version Disclosure | 192.168.1.10 | Confirmed |





---

## Detailed Findings




### FIND-001: Critical SQL Injection Vulnerability

| Attribute | Value |
|-----------|-------|
| **Severity** | Critical |
| **Status** | confirmed |
| **Confidence** | 98% |
| **Created** | 2026-02-15 01:01:46.838180 |
| **Last Updated** | 2026-02-15 01:01:46.838183 |

#### Description


SQL injection vulnerability found in login form allowing authentication bypass


#### Affected Hosts



- 192.168.1.10




#### Tags


`sqli`, 

`web`, 

`authentication`




#### References


- CVE-2023-1234

- OWASP-A03





#### Evidence


| Type | Value |
|------|-------|
| **Command** | `sqlmap -u http://192.168.1.10/login --batch` |

| **Terminal Output** | evidence/FIND-001/sqlmap_output.txt |



| **SHA256 Hash** | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |



---



### FIND-002: Outdated TLS Version

| Attribute | Value |
|-----------|-------|
| **Severity** | High |
| **Status** | confirmed |
| **Confidence** | 95% |
| **Created** | 2026-02-15 01:01:46.838203 |
| **Last Updated** | 2026-02-15 01:01:46.838204 |

#### Description


Server supports TLS 1.0 which is deprecated and vulnerable


#### Affected Hosts



- 192.168.1.10

- 192.168.1.20




#### Tags


`tls`, 

`encryption`




#### References


- NIST-800-52





#### Evidence


| Type | Value |
|------|-------|
| **Command** | `nmap --script ssl-enum-ciphers -p 443 192.168.1.10` |

| **Terminal Output** | evidence/FIND-002/tls_scan.txt |





---



### FIND-005: Web Server Version Disclosure

| Attribute | Value |
|-----------|-------|
| **Severity** | Info |
| **Status** | confirmed |
| **Confidence** | 99% |
| **Created** | 2026-02-15 01:01:46.838237 |
| **Last Updated** | 2026-02-15 01:01:46.838237 |

#### Description


Web server discloses version information in HTTP headers


#### Affected Hosts



- 192.168.1.10




#### Tags


`web`, 

`information-disclosure`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `curl -I http://192.168.1.10` |





---



### FIND-004: Open SSH Port

| Attribute | Value |
|-----------|-------|
| **Severity** | Low |
| **Status** | confirmed |
| **Confidence** | 85% |
| **Created** | 2026-02-15 01:01:46.838230 |
| **Last Updated** | 2026-02-15 01:01:46.838230 |

#### Description


SSH service exposed on port 22


#### Affected Hosts



- 192.168.1.10

- 192.168.1.20

- 192.168.1.30




#### Tags


`ssh`, 

`network`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `nmap -p 22 192.168.1.0/24` |





---



### FIND-003: SMB Signing Not Required

| Attribute | Value |
|-----------|-------|
| **Severity** | Medium |
| **Status** | pending_review |
| **Confidence** | 90% |
| **Created** | 2026-02-15 01:01:46.838220 |
| **Last Updated** | 2026-02-15 01:01:46.838220 |

#### Description


SMB signing is not required, allowing potential MITM attacks


#### Affected Hosts



- 192.168.1.20




#### Tags


`smb`, 

`mitm`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `crackmapexec smb 192.168.1.20` |





---




---

## Evidence References

This section provides a consolidated view of all evidence collected during the engagement.





### Evidence by Finding

| Finding ID | Evidence Type | Location |
|------------|---------------|----------|


| FIND-001 | Terminal Output | evidence/FIND-001/sqlmap_output.txt |




| FIND-002 | Terminal Output | evidence/FIND-002/tls_scan.txt |




| FIND-003 | Terminal Output | None |




| FIND-004 | Terminal Output | None |




| FIND-005 | Terminal Output | None |




### Evidence Integrity Verification

The following SHA256 hashes can be used to verify evidence integrity:

| Finding ID | SHA256 Hash |
|------------|-------------|


| FIND-001 | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |














---

## Appendix

### A. Task Summary


| Task ID | Type | Status | Tool | Started | Completed |
|---------|------|--------|------|---------|-----------|

| TASK-001 | network_discovery | completed | nmap | None | None |

| TASK-002 | port_scan | completed | nmap | None | None |


**Task Statistics:**
- Total Tasks: 2
- Completed: 2
- Failed: 0
- Pending: 0
- Running: 0
- Skipped: 0


### B. Engagement Notes



1. Initial reconnaissance completed

2. All critical findings validated



---

*End of Report*