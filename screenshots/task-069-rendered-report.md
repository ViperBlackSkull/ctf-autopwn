

# Penetration Test Report


## Sample Corp Network Assessment


**Report Generated:** 2026-02-14 23:51:18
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


This report presents the findings from the penetration testing engagement for **Sample Corp Network Assessment**.


### Key Findings Overview

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 1 |
| Medium | 1 |
| Low | 0 |
| Info | 0 |
| **Total** | **2** |


During this engagement, **3** hosts were discovered and assessed.






---

## Engagement Metadata

| Field | Value |
|-------|-------|
| **Engagement ID** | eng-2024-001 |
| **Name** | Sample Corp Network Assessment |
| **State** | completed |
| **Current Phase** | completed |
| **Started At** | 2024-01-15 09:00:00 |
| **Completed At** | 2024-01-15 17:00:00 |
| **Last Updated** | 2026-02-14 23:51:18.081076 |


### Additional Metadata


- **client:** Sample Corp

- **engagement_type:** External Network



---

## Scope

### In-Scope Networks


| Network Range |
|---------------|

| 192.168.1.0/24 |

| 10.0.0.0/8 |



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











| nmap | 2 |




---

## Findings Summary



### Findings by Severity

| ID | Title | Severity | Status | Confidence | Affected Hosts |
|----|-------|----------|--------|------------|----------------|

| FIND-001 | SSH Server with Weak Configuration | High | confirmed | 95% | 1 |

| FIND-002 | Outdated Apache Version | Medium | pending_review | 85% | 1 |


### Statistics

- **Total Findings:** 2
- **Confirmed Findings:** 1
- **Pending Review:** 1
- **False Positives:** 0
- **Rejected:** 0



---

## Detailed Findings




### FIND-001: SSH Server with Weak Configuration

| Attribute | Value |
|-----------|-------|
| **Severity** | High |
| **Status** | confirmed |
| **Confidence** | 95% |
| **Created** | 2026-02-14 23:51:18.081029 |
| **Last Updated** | 2026-02-14 23:51:18.081032 |

#### Description


The SSH server on the target host is configured with weak cryptographic algorithms.


#### Affected Hosts



- 192.168.1.10




#### Tags


`ssh`, 

`cryptography`




#### References


- CVE-2023-1234





#### Evidence


| Type | Value |
|------|-------|
| **Command** | `nmap -sV 192.168.1.10` |

| **Terminal Output** | /evidence/eng-001/FIND-001_terminal.txt |


| **Screenshot** | /evidence/eng-001/FIND-001_screenshot.png |


| **SHA256 Hash** | `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |



---



### FIND-002: Outdated Apache Version

| Attribute | Value |
|-----------|-------|
| **Severity** | Medium |
| **Status** | pending_review |
| **Confidence** | 85% |
| **Created** | 2026-02-14 23:51:18.081042 |
| **Last Updated** | 2026-02-14 23:51:18.081042 |

#### Description


Apache web server version 2.4.41 detected, which has known vulnerabilities.


#### Affected Hosts



- 192.168.1.20




#### Tags


`web`, 

`apache`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `curl -I http://192.168.1.20` |





---




---

## Evidence References

This section provides a consolidated view of all evidence collected during the engagement.





### Evidence by Finding

| Finding ID | Evidence Type | Location |
|------------|---------------|----------|


| FIND-001 | Terminal Output | /evidence/eng-001/FIND-001_terminal.txt |

| FIND-001 | Screenshot | /evidence/eng-001/FIND-001_screenshot.png |




| FIND-002 | Terminal Output | None |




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

| TASK-001 | network_discovery | completed | nmap | 2024-01-15 10:00:00 | 2024-01-15 10:05:00 |

| TASK-002 | port_scan | completed | nmap | 2024-01-15 10:05:00 | 2024-01-15 10:10:00 |


**Task Statistics:**
- Total Tasks: 2
- Completed: 2
- Failed: 0
- Pending: 0
- Running: 0
- Skipped: 0


### B. Engagement Notes



1. Initial reconnaissance completed

2. Web services enumerated



---

*End of Report*