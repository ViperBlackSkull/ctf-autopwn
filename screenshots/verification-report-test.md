

# Penetration Test Report


## Test Report Engagement


**Report Generated:** 2026-02-15T01:29:56.867248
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


This report presents the findings from the penetration testing engagement for **Test Report Engagement**.


### Key Findings Overview

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High | 1 |
| Medium | 1 |
| Low | 1 |
| Info | 1 |
| **Total** | **5** |


During this engagement, **1** hosts were discovered and assessed.



**CRITICAL:** This engagement identified critical vulnerabilities that require immediate attention.




---

## Engagement Metadata

| Field | Value |
|-------|-------|
| **Engagement ID** | eng-unknown |
| **Name** | Test Report Engagement |
| **State** | initialized |
| **Current Phase** | reconnaissance |
| **Started At** | 2026-02-15 01:20:07.011720 |
| **Completed At** | None |
| **Last Updated** | 2026-02-15 01:29:56.836992 |


### Additional Metadata



- **name:** Test Report Engagement



- **scope:** 192.168.1.0/24



- **type:** network



- **started_at:** 2026-02-15T01:20:07.011720




---

## Scope

### In-Scope Networks


No networks defined in scope.


### Excluded Hosts/Networks


No exclusions defined.


### Discovered Hosts


Total hosts discovered: **1**

<details>
<summary>Click to view host list</summary>


- 192.168.1.10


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


Tool information not available.



---

## Findings Summary



### Findings Overview Table

| ID | Severity | Title | Hosts | Status |
|----|----------|-------|-------|--------|

| FIND-001 | Critical | Critical Remote Code Execution | 192.168.1.10 | Confirmed |

| FIND-002 | High | High SQL Injection | 192.168.1.10 | Confirmed |

| FIND-005 | Info | Info Open Port 22 | 192.168.1.10 | Confirmed |

| FIND-004 | Low | Low Information Disclosure | 192.168.1.10 | Confirmed |

| FIND-003 | Medium | Medium Cross-Site Scripting | 192.168.1.10 | Pending Review |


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

| FIND-001 | Critical Remote Code Execution | 192.168.1.10 | Confirmed |



#### High Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-002 | High SQL Injection | 192.168.1.10 | Confirmed |



#### Medium Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-003 | Medium Cross-Site Scripting | 192.168.1.10 | Pending Review |



#### Low Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-004 | Low Information Disclosure | 192.168.1.10 | Confirmed |



#### Informational Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-005 | Info Open Port 22 | 192.168.1.10 | Confirmed |





---

## Detailed Findings




### FIND-001: Critical Remote Code Execution

| Attribute | Value |
|-----------|-------|
| **Severity** | Critical |
| **Status** | confirmed |
| **Confidence** | 95% |
| **Created** | 2026-02-15 01:00:00 |
| **Last Updated** | 2026-02-15 01:00:00 |

#### Description


Remote code execution vulnerability in web application


#### Affected Hosts



- 192.168.1.10




#### Tags


`rce`, 

`critical`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `curl http://192.168.1.10/exploit` |

| **Terminal Output** | Command executed successfully |





---



### FIND-002: High SQL Injection

| Attribute | Value |
|-----------|-------|
| **Severity** | High |
| **Status** | confirmed |
| **Confidence** | 90% |
| **Created** | 2026-02-15 01:05:00 |
| **Last Updated** | 2026-02-15 01:05:00 |

#### Description


SQL injection vulnerability in login form


#### Affected Hosts



- 192.168.1.10




#### Tags


`sqli`, 

`high`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `sqlmap -u http://192.168.1.10/login` |

| **Terminal Output** | Injection point found |





---



### FIND-005: Info Open Port 22

| Attribute | Value |
|-----------|-------|
| **Severity** | Info |
| **Status** | confirmed |
| **Confidence** | 100% |
| **Created** | 2026-02-15 01:20:00 |
| **Last Updated** | 2026-02-15 01:20:00 |

#### Description


SSH service running on port 22


#### Affected Hosts



- 192.168.1.10




#### Tags


`ssh`, 

`info`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `nmap -p 22 192.168.1.10` |

| **Terminal Output** | 22/tcp open ssh |





---



### FIND-004: Low Information Disclosure

| Attribute | Value |
|-----------|-------|
| **Severity** | Low |
| **Status** | confirmed |
| **Confidence** | 100% |
| **Created** | 2026-02-15 01:15:00 |
| **Last Updated** | 2026-02-15 01:15:00 |

#### Description


Server version disclosed in headers


#### Affected Hosts



- 192.168.1.10




#### Tags


`info-disclosure`, 

`low`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `curl -I http://192.168.1.10` |

| **Terminal Output** | Server: Apache/2.4.41 |





---



### FIND-003: Medium Cross-Site Scripting

| Attribute | Value |
|-----------|-------|
| **Severity** | Medium |
| **Status** | pending_review |
| **Confidence** | 85% |
| **Created** | 2026-02-15 01:10:00 |
| **Last Updated** | 2026-02-15 01:10:00 |

#### Description


Reflected XSS in search parameter


#### Affected Hosts



- 192.168.1.10




#### Tags


`xss`, 

`medium`







#### Evidence


| Type | Value |
|------|-------|
| **Command** | `curl http://192.168.1.10/search?q=<script>` |

| **Terminal Output** | XSS payload reflected |





---




---

## Evidence References

This section provides a consolidated view of all evidence collected during the engagement.





### Evidence by Finding

| Finding ID | Evidence Type | Location |
|------------|---------------|----------|


| FIND-001 | Terminal Output | Command executed successfully |




| FIND-002 | Terminal Output | Injection point found |




| FIND-003 | Terminal Output | XSS payload reflected |




| FIND-004 | Terminal Output | Server: Apache/2.4.41 |




| FIND-005 | Terminal Output | 22/tcp open ssh |




### Evidence Integrity Verification

The following SHA256 hashes can be used to verify evidence integrity:

| Finding ID | SHA256 Hash |
|------------|-------------|















---

## Appendix

### A. Task Summary


No tasks were executed during this engagement.


### B. Engagement Notes


No notes were recorded during this engagement.


---

*End of Report*