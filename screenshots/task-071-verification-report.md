

# Penetration Test Report


## Test Report Engagement


**Report Generated:** 2026-02-15T01:21:40.039364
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
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 1 |
| Info | 0 |
| **Total** | **1** |


During this engagement, **1** hosts were discovered and assessed.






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
| **Last Updated** | 2026-02-15 01:21:40.009829 |


### Additional Metadata


- **name:** Test Report Engagement

- **scope:** 192.168.1.0/24

- **type:** network

- **started_at:** 2026-02-15T01:20:07.011720

- **_total_findings:** 5

- **_filtered_findings:** 1

- **_severity_filter:** ['Low']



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

| FIND-004 | Low | Low Information Disclosure | 192.168.1.10 | Confirmed |


### Statistics

- **Total Findings:** 1
- **Confirmed Findings:** 1
- **Pending Review:** 0
- **False Positives:** 0
- **Rejected:** 0

### Findings Grouped by Severity







#### Critical Findings (0)


*No critical findings identified.*


#### High Findings (0)


*No high severity findings identified.*


#### Medium Findings (0)


*No medium severity findings identified.*


#### Low Findings (1)


| ID | Title | Hosts | Status |
|----|-------|-------|--------|

| FIND-004 | Low Information Disclosure | 192.168.1.10 | Confirmed |



#### Informational Findings (0)


*No informational findings identified.*




---

## Detailed Findings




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




---

## Evidence References

This section provides a consolidated view of all evidence collected during the engagement.





### Evidence by Finding

| Finding ID | Evidence Type | Location |
|------------|---------------|----------|


| FIND-004 | Terminal Output | Server: Apache/2.4.41 |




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