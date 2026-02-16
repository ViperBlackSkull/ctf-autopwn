# Security Policy

## Supported Versions

| Version | Supported          | Security Updates |
|---------|--------------------|------------------|
| 0.1.x   | :white_check_mark: Yes | Yes              |
| < 0.1.0 | :x: No              | No               |

Currently, only the 0.1.x release series is actively maintained with security updates. Older versions are no longer supported.

## Security Policy Statement

The Pentest Workflow team takes security seriously and is committed to maintaining a secure and reliable penetration testing orchestration tool. This security policy outlines our approach to handling security vulnerabilities and provides guidance for users on how to securely use this tool.

### Our Commitment

- We actively monitor for security vulnerabilities in our codebase
- We provide timely security updates for supported versions
- We follow responsible disclosure practices
- We strive to maintain transparency in our security practices
- We investigate and respond to all reported security issues

### Scope

This security policy covers:
- The core Pentest Workflow application code
- Official Docker images published by the project
- Dependencies that are directly integrated into the project

This policy does not cover:
- Third-party security testing tools executed by Pentest Workflow (e.g., nmap, crackmapexec, ffuf)
- User configurations, credentials, or engagement data
- Forks or modifications of the original codebase

## Reporting a Vulnerability

### Private Disclosure Process

If you discover a security vulnerability in Pentest Workflow, please report it to us privately before disclosing it publicly.

**How to Report:**

1. **Email (Preferred)**: Send your report to `security@pentest-workflow.org`
   - Use the subject line: `[Security] Vulnerability Report - <Brief Description>`
   - Include detailed information about the vulnerability
   - Provide steps to reproduce (if applicable)
   - Suggest a fix or mitigation (optional but appreciated)

2. **GitHub Private Vulnerability Reporting**:
   - Visit [https://github.com/your-org/pentest-workflow/security/advisories](https://github.com/your-org/pentest-workflow/security/advisories)
   - Click "Report a vulnerability"
   - Fill out the form with details about the vulnerability

### What to Include

Please include as much of the following information as possible:

- **Description**: A clear description of the vulnerability
- **Impact**: The potential impact of the vulnerability (e.g., data exposure, privilege escalation)
- **Steps to Reproduce**: Detailed steps to reproduce the issue
- **Affected Versions**: Which versions are affected
- **Proof of Concept**: Code or screenshots demonstrating the vulnerability (if applicable)
- **Suggested Fix**: Any suggestions for remediation (optional)

### Response Timeline

We aim to respond to all security reports within **48 hours** with an initial assessment. The timeline for resolution depends on severity:

- **Critical**: 48 hours to fix, 24 hours for patch release
- **High**: 72 hours to fix, 48 hours for patch release
- **Medium**: 1 week to fix, 1 week for patch release
- **Low**: 2 weeks to fix, 1 week for patch release

### Disclosure Process

1. **Initial Response**: We will acknowledge receipt of your report within 48 hours
2. **Investigation**: We will investigate and confirm the vulnerability
3. **Remediation**: We will develop a fix for the vulnerability
4. **Coordination**: We will coordinate disclosure timing with you
5. **Public Disclosure**: We will publicly disclose the vulnerability after a fix is released

We follow coordinated vulnerability disclosure (CVD) principles and will work with you to determine an appropriate disclosure timeline.

### Recognition

Security researchers who follow responsible disclosure will be credited in the security advisory (upon request).

## Security Best Practices for Users

### General Security

1. **Authorized Use Only**
   - Always obtain proper authorization before conducting penetration testing
   - Use this tool only on systems and networks you own or have explicit permission to test
   - Ensure your engagement scope is clearly defined and documented

2. **Keep Updated**
   - Regularly update to the latest supported version
   - Subscribe to security announcements (see below)
   - Monitor release notes for security-related changes

3. **Secure Configuration**
   - Review and customize default configurations for your environment
   - Use strong, unique passwords for any credential storage
   - Implement proper access controls on the host system

4. **Network Isolation**
   - Run penetration testing tools in isolated network environments when possible
   - Use dedicated testing environments separate from production systems
   - Consider using containerization (Docker) for additional isolation

### Data Security

1. **Engagement Data Protection**
   - Securely store engagement data (default: `~/.pentest-workflow/`)
   - Encrypt sensitive engagement data at rest
   - Set appropriate file permissions (e.g., `chmod 700 ~/.pentest-workflow`)

2. **Evidence Handling**
   - Evidence files may contain sensitive information about target systems
   - Store evidence in secure locations with restricted access
   - Securely delete evidence when no longer needed
   - Consider encrypting evidence directories for long-term storage

3. **Credential Management**
   - Never hardcode credentials in configuration files
   - Use environment variables for sensitive configuration
   - Rotate credentials regularly
   - Audit credential access logs

4. **Report Security**
   - Generated reports may contain sensitive vulnerability information
   - Store reports securely with appropriate access controls
   - Share reports only with authorized personnel
   - Use secure channels for report transmission

### Operational Security

1. **Access Control**
   - Limit access to the tool to authorized personnel only
   - Use separate accounts for testing activities
   - Implement principle of least privilege for tool execution
   - Audit tool usage regularly

2. **Logging and Monitoring**
   - Enable verbose logging for security-critical operations
   - Review logs regularly for suspicious activity
   - Protect log files from unauthorized access or modification
   - Implement log rotation to prevent disk space exhaustion

3. **Tool Execution**
   - Understand what each security tool does before running it
   - Review tool commands before execution
   - Use timeout parameters to prevent runaway processes
   - Monitor tool output for unexpected behavior

4. **Environment Security**
   - Run the tool in a secure, hardened environment
   - Keep the host operating system and dependencies updated
   - Use virtualization or containerization when possible
   - Disable unnecessary services on the testing host

### Dependency Security

1. **Python Dependencies**
   - Keep Python dependencies updated
   - Review dependency updates for security fixes
   - Use virtual environments to isolate dependencies
   - Audit dependencies regularly

2. **Security Tools**
   - Keep external security tools updated (nmap, ffuf, etc.)
   - Verify tool integrity after installation
   - Use package managers with signature verification when available
   - Review tool configurations for secure defaults

### Development and Testing

1. **Development Practices**
   - Follow secure coding practices when contributing
   - Conduct security testing before committing changes
   - Use static analysis tools to identify potential issues
   - Review dependencies for known vulnerabilities

2. **Test Data**
   - Never use real credentials or sensitive data in tests
   - Sanitize test data before sharing
   - Use mock data for development and testing

### Incident Response

1. **If a Security Incident Occurs**
   - Immediately stop all testing activities
   - Isolate affected systems
   - Preserve logs and evidence
   - Report the incident through appropriate channels
   - Follow your organization's incident response procedures

2. **Post-Incident**
   - Conduct a thorough root cause analysis
   - Implement remediation measures
   - Update procedures to prevent recurrence
   - Document lessons learned

## Security Announcements

### How to Stay Informed

Stay informed about security updates and announcements through:

1. **GitHub Releases**: Watch our [GitHub repository](https://github.com/your-org/pentest-workflow) for release announcements
2. **Security Advisories**: Check [GitHub Security Advisories](https://github.com/your-org/pentest-workflow/security/advisories) for published vulnerabilities
3. **Mailing List**: Subscribe to our low-traffic security announcement list (coming soon)

### Security Update Notifications

When a security vulnerability is fixed:

1. A new release will be published with the fix
2. A security advisory will be published on GitHub
3. The advisory will include:
   - Description of the vulnerability
   - Severity rating (CVSS score when applicable)
   - Affected versions
   - Mitigation steps
   - Upgrade instructions

### Verifying Releases

When downloading updates:

1. Verify the integrity of releases using checksums
2. Check the signature of signed releases
3. Download only from official sources (GitHub releases, PyPI)
4. Verify the version number matches the security advisory

## Security Features

### Current Security Features

- **File Locking**: JSON storage uses file locking to prevent race conditions
- **Hash Verification**: Evidence files are protected with SHA256 hash verification
- **Input Validation**: Tool inputs are validated before execution
- **Timeout Protection**: Tool execution includes timeout handling
- **Permission Checks**: File operations include permission validation

### Planned Security Enhancements

- Encryption at rest for sensitive engagement data
- Credential vault integration
- Audit logging for compliance
- Role-based access control
- Secure key management

## Security Audits

### Past Audits

Information about past security audits will be published here.

### Requesting an Audit

Organizations interested in sponsoring a security audit of Pentest Workflow should contact `security@pentest-workflow.org`.

## Contact Information

### Security-Related Inquiries

- **Security Vulnerabilities**: `security@pentest-workflow.org`
- **General Security Questions**: Open an issue with the `security` label
- **Security Policy Inquiries**: `security@pentest-workflow.org`

### Encryption Keys

Our PGP key for secure communication can be found at:
`https://pentest-workflow.org/pgp-keys.asc`

## Legal Considerations

### Authorized Testing

This tool is intended for authorized security testing only. Users must:
- Obtain explicit, written authorization before testing
- Comply with all applicable laws and regulations
- Respect terms of service and acceptable use policies
- Report vulnerabilities responsibly when found

### Disclaimer

The Pentest Workflow team:
- Is not responsible for misuse of this software
- Does not guarantee the tool is free of vulnerabilities
- Encourages responsible disclosure of security issues
- Supports authorized security testing practices

### License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Related Resources

- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [PTES (Penetration Testing Execution Standard)](http://www.pentest-standard.org/)
- [NIST SP 800-115: Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/publications/detail/sp/800-115/final)
- [Responsible Disclosure](https://en.wikipedia.org/wiki/Responsible_disclosure)

---

**Last Updated**: February 2026

**Policy Version**: 1.0

For questions or concerns about this security policy, please contact `security@pentest-workflow.org`.
