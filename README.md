# MCP Static Analysis Server

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MCP](https://img.shields.io/badge/MCP-Compatible-green.svg)](https://modelcontextprotocol.io/)

An MCP (Model Context Protocol) server that provides security scanning tools for Claude Code. This enables Claude to scan your Java code for vulnerabilities and generate Veracode-style security reports with framework-specific remediation guidance.

## Features

- **Security Scanning**: Detect vulnerabilities using Semgrep with security-audit rules
- **Framework Detection**: Automatically detect Spring, Servlet, Struts, and Hibernate
- **Smart Recommendations**: Framework-specific code fixes (not generic advice)
- **Veracode-style Reports**: Generate detailed security reports with CWE mappings

### Supported Vulnerabilities

| CWE | Vulnerability | Severity |
|-----|---------------|----------|
| CWE-89 | SQL Injection | Critical |
| CWE-78 | Command Injection | Critical |
| CWE-79 | Cross-Site Scripting (XSS) | High |
| CWE-502 | Insecure Deserialization | High |
| CWE-611 | XXE (XML External Entity) | High |
| CWE-22 | Path Traversal | High |
| CWE-327 | Weak Cryptography | Medium |
| CWE-259 | Hardcoded Credentials | Medium |

## Installation

### Prerequisites

- Python 3.10 or higher
- pip (Python package manager)

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/mcp-staticscan.git
cd mcp-staticscan
```

### 2. Install Dependencies

```bash
pip install mcp semgrep bandit
```

### 3. Install the Package

```bash
pip install -e .
```

### 4. Configure Claude Code

Add to your Claude Code MCP settings file:

**Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
**macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
**Linux:** `~/.config/claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "staticscan": {
      "command": "python",
      "args": ["-m", "mcp_staticscan.server"],
      "cwd": "/path/to/mcp-staticscan/src"
    }
  }
}
```

## Usage

Once configured, you can ask Claude:

- "Scan my Java project for security vulnerabilities"
- "Analyze my project and detect what frameworks I'm using"
- "Generate a security report for my codebase"
- "What are the recommended fixes for the vulnerabilities found?"

### Available Tools

| Tool | Description |
|------|-------------|
| `scan_java` | Scan Java code for security vulnerabilities using Semgrep |
| `analyze_project` | Detect Java frameworks and identify missing security libraries |
| `generate_report` | Generate a Veracode-style security report |
| `get_recommendations` | Get framework-specific security fixes with code examples |

## Example

```
You: Scan the sample-app folder for security vulnerabilities

Claude: I'll scan your Java code for security vulnerabilities...

[MCP Server runs Semgrep security scan]

Claude: I found 8 security issues:

| Severity | Count |
|----------|-------|
| Critical | 2     |
| High     | 4     |
| Medium   | 2     |

Key findings:
- CWE-89: SQL Injection in VulnerableApp.java:18
- CWE-79: XSS in VulnerableApp.java:26
- CWE-22: Path Traversal in VulnerableApp.java:65

Would you like me to provide framework-specific fixes?
```

## Project Structure

```
mcp-staticscan/
├── src/
│   └── mcp_staticscan/
│       ├── __init__.py
│       └── server.py          # MCP Server implementation
├── sample-app/                 # Sample vulnerable code for testing
│   └── src/
│       └── java/
│           └── VulnerableApp.java
├── .github/
│   └── workflows/
│       └── ci.yml             # GitHub Actions CI
├── pyproject.toml             # Package configuration
├── README.md                  # This file
├── LICENSE                    # MIT License
└── CONTRIBUTING.md            # Contribution guidelines
```

## Framework-Specific Fixes

The server provides tailored security recommendations based on detected frameworks:

### Spring Boot
```java
// SQL Injection fix with Spring Data JPA
@Query("SELECT u FROM User u WHERE u.id = :userId")
User findByUserId(@Param("userId") String userId);
```

### Plain Servlet
```java
// SQL Injection fix with PreparedStatement
String query = "SELECT * FROM users WHERE id = ?";
PreparedStatement pstmt = conn.prepareStatement(query);
pstmt.setString(1, userId);
```

### Hibernate
```java
// SQL Injection fix with named parameters
Query query = session.createQuery("FROM User WHERE id = :userId");
query.setParameter("userId", userId);
```

## Development

### Running Tests

```bash
pytest tests/
```

### Running the Server Locally

```bash
cd src
python -m mcp_staticscan.server
```

### Building the Package

```bash
pip install build
python -m build
```

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- [Semgrep](https://semgrep.dev/) - Static analysis engine
- [Bandit](https://bandit.readthedocs.io/) - Python security linter
- [MCP](https://modelcontextprotocol.io/) - Model Context Protocol
- [OWASP](https://owasp.org/) - Security guidelines and CWE mappings
