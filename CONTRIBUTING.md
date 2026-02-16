# Contributing to MCP Static Analysis Server

Thank you for your interest in contributing! This document provides guidelines for contributing to the project.

## Getting Started

1. Fork the repository
2. Clone your fork locally
3. Create a new branch for your feature or fix

```bash
git checkout -b feature/your-feature-name
```

## Development Setup

1. Install Python 3.10+
2. Install dependencies:

```bash
pip install -e ".[dev]"
pip install mcp semgrep bandit pytest
```

3. Run the server locally:

```bash
cd src
python -m mcp_staticscan.server
```

## Code Style

- Follow PEP 8 guidelines
- Use type hints where possible
- Keep functions focused and small
- Add docstrings to public functions

## Adding New Vulnerability Rules

To add support for a new CWE:

1. Add the CWE mapping in `CWE_JAVA_FIXES` dictionary in `server.py`
2. Provide framework-specific fixes for at least `servlet` and `spring`
3. Include working code examples

Example:

```python
"CWE-XXX": {
    "spring": {
        "fix": "Description of the fix",
        "code": '''// Example code here'''
    },
    "servlet": {
        "fix": "Description of the fix",
        "code": '''// Example code here'''
    }
}
```

## Adding New Framework Detection

To add support for a new Java framework:

1. Add the framework configuration in `JAVA_FRAMEWORKS` dictionary
2. Include file patterns, code patterns, and recommended security libraries

## Testing

Before submitting a PR:

1. Test with the sample-app:

```bash
# From project root
semgrep scan --config=p/security-audit sample-app/
```

2. Verify the MCP server starts correctly:

```bash
cd src
python -m mcp_staticscan.server
```

## Pull Request Process

1. Update the README.md if you've added new features
2. Add or update tests if applicable
3. Ensure all tests pass
4. Create a pull request with a clear description

### PR Title Format

- `feat:` for new features
- `fix:` for bug fixes
- `docs:` for documentation changes
- `refactor:` for code refactoring
- `test:` for adding tests

## Reporting Issues

When reporting issues, please include:

- Python version
- Operating system
- Steps to reproduce
- Expected vs actual behavior
- Relevant error messages

## Code of Conduct

- Be respectful and inclusive
- Provide constructive feedback
- Focus on the code, not the person

## Questions?

Feel free to open an issue for any questions or suggestions.
