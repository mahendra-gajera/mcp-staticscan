"""
MCP Static Analysis Server for Java

This MCP server provides security scanning tools for Java code analysis.
Similar to Veracode, it detects vulnerabilities and provides framework-specific fixes.

Tools exposed:
- scan_java: Scan Java code for security vulnerabilities
- analyze_project: Detect Java frameworks and provide context-aware recommendations
- generate_report: Generate a Veracode-style security report
- get_recommendations: Get framework-specific security fixes
"""

import asyncio
import json
import subprocess
import os
import re
from pathlib import Path
from typing import Any
from datetime import datetime

from mcp.server.models import InitializationOptions
from mcp.server import Server, NotificationOptions
from mcp.types import (
    Tool,
    TextContent,
    Resource,
)
import mcp.server.stdio


# Initialize MCP Server
server = Server("mcp-staticscan")

# Store scan results for generating reports
scan_results: dict[str, Any] = {}


def run_semgrep(path: str) -> dict:
    """Run Semgrep security scan on Java code."""
    try:
        cmd = [
            "semgrep", "scan",
            "--config=p/java",
            "--config=p/security-audit",
            "--json",
            path
        ]

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300
        )

        if result.stdout:
            return json.loads(result.stdout)
        return {"results": [], "errors": [result.stderr] if result.stderr else []}

    except subprocess.TimeoutExpired:
        return {"results": [], "errors": ["Scan timed out after 5 minutes"]}
    except FileNotFoundError:
        return {"results": [], "errors": ["Semgrep not installed. Run: pip install semgrep"]}
    except json.JSONDecodeError:
        return {"results": [], "errors": ["Failed to parse Semgrep output"]}
    except Exception as e:
        return {"results": [], "errors": [str(e)]}


def format_semgrep_findings(results: dict) -> list[dict]:
    """Format Semgrep results into a standardized format."""
    findings = []

    for result in results.get("results", []):
        severity = result.get("extra", {}).get("severity", "WARNING")
        severity_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}

        finding = {
            "tool": "Semgrep",
            "rule_id": result.get("check_id", "unknown"),
            "severity": severity_map.get(severity, "MEDIUM"),
            "file": result.get("path", "unknown"),
            "line": result.get("start", {}).get("line", 0),
            "end_line": result.get("end", {}).get("line", 0),
            "column": result.get("start", {}).get("col", 0),
            "message": result.get("extra", {}).get("message", "No description"),
            "cwe": result.get("extra", {}).get("metadata", {}).get("cwe", []),
            "owasp": result.get("extra", {}).get("metadata", {}).get("owasp", []),
            "code_snippet": result.get("extra", {}).get("lines", ""),
        }
        findings.append(finding)

    return findings


# ============== JAVA FRAMEWORK DETECTION ==============

JAVA_FRAMEWORKS = {
    "spring": {
        "files": ["pom.xml", "build.gradle", "build.gradle.kts"],
        "patterns": [r"spring-boot", r"springframework", r"spring-web"],
        "code_patterns": [r"import org\.springframework", r"@SpringBootApplication", r"@RestController", r"@Controller"],
        "security_libs": {
            "recommended": ["spring-boot-starter-security", "spring-security-oauth2-client", "jasypt-spring-boot-starter"],
            "descriptions": {
                "spring-boot-starter-security": "Authentication, authorization, CSRF protection",
                "spring-security-oauth2-client": "OAuth2/OIDC authentication",
                "jasypt-spring-boot-starter": "Encrypt sensitive properties"
            }
        }
    },
    "servlet": {
        "files": ["pom.xml", "build.gradle", "web.xml"],
        "patterns": [r"javax\.servlet", r"jakarta\.servlet"],
        "code_patterns": [r"import javax\.servlet", r"import jakarta\.servlet", r"HttpServlet", r"HttpServletRequest"],
        "security_libs": {
            "recommended": ["owasp-java-encoder", "esapi", "java-security-toolkit"],
            "descriptions": {
                "owasp-java-encoder": "Output encoding to prevent XSS",
                "esapi": "OWASP Enterprise Security API",
                "java-security-toolkit": "Security utilities"
            }
        }
    },
    "struts": {
        "files": ["pom.xml", "struts.xml"],
        "patterns": [r"struts2?-core", r"apache\.struts"],
        "code_patterns": [r"import org\.apache\.struts", r"ActionSupport"],
        "security_libs": {
            "recommended": ["struts2-secure-plugin"],
            "descriptions": {
                "struts2-secure-plugin": "Security enhancements for Struts"
            }
        }
    },
    "hibernate": {
        "files": ["pom.xml", "build.gradle", "hibernate.cfg.xml"],
        "patterns": [r"hibernate-core", r"org\.hibernate"],
        "code_patterns": [r"import org\.hibernate", r"@Entity", r"SessionFactory"],
        "security_libs": {
            "recommended": ["hibernate-validator"],
            "descriptions": {
                "hibernate-validator": "Input validation using Bean Validation"
            }
        }
    }
}

# CWE to Java framework-specific fix mapping
CWE_JAVA_FIXES = {
    "CWE-89": {  # SQL Injection
        "spring": {
            "fix": "Use Spring Data JPA with @Query and named parameters",
            "code": '''// Use parameterized queries
@Query("SELECT u FROM User u WHERE u.id = :userId")
User findByUserId(@Param("userId") String userId);

// Or use JdbcTemplate with parameters
jdbcTemplate.queryForObject(
    "SELECT * FROM users WHERE id = ?",
    new Object[]{userId},
    userRowMapper
);'''
        },
        "servlet": {
            "fix": "Use PreparedStatement with parameterized queries",
            "code": '''// Instead of string concatenation:
String query = "SELECT * FROM users WHERE id = ?";
PreparedStatement pstmt = conn.prepareStatement(query);
pstmt.setString(1, userId);
ResultSet rs = pstmt.executeQuery();'''
        },
        "hibernate": {
            "fix": "Use Hibernate Criteria API or named parameters",
            "code": '''// Use named parameters
Query query = session.createQuery("FROM User WHERE id = :userId");
query.setParameter("userId", userId);
List<User> users = query.list();'''
        }
    },
    "CWE-79": {  # XSS
        "spring": {
            "fix": "Use Thymeleaf's th:text (auto-escapes) or Spring's HtmlUtils",
            "code": '''// In Thymeleaf template - auto-escapes
<p th:text="${userInput}">User input</p>

// In Java code
import org.springframework.web.util.HtmlUtils;
String safe = HtmlUtils.htmlEscape(userInput);'''
        },
        "servlet": {
            "fix": "Use OWASP Java Encoder for output encoding",
            "code": '''import org.owasp.encoder.Encode;

// HTML context
out.println("<p>" + Encode.forHtml(userInput) + "</p>");

// JavaScript context
out.println("<script>var x='" + Encode.forJavaScript(userInput) + "';</script>");'''
        }
    },
    "CWE-78": {  # Command Injection
        "spring": {
            "fix": "Use ProcessBuilder with argument list, avoid Runtime.exec with string",
            "code": '''// SAFE: Use ProcessBuilder with argument list
ProcessBuilder pb = new ProcessBuilder("ls", "-la", directory);
pb.redirectErrorStream(true);
Process process = pb.start();

// NEVER concatenate user input into command string'''
        },
        "servlet": {
            "fix": "Use ProcessBuilder, validate and whitelist allowed commands",
            "code": '''// Whitelist allowed commands
Set<String> allowedCommands = Set.of("ls", "cat", "echo");
if (!allowedCommands.contains(command)) {
    throw new SecurityException("Command not allowed");
}

ProcessBuilder pb = new ProcessBuilder(command, arg);
Process process = pb.start();'''
        }
    },
    "CWE-502": {  # Deserialization
        "spring": {
            "fix": "Use JSON (Jackson) instead of Java serialization, configure ObjectMapper safely",
            "code": '''// Configure ObjectMapper to prevent polymorphic deserialization attacks
ObjectMapper mapper = new ObjectMapper();
mapper.activateDefaultTyping(
    mapper.getPolymorphicTypeValidator(),
    ObjectMapper.DefaultTyping.NON_FINAL,
    JsonTypeInfo.As.PROPERTY
);

// Or disable default typing entirely
mapper.deactivateDefaultTyping();'''
        },
        "servlet": {
            "fix": "Avoid ObjectInputStream on untrusted data, use JSON instead",
            "code": '''// Instead of:
// ObjectInputStream ois = new ObjectInputStream(input);
// Object obj = ois.readObject();

// Use JSON:
ObjectMapper mapper = new ObjectMapper();
MyClass obj = mapper.readValue(jsonInput, MyClass.class);'''
        }
    },
    "CWE-611": {  # XXE
        "spring": {
            "fix": "Disable external entities in XML parsers",
            "code": '''// For DocumentBuilderFactory
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);

// For SAXParserFactory
SAXParserFactory spf = SAXParserFactory.newInstance();
spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'''
        },
        "servlet": {
            "fix": "Configure XML parser to disable DTDs and external entities",
            "code": '''DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
String FEATURE = "http://apache.org/xml/features/disallow-doctype-decl";
dbf.setFeature(FEATURE, true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);'''
        }
    },
    "CWE-327": {  # Weak Cryptography
        "spring": {
            "fix": "Use BCryptPasswordEncoder for passwords, AES-GCM for encryption",
            "code": '''// For password hashing
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder(12);
}

// For encryption - use AES-GCM instead of DES/3DES
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");'''
        },
        "servlet": {
            "fix": "Use strong algorithms: AES-256, SHA-256+, BCrypt for passwords",
            "code": '''// Password hashing with BCrypt
import org.mindrot.jbcrypt.BCrypt;
String hashed = BCrypt.hashpw(password, BCrypt.gensalt(12));

// Encryption with AES-GCM
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
GCMParameterSpec gcmSpec = new GCMParameterSpec(128, iv);
cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);'''
        }
    },
    "CWE-22": {  # Path Traversal
        "spring": {
            "fix": "Validate and canonicalize file paths, use whitelist",
            "code": '''// Validate file path
Path basePath = Paths.get("/allowed/directory").toRealPath();
Path requestedPath = basePath.resolve(userInput).normalize().toRealPath();

if (!requestedPath.startsWith(basePath)) {
    throw new SecurityException("Path traversal attempt detected");
}'''
        },
        "servlet": {
            "fix": "Use canonical path validation",
            "code": '''File baseDir = new File("/var/uploads").getCanonicalFile();
File requestedFile = new File(baseDir, userInput).getCanonicalFile();

if (!requestedFile.getPath().startsWith(baseDir.getPath())) {
    throw new SecurityException("Invalid file path");
}'''
        }
    },
    "CWE-259": {  # Hardcoded Credentials
        "spring": {
            "fix": "Use externalized configuration with Spring Cloud Config or environment variables",
            "code": '''// application.yml - use environment variables
spring:
  datasource:
    password: ${DB_PASSWORD}

// Or use @Value with defaults
@Value("${db.password:}")
private String dbPassword;

// Or use Jasypt for encrypted properties
# application.properties
db.password=ENC(encrypted_value_here)'''
        },
        "servlet": {
            "fix": "Use JNDI, environment variables, or secure vault",
            "code": '''// Read from environment variable
String password = System.getenv("DB_PASSWORD");

// Or use JNDI
Context ctx = new InitialContext();
DataSource ds = (DataSource) ctx.lookup("java:comp/env/jdbc/myDB");'''
        }
    }
}


def detect_java_frameworks(path: str) -> list[dict]:
    """Detect Java frameworks used in the project."""
    detected = []
    path_obj = Path(path)

    for framework_name, config in JAVA_FRAMEWORKS.items():
        found = False

        # Check config files (pom.xml, build.gradle, etc.)
        for config_file in config["files"]:
            file_paths = list(path_obj.rglob(config_file))
            for file_path in file_paths:
                try:
                    content = file_path.read_text(encoding='utf-8', errors='ignore')
                    for pattern in config["patterns"]:
                        if re.search(pattern, content, re.IGNORECASE):
                            found = True
                            break
                except Exception:
                    continue
                if found:
                    break
            if found:
                break

        # Check Java source files
        if not found:
            for java_file in path_obj.rglob("*.java"):
                try:
                    content = java_file.read_text(encoding='utf-8', errors='ignore')
                    for pattern in config["code_patterns"]:
                        if re.search(pattern, content):
                            found = True
                            break
                except Exception:
                    continue
                if found:
                    break

        if found:
            detected.append({
                "name": framework_name,
                "security_libs": config["security_libs"]
            })

    return detected


def detect_java_dependencies(path: str) -> list[str]:
    """Detect Java dependencies from pom.xml or build.gradle."""
    dependencies = []
    path_obj = Path(path)

    # Parse pom.xml
    for pom_file in path_obj.rglob("pom.xml"):
        try:
            content = pom_file.read_text(encoding='utf-8', errors='ignore')
            # Extract artifactId
            artifacts = re.findall(r'<artifactId>([^<]+)</artifactId>', content)
            dependencies.extend(artifacts)
        except Exception:
            continue

    # Parse build.gradle
    for gradle_file in path_obj.rglob("build.gradle*"):
        try:
            content = gradle_file.read_text(encoding='utf-8', errors='ignore')
            # Extract dependency names
            deps = re.findall(r"['\"]([^'\"]+:[^'\"]+:[^'\"]+)['\"]", content)
            for dep in deps:
                parts = dep.split(':')
                if len(parts) >= 2:
                    dependencies.append(parts[1])  # artifactId
        except Exception:
            continue

    return list(set(dependencies))


def get_missing_security_libs(frameworks: list[dict], installed: list[str]) -> list[dict]:
    """Find recommended security libraries that are not installed."""
    missing = []
    installed_lower = [d.lower() for d in installed]

    for framework in frameworks:
        security_libs = framework["security_libs"]
        for lib in security_libs["recommended"]:
            if lib.lower() not in installed_lower:
                missing.append({
                    "framework": framework["name"],
                    "library": lib,
                    "description": security_libs["descriptions"].get(lib, "Security library"),
                    "maven": f"<dependency>\\n  <groupId>...</groupId>\\n  <artifactId>{lib}</artifactId>\\n</dependency>"
                })

    return missing


def get_java_recommendations(findings: list[dict], frameworks: list[dict]) -> list[dict]:
    """Generate Java framework-specific recommendations for findings."""
    recommendations = []
    framework_names = [f["name"] for f in frameworks]

    # Default to servlet if no framework detected
    if not framework_names:
        framework_names = ["servlet"]

    for finding in findings:
        file_path = finding.get("file", "")
        line_num = finding.get("line", 0)

        # Only process Java files
        if not file_path.endswith(".java"):
            continue

        cwes = finding.get("cwe", [])
        for cwe in cwes:
            if isinstance(cwe, str):
                cwe_id = cwe.split(":")[0] if ":" in cwe else cwe

                if cwe_id in CWE_JAVA_FIXES:
                    for framework_name in framework_names:
                        if framework_name in CWE_JAVA_FIXES[cwe_id]:
                            fix_info = CWE_JAVA_FIXES[cwe_id][framework_name]
                            recommendations.append({
                                "cwe": cwe_id,
                                "framework": framework_name,
                                "file": file_path,
                                "line": line_num,
                                "finding": finding["rule_id"],
                                "fix": fix_info["fix"],
                                "code_example": fix_info["code"]
                            })

    return recommendations


def generate_summary(findings: list[dict]) -> dict:
    """Generate a summary of findings by severity."""
    summary = {
        "total": len(findings),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "by_cwe": {},
        "by_file": {},
    }

    for finding in findings:
        severity = finding.get("severity", "MEDIUM").upper()
        if severity == "CRITICAL":
            summary["critical"] += 1
        elif severity == "HIGH":
            summary["high"] += 1
        elif severity == "MEDIUM":
            summary["medium"] += 1
        else:
            summary["low"] += 1

        for cwe in finding.get("cwe", []):
            if isinstance(cwe, str):
                cwe_id = cwe.split(":")[0] if ":" in cwe else cwe
                summary["by_cwe"][cwe_id] = summary["by_cwe"].get(cwe_id, 0) + 1

        file_path = finding.get("file", "unknown")
        summary["by_file"][file_path] = summary["by_file"].get(file_path, 0) + 1

    return summary


# ============== MCP TOOLS ==============

@server.list_tools()
async def list_tools() -> list[Tool]:
    """List all available Java security scanning tools."""
    return [
        Tool(
            name="scan_java",
            description="Scan Java code for security vulnerabilities using Semgrep. Detects SQL injection, XSS, XXE, command injection, deserialization issues, weak cryptography, and more.",
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to Java file or directory to scan"
                    }
                },
                "required": ["path"]
            }
        ),
        Tool(
            name="analyze_project",
            description="Analyze Java project structure, detect frameworks (Spring, Servlet, Struts, Hibernate), and identify missing security libraries.",
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to Java project directory"
                    }
                },
                "required": ["path"]
            }
        ),
        Tool(
            name="generate_report",
            description="Generate a Veracode-style security report from the most recent scan results.",
            inputSchema={
                "type": "object",
                "properties": {
                    "format": {
                        "type": "string",
                        "description": "Report format",
                        "enum": ["summary", "detailed", "json"],
                        "default": "detailed"
                    }
                }
            }
        ),
        Tool(
            name="get_recommendations",
            description="Get Java framework-specific security recommendations with code examples. Run analyze_project and scan_java first.",
            inputSchema={
                "type": "object",
                "properties": {}
            }
        )
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    """Handle tool calls from Claude."""
    global scan_results

    try:
        if name == "scan_java":
            path = arguments.get("path", ".")

            if not os.path.exists(path):
                return [TextContent(type="text", text=f"Error: Path '{path}' does not exist")]

            # Run Semgrep
            semgrep_results = run_semgrep(path)
            findings = format_semgrep_findings(semgrep_results)

            # Filter Java-only findings
            java_findings = [f for f in findings if f.get('file', '').endswith('.java')]
            summary = generate_summary(java_findings)

            # Store results
            scan_results["last_scan"] = {
                "timestamp": datetime.now().isoformat(),
                "path": path,
                "tool": "semgrep",
                "findings": java_findings,
                "summary": summary
            }

            # Format response
            response = f"""## Java Security Scan Results

**Path:** {path}
**Scan Time:** {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
**Tool:** Semgrep

### Summary
| Severity | Count |
|----------|-------|
| Critical | {summary['critical']} |
| High | {summary['high']} |
| Medium | {summary['medium']} |
| Low | {summary['low']} |
| **Total** | **{summary['total']}** |

### Findings by CWE
| CWE | Count | Vulnerability |
|-----|-------|---------------|
"""
            cwe_names = {
                "CWE-89": "SQL Injection",
                "CWE-79": "Cross-Site Scripting (XSS)",
                "CWE-78": "Command Injection",
                "CWE-502": "Insecure Deserialization",
                "CWE-611": "XXE (XML External Entity)",
                "CWE-327": "Weak Cryptography",
                "CWE-22": "Path Traversal",
                "CWE-259": "Hardcoded Credentials",
            }
            for cwe, count in sorted(summary['by_cwe'].items(), key=lambda x: x[1], reverse=True):
                name = cwe_names.get(cwe, "Security Issue")
                response += f"| {cwe} | {count} | {name} |\n"

            response += "\n### Detailed Findings\n"
            for i, finding in enumerate(java_findings[:15], 1):
                response += f"""
**{i}. {finding['rule_id']}**
- **Severity:** {finding['severity']}
- **File:** `{finding['file']}`
- **Line:** {finding['line']}
- **CWE:** {', '.join(finding.get('cwe', ['N/A']))}
- **Description:** {finding['message'][:200]}
"""
                if finding.get('code_snippet'):
                    response += f"- **Code:** `{finding['code_snippet'][:100]}...`\n"

            if len(java_findings) > 15:
                response += f"\n*... and {len(java_findings) - 15} more findings.*"

            return [TextContent(type="text", text=response)]

        elif name == "analyze_project":
            path = arguments.get("path", ".")

            if not os.path.exists(path):
                return [TextContent(type="text", text=f"Error: Path '{path}' does not exist")]

            # Detect Java frameworks
            frameworks = detect_java_frameworks(path)

            # Detect dependencies
            dependencies = detect_java_dependencies(path)

            # Find missing security libs
            missing_libs = get_missing_security_libs(frameworks, dependencies)

            # Count Java files
            path_obj = Path(path)
            java_files = list(path_obj.rglob("*.java"))

            # Store project context
            scan_results["project_context"] = {
                "path": path,
                "frameworks": frameworks,
                "dependencies": dependencies,
                "missing_security_libs": missing_libs,
                "java_file_count": len(java_files)
            }

            response = f"""## Java Project Analysis

**Path:** {path}
**Java Files:** {len(java_files)}

### Detected Frameworks
"""
            if frameworks:
                for fw in frameworks:
                    response += f"- **{fw['name'].title()}**\n"
            else:
                response += "- Plain Java Servlet (no framework detected)\n"

            response += f"""
### Dependencies Found
"""
            if dependencies[:10]:
                for dep in dependencies[:10]:
                    response += f"- {dep}\n"
                if len(dependencies) > 10:
                    response += f"- *... and {len(dependencies) - 10} more*\n"
            else:
                response += "- No dependencies detected (pom.xml or build.gradle not found)\n"

            if missing_libs:
                response += "\n### Missing Security Libraries\n"
                response += "| Framework | Library | Purpose |\n"
                response += "|-----------|---------|--------|\n"
                for lib in missing_libs:
                    response += f"| {lib['framework'].title()} | `{lib['library']}` | {lib['description']} |\n"

            response += "\n---\n*Run `scan_java` followed by `get_recommendations` for framework-specific fixes.*"

            return [TextContent(type="text", text=response)]

        elif name == "generate_report":
            if "last_scan" not in scan_results:
                return [TextContent(type="text", text="No scan results available. Run `scan_java` first.")]

            last_scan = scan_results["last_scan"]
            report_format = arguments.get("format", "detailed")

            if report_format == "json":
                return [TextContent(type="text", text=json.dumps(last_scan, indent=2))]

            findings = last_scan["findings"]
            summary = last_scan["summary"]

            report = f"""# Java Static Analysis Security Report

**Generated:** {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
**Scan Path:** {last_scan['path']}
**Tool:** Semgrep (Java Security Rules)

---

## Executive Summary

| Metric | Count |
|--------|-------|
| **Total Findings** | {summary['total']} |
| **Critical** | {summary['critical']} |
| **High** | {summary['high']} |
| **Medium** | {summary['medium']} |
| **Low** | {summary['low']} |

## Findings by CWE

| CWE | Count | Description |
|-----|-------|-------------|
"""
            cwe_descriptions = {
                "CWE-89": "SQL Injection",
                "CWE-79": "Cross-Site Scripting (XSS)",
                "CWE-78": "OS Command Injection",
                "CWE-502": "Deserialization of Untrusted Data",
                "CWE-611": "XXE (XML External Entity)",
                "CWE-327": "Use of Weak Cryptographic Algorithm",
                "CWE-22": "Path Traversal",
                "CWE-259": "Hardcoded Credentials",
                "CWE-295": "Improper Certificate Validation",
            }

            for cwe, count in sorted(summary['by_cwe'].items(), key=lambda x: x[1], reverse=True):
                desc = cwe_descriptions.get(cwe, "Security Issue")
                report += f"| {cwe} | {count} | {desc} |\n"

            if report_format == "detailed":
                report += "\n## Detailed Findings\n"

                for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                    severity_findings = [f for f in findings if f.get('severity', '').upper() == severity]
                    if severity_findings:
                        report += f"\n### {severity} Severity ({len(severity_findings)})\n"
                        for i, finding in enumerate(severity_findings, 1):
                            report += f"""
#### {i}. {finding['rule_id']}
- **File:** `{finding['file']}:{finding['line']}`
- **CWE:** {', '.join(finding.get('cwe', ['N/A']))}
- **Description:** {finding['message']}
"""

            report += "\n---\n*Report generated by MCP Java Static Analysis Server*"

            return [TextContent(type="text", text=report)]

        elif name == "get_recommendations":
            if "project_context" not in scan_results:
                return [TextContent(type="text", text="Run `analyze_project` first to detect frameworks.")]

            if "last_scan" not in scan_results:
                return [TextContent(type="text", text="Run `scan_java` first to get security findings.")]

            context = scan_results["project_context"]
            frameworks = context["frameworks"]
            findings = scan_results["last_scan"]["findings"]

            recommendations = get_java_recommendations(findings, frameworks)

            framework_names = ', '.join([f['name'].title() for f in frameworks]) or 'Servlet (default)'

            response = f"""## Java Security Recommendations

**Detected Frameworks:** {framework_names}
**Findings Analyzed:** {len(findings)}
**Recommendations Generated:** {len(recommendations)}

"""
            if not recommendations:
                response += "No framework-specific recommendations available for the detected vulnerabilities.\n"
            else:
                # Group by CWE
                by_cwe = {}
                for rec in recommendations:
                    cwe = rec['cwe']
                    if cwe not in by_cwe:
                        by_cwe[cwe] = []
                    by_cwe[cwe].append(rec)

                for cwe, recs in by_cwe.items():
                    response += f"### {cwe}\n"

                    # Show first recommendation with code example
                    rec = recs[0]
                    response += f"""
**File:** `{rec['file']}:{rec['line']}`
**Framework:** {rec['framework'].title()}
**Fix:** {rec['fix']}

**Example Code:**
```java
{rec['code_example']}
```

"""
                    if len(recs) > 1:
                        response += f"*({len(recs) - 1} more findings with same fix)*\n\n"

            # Missing security libraries
            missing_libs = context.get("missing_security_libs", [])
            if missing_libs:
                response += "\n### Recommended Security Libraries\n\n"
                for lib in missing_libs[:5]:
                    response += f"**{lib['library']}** ({lib['framework'].title()})\n"
                    response += f"- {lib['description']}\n"
                    response += f"```xml\n<dependency>\n  <artifactId>{lib['library']}</artifactId>\n</dependency>\n```\n\n"

            return [TextContent(type="text", text=response)]

        else:
            return [TextContent(type="text", text=f"Unknown tool: {name}")]

    except Exception as e:
        return [TextContent(type="text", text=f"Error executing {name}: {str(e)}")]


# ============== MCP RESOURCES ==============

@server.list_resources()
async def list_resources() -> list[Resource]:
    """List available resources."""
    resources = []

    if "last_scan" in scan_results:
        resources.append(
            Resource(
                uri="staticscan://results/latest",
                name="Latest Java Scan Results",
                description="Results from the most recent Java security scan",
                mimeType="application/json"
            )
        )

    return resources


@server.read_resource()
async def read_resource(uri: str) -> str:
    """Read a resource by URI."""
    if uri == "staticscan://results/latest":
        if "last_scan" in scan_results:
            return json.dumps(scan_results["last_scan"], indent=2)
        return json.dumps({"error": "No scan results available"})

    return json.dumps({"error": f"Unknown resource: {uri}"})


# ============== MAIN ==============

async def main():
    """Main entry point for the MCP server."""
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="mcp-staticscan-java",
                server_version="0.2.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                )
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
