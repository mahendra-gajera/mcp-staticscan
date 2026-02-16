# How MCP Works in This Project

## What is MCP?

**MCP (Model Context Protocol)** is a standard protocol that allows AI assistants (like Claude) to communicate with external tools and services. Think of it as a "USB port" for AI - it provides a standardized way to plug in new capabilities.

```
┌─────────────────┐                    ┌─────────────────┐
│                 │   MCP Protocol     │                 │
│   Claude Code   │◄──────────────────►│   MCP Server    │
│   (AI Client)   │   (JSON-RPC)       │   (Your Tool)   │
│                 │                    │                 │
└─────────────────┘                    └─────────────────┘
```

## Why MCP?

Without MCP:
- Claude cannot run security scans
- Claude cannot access external tools
- You would need to copy/paste results manually

With MCP:
- Claude can directly invoke `scan_java` tool
- Results flow back automatically
- Seamless integration in conversation

## MCP Architecture in This Project

```
┌────────────────────────────────────────────────────────────────────┐
│                        CLAUDE CODE                                 │
│                                                                    │
│   User: "Scan my Java code for vulnerabilities"                    │
│                                                                    │
│   Claude thinks: "I should use the scan_java tool"                 │
│                                                                    │
└────────────────────────────────────────────────────────────────────┘
                              │
                              │  1. Tool Call (JSON-RPC)
                              │  {
                              │    "method": "tools/call",
                              │    "params": {
                              │      "name": "scan_java",
                              │      "arguments": {"path": "./src"}
                              │    }
                              │  }
                              ▼
┌────────────────────────────────────────────────────────────────────┐
│                     MCP STATIC SCAN SERVER                         │
│                        (server.py)                                 │
│                                                                    │
│   @server.call_tool()                                              │
│   async def call_tool(name: str, arguments: dict):                 │
│       if name == "scan_java":                                      │
│           # Run Semgrep scan                                       │
│           # Format results                                         │
│           # Return findings                                        │
│                                                                    │
└────────────────────────────────────────────────────────────────────┘
                              │
                              │  2. Tool Response (JSON-RPC)
                              │  {
                              │    "content": [{
                              │      "type": "text",
                              │      "text": "Found 8 vulnerabilities..."
                              │    }]
                              │  }
                              ▼
┌────────────────────────────────────────────────────────────────────┐
│                        CLAUDE CODE                                 │
│                                                                    │
│   Claude: "I found 8 security issues in your code:                 │
│           - 2 SQL Injection (CWE-89)                               │
│           - 1 XSS (CWE-79)                                         │
│           ..."                                                     │
│                                                                    │
└────────────────────────────────────────────────────────────────────┘
```

## MCP Communication Flow

### Step 1: Server Initialization

When Claude Code starts, it reads the MCP configuration:

```json
// claude_desktop_config.json
{
  "mcpServers": {
    "staticscan": {
      "command": "python",
      "args": ["-m", "mcp_staticscan.server"]
    }
  }
}
```

Claude Code then:
1. Spawns a Python subprocess
2. Connects via **stdio** (standard input/output)
3. Sends initialization request

```
Claude Code                          MCP Server
    │                                    │
    │  ──── spawn process ────────────►  │
    │                                    │
    │  {"method": "initialize"}          │
    │  ─────────────────────────────►    │
    │                                    │
    │  {"serverInfo": {"name": "..."}}   │
    │  ◄─────────────────────────────    │
    │                                    │
```

### Step 2: Tool Discovery

Claude asks "What tools do you have?"

```python
# server.py
@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="scan_java",
            description="Scan Java code for security vulnerabilities",
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path to scan"}
                },
                "required": ["path"]
            }
        ),
        # ... more tools
    ]
```

```
Claude Code                          MCP Server
    │                                    │
    │  {"method": "tools/list"}          │
    │  ─────────────────────────────►    │
    │                                    │
    │  {"tools": [                       │
    │    {"name": "scan_java", ...},     │
    │    {"name": "analyze_project",...} │
    │  ]}                                │
    │  ◄─────────────────────────────    │
    │                                    │
```

### Step 3: Tool Invocation

When user asks to scan code, Claude calls the tool:

```
Claude Code                          MCP Server
    │                                    │
    │  {"method": "tools/call",          │
    │   "params": {                      │
    │     "name": "scan_java",           │
    │     "arguments": {                 │
    │       "path": "./sample-app"       │
    │     }                              │
    │   }}                               │
    │  ─────────────────────────────►    │
    │                                    │
    │         (Server runs Semgrep)      │
    │                                    │
    │  {"content": [{                    │
    │    "type": "text",                 │
    │    "text": "## Scan Results\n..."  │
    │  }]}                               │
    │  ◄─────────────────────────────    │
    │                                    │
```

## Code Walkthrough

### 1. Server Setup (server.py)

```python
from mcp.server import Server
import mcp.server.stdio

# Create MCP server instance
server = Server("mcp-staticscan")

# Main entry point
async def main():
    # Connect via stdio (standard input/output)
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="mcp-staticscan-java",
                server_version="0.2.0",
            )
        )

if __name__ == "__main__":
    asyncio.run(main())
```

### 2. Registering Tools

```python
@server.list_tools()
async def list_tools() -> list[Tool]:
    """Tell Claude what tools are available"""
    return [
        Tool(
            name="scan_java",
            description="Scan Java code for security vulnerabilities",
            inputSchema={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to Java file or directory"
                    }
                },
                "required": ["path"]
            }
        ),
        # More tools...
    ]
```

### 3. Handling Tool Calls

```python
@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    """Handle tool invocations from Claude"""

    if name == "scan_java":
        path = arguments.get("path", ".")

        # Run the actual scan
        results = run_semgrep(path)
        findings = format_findings(results)

        # Return results to Claude
        return [TextContent(
            type="text",
            text=f"Found {len(findings)} vulnerabilities..."
        )]

    elif name == "analyze_project":
        # Handle other tools...
        pass
```

## MCP Message Format (JSON-RPC 2.0)

### Request Format
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "scan_java",
    "arguments": {
      "path": "./sample-app"
    }
  }
}
```

### Response Format
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "## Java Security Scan Results\n\n**Found 8 vulnerabilities**\n..."
      }
    ]
  }
}
```

## MCP Concepts Used in This Project

### 1. Tools
Tools are functions that Claude can call:

| Tool | Purpose | Input | Output |
|------|---------|-------|--------|
| `scan_java` | Run security scan | `path` | Vulnerability list |
| `analyze_project` | Detect frameworks | `path` | Framework info |
| `generate_report` | Create report | `format` | Formatted report |
| `get_recommendations` | Get fixes | none | Code examples |

### 2. Resources (Optional)
Resources are data that Claude can read:

```python
@server.list_resources()
async def list_resources() -> list[Resource]:
    return [
        Resource(
            uri="staticscan://results/latest",
            name="Latest Scan Results",
            mimeType="application/json"
        )
    ]
```

### 3. State Management
The server maintains state between calls:

```python
# Global state to store scan results
scan_results: dict[str, Any] = {}

# scan_java stores results
scan_results["last_scan"] = {
    "findings": [...],
    "timestamp": "..."
}

# generate_report uses stored results
if "last_scan" in scan_results:
    findings = scan_results["last_scan"]["findings"]
```

## Complete Request/Response Example

### User Request
```
"Scan the sample-app folder for security vulnerabilities"
```

### MCP Tool Call
```json
{
  "method": "tools/call",
  "params": {
    "name": "scan_java",
    "arguments": {
      "path": "C:/Users/mgajera/poc/mcp-staticscan/sample-app"
    }
  }
}
```

### Server Processing
```python
# 1. Receive call
name = "scan_java"
path = "C:/Users/mgajera/poc/mcp-staticscan/sample-app"

# 2. Run Semgrep
cmd = ["semgrep", "scan", "--config=p/security-audit", "--json", path]
result = subprocess.run(cmd, capture_output=True)

# 3. Parse results
findings = json.loads(result.stdout)

# 4. Format response
response = f"""
## Java Security Scan Results

| Severity | Count |
|----------|-------|
| High     | 5     |
| Medium   | 3     |

### Findings
1. SQL Injection at line 18
2. XSS at line 26
...
"""
```

### MCP Response
```json
{
  "content": [
    {
      "type": "text",
      "text": "## Java Security Scan Results\n\n| Severity | Count |..."
    }
  ]
}
```

### Claude's Reply to User
```
I scanned your sample-app folder and found 8 security vulnerabilities:

| Severity | Count |
|----------|-------|
| High     | 5     |
| Medium   | 3     |

Key findings:
1. **SQL Injection** (CWE-89) at VulnerableApp.java:18
2. **XSS** (CWE-79) at VulnerableApp.java:26
...

Would you like me to provide fixes for these issues?
```

## Diagram: Complete MCP Flow

```
┌─────────────────────────────────────────────────────────────────────────┐
│                              USER                                       │
│         "Scan my Java project for security vulnerabilities"             │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                           CLAUDE (LLM)                                  │
│                                                                         │
│  1. Understands user wants security scan                                │
│  2. Checks available MCP tools                                          │
│  3. Decides to call "scan_java" tool                                    │
│  4. Constructs tool call with path argument                             │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ JSON-RPC over stdio
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                        MCP SERVER (Python)                              │
│                                                                         │
│  @server.call_tool()                                                    │
│  async def call_tool(name, arguments):                                  │
│      if name == "scan_java":                                            │
│          results = run_semgrep(path)      ◄──── Subprocess call         │
│          return format_results(results)                                 │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ subprocess.run()
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                           SEMGREP CLI                                   │
│                                                                         │
│  semgrep scan --config=p/security-audit --json ./sample-app             │
│                                                                         │
│  Analyzes: VulnerableApp.java                                           │
│  Detects: SQL Injection, XSS, Path Traversal, etc.                      │
│  Returns: JSON with findings                                            │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ JSON results
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                        MCP SERVER (Python)                              │
│                                                                         │
│  - Parses Semgrep JSON output                                           │
│  - Maps severity levels                                                 │
│  - Extracts CWE identifiers                                             │
│  - Formats as Markdown table                                            │
│  - Returns TextContent to Claude                                        │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    │ JSON-RPC response
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                           CLAUDE (LLM)                                  │
│                                                                         │
│  - Receives scan results                                                │
│  - Formats response for user                                            │
│  - Offers to provide fixes                                              │
└─────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                              USER                                       │
│  "I found 8 security vulnerabilities in your code..."                   │
└─────────────────────────────────────────────────────────────────────────┘
```

## Summary

| Component | Role | Technology |
|-----------|------|------------|
| Claude Code | AI client, understands user intent | Claude LLM |
| MCP Protocol | Communication standard | JSON-RPC 2.0 over stdio |
| MCP Server | Exposes tools to Claude | Python + mcp library |
| Semgrep | Actual security scanning | CLI tool |

**Key Points:**
1. MCP is just a communication protocol (like HTTP for web)
2. The server exposes "tools" that Claude can discover and call
3. Communication happens via JSON-RPC over standard input/output
4. Claude decides WHEN to call tools based on user intent
5. Server does the actual work (running Semgrep) and returns results
