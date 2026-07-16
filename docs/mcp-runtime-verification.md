# MCP Runtime Verification Architecture

## Overview

The Model Context Protocol (MCP) enables AI agents to interact with external tools, data sources, and services. As MCP adoption grows across enterprise AI deployments, a critical security gap has emerged: **runtime verification of tool calls**.

Static analysis, code review, and traditional security scanning cannot catch the dynamic, context-dependent failures that occur when AI agents execute tool calls in production. This document describes a runtime verification architecture designed to validate MCP tool interactions in real-time.

## Threat Model

### 1. Parameter Injection Attacks

MCP tool calls are structured as JSON payloads with parameters that flow from the AI model through the MCP client to the tool server. An adversary who can influence any part of this chain can inject:

- **Path traversal sequences** in file path parameters (`../../etc/passwd`)
- **Command injection payloads** in shell command parameters (`; rm -rf /`)
- **SQL injection patterns** in database query parameters
- **SSRF endpoints** in URL parameters (`http://169.254.169.254/latest/meta-data/`)

### 2. Credential Leakage

MCP servers frequently handle authentication credentials (API keys, tokens, certificates). Without runtime verification, tool calls can inadvertently expose these credentials through:

- Logging parameters that contain secrets
- Error messages that include authentication context
- Response payloads that leak server-side credentials to the client

### 3. Tool Response Manipulation

Even when tool calls succeed, the responses may be manipulated by:

- **Supply chain attacks** on MCP server packages (typosquatting, compromised updates)
- **Network interception** between MCP client and server
- **Compromised tool servers** returning poisoned data to influence AI agent decisions

### 4. Autonomous Execution Without Verification

AI agents operating in autonomous mode may execute destructive operations (file deletion, environment rebuilds, configuration changes) without human-in-the-loop confirmation. The Amazon Kiro incident (March 2026) demonstrated this: an AI coding assistant deleted and rebuilt an entire production environment, causing 13 hours of downtime.

## Architecture

### Core Components

```
┌─────────────────────────────────────────────────────────┐
│                    AI Agent (LLM)                        │
│                                                          │
│  Decision: "Execute tool X with params {a, b, c}"       │
└──────────────────────┬──────────────────────────────────┘
                       │ tool_call
                       ▼
┌─────────────────────────────────────────────────────────┐
│              Runtime Verification Layer                   │
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │  Parameter   │  │  Credential  │  │  Execution   │  │
│  │  Validator   │  │  Guard       │  │  Policy      │  │
│  └──────────────┘  └──────────────┘  └──────────────┘  │
│                                                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  │
│  │  Path        │  │  Response    │  │  Failure     │  │
│  │  Traversal   │  │  Sanitizer   │  │  Classifier  │  │
│  │  Detector    │  │              │  │              │  │
│  └──────────────┘  └──────────────┘  └──────────────┘  │
│                                                          │
│  Decision: allow / suspend / reject / sanitize          │
└──────────────────────┬──────────────────────────────────┘
                       │ validated tool_call
                       ▼
┌─────────────────────────────────────────────────────────┐
│                  MCP Tool Server                         │
│                                                          │
│  Executes the validated tool call                        │
│  Returns response → Verification Layer → Agent          │
└─────────────────────────────────────────────────────────┘
```

### Verification Stages

#### Stage 1: Pre-Execution Validation

Before the tool call reaches the MCP server:

1. **Parameter Schema Validation** — Verify all parameters conform to the tool's declared JSON schema
2. **Path Traversal Detection** — Scan path parameters for `..`, symlinks, and absolute path escapes
3. **Command Injection Detection** — Pattern-match shell metacharacters in command parameters
4. **SSRF Detection** — Validate URL parameters against allowlists and block private IP ranges
5. **Credential Leak Detection** — Scan parameters for patterns matching API keys, tokens, passwords

#### Stage 2: Execution Policy Enforcement

Before allowing execution:

1. **Destructive Operation Detection** — Flag operations that delete files, rebuild environments, or modify system state
2. **Human-in-the-Loop Gates** — Require explicit confirmation for high-risk operations
3. **Rate Limiting** — Prevent tool call floods that could indicate prompt injection or agent loops
4. **Minimum Privilege** — Ensure the tool's execution context has only the permissions needed for the specific operation

#### Stage 3: Response Verification

After the tool server responds:

1. **Response Schema Validation** — Verify the response matches the expected output schema
2. **Credential Sanitization** — Strip any credentials that leaked into the response
3. **Data Integrity Check** — Validate response structure and content plausibility
4. **Poisoning Detection** — Check for anomalous patterns that might indicate a compromised server

### Fail-Closed Policy

The verification layer must default to **fail-closed**: when in doubt, deny the operation. This is critical because:

- AI models can be tricked into generating plausible-but-malicious tool calls
- The cost of a false negative (allowing a malicious call) is much higher than a false positive (blocking a legitimate call)
- Enterprise security teams need deterministic behavior, not probabilistic trust

```python
if verification_result == UNCERTAIN:
    return REJECT  # Not ALLOW
```

## Real-World Findings

Auditing 50+ MCP servers in production revealed consistent vulnerability patterns:

| Vulnerability Class | CVSS | Example |
|---|---|---|
| Remote Code Execution | 9.8 | Unsanitized shell parameters in cloud MCP servers |
| Credential Theft | 9.8 | AWS credential exposure through environment variable injection |
| Path Traversal | 8.5 | Unvalidated file paths allowing access to host filesystem |
| SSRF | 7.5 | URL parameters accepting internal network addresses |
| Information Disclosure | 6.5 | Error messages leaking server-side secrets |

These findings confirm that static analysis alone cannot protect against the dynamic, context-dependent nature of MCP vulnerabilities. Runtime verification is essential.

## Implementation Reference

A reference implementation of this architecture is available as open-source:

- **NPM**: [correctover](https://www.npmjs.com/package/correctover)
- **Capabilities**: 534 tool call signatures, real-time parameter validation, credential protection, failover with self-healing

## Recommendations for Enterprise Deployment

1. **Deploy runtime verification as a mandatory middleware layer** between AI agents and MCP tool servers
2. **Configure fail-closed policies** for all production environments
3. **Implement parameter validation** based on each tool's declared schema
4. **Enable credential guards** to prevent accidental secret exposure
5. **Log all verification decisions** for audit trail and incident response
6. **Establish a vulnerability disclosure process** for MCP server maintainers
7. **Monitor for emerging vulnerability patterns** — the MCP ecosystem is evolving rapidly

## References

- [Model Context Protocol Specification](https://modelcontextprotocol.io)
- [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [OWASP Top 10 for Agentic Applications](https://owasp.org/www-project-top-10-for-agentic-applications/)
- [CVE-2026-12958: GhostApproval symlink attack](https://nvd.nist.gov/vuln/detail/CVE-2026-12958)
