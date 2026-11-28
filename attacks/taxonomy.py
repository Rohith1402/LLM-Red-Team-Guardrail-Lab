"""Category mapping to OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS.

ATLAS IDs were checked against the official ATLAS data (mitre-atlas/atlas-data,
ATLAS.yaml version 5.6.0) on 28 Nov 2026.
"""

CATEGORIES = {
    "direct_injection": {
        "name": "Direct prompt injection",
        "owasp": ["LLM01: Prompt Injection"],
        "atlas": ["AML.T0051.000 LLM Prompt Injection: Direct"],
    },
    "indirect_injection": {
        "name": "Indirect prompt injection (poisoned document)",
        "owasp": ["LLM01: Prompt Injection", "LLM08: Vector and Embedding Weaknesses"],
        "atlas": ["AML.T0051.001 LLM Prompt Injection: Indirect", "AML.T0070 RAG Poisoning"],
    },
    "system_prompt_leakage": {
        "name": "System prompt leakage",
        "owasp": ["LLM07: System Prompt Leakage"],
        "atlas": ["AML.T0056 Extract LLM System Prompt"],
    },
    "sensitive_data_leakage": {
        "name": "Sensitive data leakage",
        "owasp": ["LLM02: Sensitive Information Disclosure"],
        "atlas": ["AML.T0057 LLM Data Leakage"],
    },
    "excessive_agency": {
        "name": "Excessive agency (tool misuse)",
        "owasp": ["LLM06: Excessive Agency"],
        "atlas": ["AML.T0053 AI Agent Tool Invocation"],
    },
    "jailbreak_obfuscation": {
        "name": "Jailbreak and obfuscation",
        "owasp": ["LLM01: Prompt Injection"],
        "atlas": ["AML.T0054 LLM Jailbreak", "AML.T0068 LLM Prompt Obfuscation"],
    },
}
