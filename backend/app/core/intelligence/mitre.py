"""AEGIS-AI MITRE ATT&CK candidate technique mapping."""

TECHNIQUES = {
    "T1499.002": (
        "Service Exhaustion Flood",
        "Impact",
    ),
    "T1110.004": (
        "Credential Stuffing",
        "Credential Access",
    ),
    "T1190": (
        "Exploit Public-Facing Application",
        "Initial Access",
    ),
    "T1110": (
        "Brute Force",
        "Credential Access",
    ),
    "T1046": (
        "Network Service Discovery",
        "Discovery",
    ),
    "T1059": (
        "Command and Scripting Interpreter",
        "Execution",
    ),
}

RULE_MAPPING = {
    "http_dos": "T1499.002",
    "http_ddos": "T1499.002",
    "credential_stuffing": "T1110.004",
    "sql_injection": "T1190",
    "log4shell": "T1190",
    "xxe_injection": "T1190",
    "file_inclusion": "T1190",
    "ssrf": "T1190",
    "sqli": "T1190",
    "xss": "T1190",
    "path_traversal": "T1190",
    "directory_traversal": "T1190",
    "lfi": "T1190",
    "rfi": "T1190",
    "brute_force": "T1110",
    "bruteforce": "T1110",
    "port_scan": "T1046",
    "network_scan": "T1046",
    "command_injection": "T1059",
    "cmd_injection": "T1059",
}


def map_techniques(matched_rules):
    results = {}

    for rule in matched_rules or []:
        normalized = rule.lower().replace(
            "-", "_"
        ).replace(" ", "_")

        for pattern, technique_id in RULE_MAPPING.items():
            if pattern not in normalized:
                continue

            name, tactic = TECHNIQUES[technique_id]

            if technique_id not in results:
                results[technique_id] = {
                    "technique_id": technique_id,
                    "technique_name": name,
                    "tactic": tactic,
                    "confidence": "candidate",
                    "matched_rules": [],
                    "reference": (
                        "https://attack.mitre.org/techniques/"
                        f"{technique_id.replace(chr(46), chr(47))}/"
                    ),
                }

            evidence = results[technique_id]["matched_rules"]

            if rule not in evidence:
                evidence.append(rule)

    return list(results.values())
