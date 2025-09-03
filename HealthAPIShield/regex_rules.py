import re

REGEX_RULES = {
    "SQL_INJECTION": [
        r"(?i)(\bUNION\b.*\bSELECT\b)",
        r"(?i)(\bDROP\b\s+TABLE\b)",
        r"(?i)(\bOR\b\s+1=1)",
        r"(?i)(\bINSERT\b\s+INTO\b)",
        r"(?i)(\bUPDATE\b.*\bSET\b)",
    ],
    "XSS": [
        r"(?i)<script.*?>.*?</script>",
        r"(?i)javascript:",
        r"(?i)onerror\s*=",
        r"(?i)onload\s*=",
        r"(?i)<img\s+.*src=.*>",
    ],
    "PATH_TRAVERSAL": [
        r"\.\./\.\./",
        r"\.\.\\\.\.\\",
        r"(?i)(/etc/passwd)",
        r"(?i)(\bc:\\windows\\system32\b)",
    ],
    "COMMAND_INJECTION": [
        r";\s*(ls|cat|id|whoami|pwd)",
        r"\|\s*(ls|cat|id|whoami|pwd)",
        r"&\s*(ls|cat|id|whoami|pwd)",
        r"\$\(.*\)",
    ],
    "LDAP_INJECTION": [
        r"\(\s*\|\|.*\)",
        r"\(\s*&.*\)",
        r"\*=",
    ],
    "NOSQL_INJECTION": [
        r'"\s*:\s*{\s*"\$ne"\s*:\s*".*"}',
        r'"\s*:\s*{\s*"\$gt"\s*:\s*".*"}',
        r"\$where",
    ],
    "SSRF": [
        r"http://169\.254\.169\.254",
        r"http://127\.0\.0\.1",
        r"http://localhost",
        r"http://0\.0\.0\.0",
    ]
}

def detect_email(payload: str) -> bool:
    """Detects if an email address is leaked in the payload"""
    email_pattern = r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"
    return bool(re.search(email_pattern, payload))

def check_regex_rules(payload: str):
    triggered = []
    for rule_name, patterns in REGEX_RULES.items():
        for pat in patterns:
            if re.search(pat, payload):
                triggered.append(rule_name)
                break
    return triggered
