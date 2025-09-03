# OWASP Top 10 Simplified Rules (2021)

def sql_injection(payload: str) -> bool:
    patterns = ["' OR 1=1", "--", "DROP TABLE", "UNION SELECT", "insert into", "xp_cmdshell"]
    return any(p.lower() in payload.lower() for p in patterns)

def xss_attack(payload: str) -> bool:
    patterns = ["<script>", "javascript:", "onerror=", "alert(", "<img src"]
    return any(p.lower() in payload.lower() for p in patterns)

def rce_attack(payload: str) -> bool:
    patterns = ["os.system", "subprocess", "eval(", "exec(", "popen("]
    return any(p.lower() in payload.lower() for p in patterns)

def broken_access_control(payload: str) -> bool:
    return "admin" in payload.lower()

def crypto_failure(payload: str) -> bool:
    patterns = ["base64_decode(", "md5(", "sha1(", "rot13", "hardcoded_key"]
    return any(p.lower() in payload.lower() for p in patterns)

def insecure_design(payload: str) -> bool:
    patterns = ["testpassword", "123456", "default123", "password="]
    return any(p.lower() in payload.lower() for p in patterns)

def security_misconfig(payload: str) -> bool:
    patterns = ["server: apache/2.2", "x-powered-by: php/5.4", "debug=true"]
    return any(p.lower() in payload.lower() for p in patterns)

def vulnerable_components(payload: str) -> bool:
    patterns = ["jquery 1.8", "openssl 1.0", "struts2", "log4j 2.14"]
    return any(p.lower() in payload.lower() for p in patterns)

def auth_failures(payload: str) -> bool:
    patterns = ["login bypass", "weak_password", "no_auth", "admin:admin"]
    return any(p.lower() in payload.lower() for p in patterns)

def data_integrity_failures(payload: str) -> bool:
    patterns = ["unsigned", "tampered", "integrity_error", "malicious_update"]
    return any(p.lower() in payload.lower() for p in patterns)

def ssrf_attack(payload: str) -> bool:
    patterns = ["http://localhost", "127.0.0.1", "file://", "ftp://", "internal.api"]
    return any(p.lower() in payload.lower() for p in patterns)

OWASP_RULES = {
    "SQL Injection": sql_injection,
    "XSS": xss_attack,
    "RCE": rce_attack,
    "Broken Access Control": broken_access_control,
    "Cryptographic Failures": crypto_failure,
    "Insecure Design": insecure_design,
    "Security Misconfiguration": security_misconfig,
    "Vulnerable Components": vulnerable_components,
    "Auth Failures": auth_failures,
    "Data Integrity Failures": data_integrity_failures,
    "SSRF": ssrf_attack,
}
