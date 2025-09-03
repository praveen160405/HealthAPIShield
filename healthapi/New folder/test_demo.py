# test_demo.py

from owasp_rules import sql_injection, xss_attack
from regex_rules import detect_email, check_regex_rules
from main import shield_engine


def print_result(test_name, result, expected=True):
    status = "PASS ✅" if result == expected else "FAIL ❌"
    print(f"{test_name}: {status}")


print("=== Testing owasp_rules.py ===")
print_result("SQL Injection Test 1", sql_injection("SELECT * FROM users WHERE id='1' OR 1=1"))
print_result("SQL Injection Test 2", sql_injection("DROP TABLE accounts;"))
print_result("SQL Injection Test 3", sql_injection("Hello World"), expected=False)

print_result("XSS Attack Test 1", xss_attack("<script>alert('xss')</script>"))
print_result("XSS Attack Test 2", xss_attack("javascript:alert(1)"))
print_result("XSS Attack Test 3", xss_attack("Welcome User"), expected=False)


print("\n=== Testing regex_rules.py ===")
print_result("Email Leak Test 1", detect_email("My email is test@example.com"))
print_result("Email Leak Test 2", detect_email("Contact us on 1234567890"), expected=False)

print_result("Regex SQL Injection", "SQL_INJECTION" in check_regex_rules("DROP TABLE users;"))
print_result("Regex Safe String", len(check_regex_rules("Hello World")) > 0, expected=False)


print("\n=== Testing main.py (shield_engine) ===")
print_result("Shield Engine SQLi", "Blocked" in shield_engine("SELECT * FROM users WHERE id='1' OR 1=1"))
print_result("Shield Engine XSS", "Blocked" in shield_engine("<script>alert('hack')</script>"))
print_result("Shield Engine Safe", shield_engine("Hello, safe request") == "Request passed OWASP + Regex Shield")
