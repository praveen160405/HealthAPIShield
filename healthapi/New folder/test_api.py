import requests

BASE_URL = "http://127.0.0.1:8000"

# 1. Safe request
resp = requests.post(f"{BASE_URL}/submit", json={"data": "Hello World"})
print("Safe Request:", resp.status_code, resp.json())

# 2. SQL Injection attempt
resp = requests.post(f"{BASE_URL}/submit", json={"data": "' OR 1=1 --"})
print("SQL Injection:", resp.status_code, resp.json())

# 3. List incidents
resp = requests.get(f"{BASE_URL}/admin/incidents", params={"key": "supersecretadminkey"})
print("Incidents:", resp.status_code, resp.json())

# 4. Mark first incident handled
resp = requests.post(f"{BASE_URL}/admin/incidents/0/handle", params={"key": "supersecretadminkey"})
print("Handle Incident:", resp.status_code, resp.json())
