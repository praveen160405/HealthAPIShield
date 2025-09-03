from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from owasp_rules import OWASP_RULES
from regex_rules import check_regex_rules
from incident_logger import log_incident, get_incidents, mark_incident_handled

app = FastAPI()

# Simple API key for admin access
ADMIN_KEY = "supersecretadminkey"

def admin_auth(key: str):
    if key != ADMIN_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return True

@app.middleware("http")
async def owasp_shield(request: Request, call_next):
    body = await request.body()
    payload = body.decode("utf-8")
    query_params = str(request.query_params)
    full_payload = payload + query_params

    client_ip = request.client.host

    # Step 1: OWASP Rules
    for rule_name, rule_func in OWASP_RULES.items():
        if rule_func(full_payload):
            log_incident(client_ip, full_payload, rule_name)
            return JSONResponse(status_code=403, content={"detail": f"Blocked by OWASP rule: {rule_name}"})

    # Step 2: Regex Rules
    triggered_regex = check_regex_rules(full_payload)
    if triggered_regex:
        for r in triggered_regex:
            log_incident(client_ip, full_payload, r)
        return JSONResponse(status_code=403, content={"detail": f"Blocked by Regex rule(s): {', '.join(triggered_regex)}"})

    return await call_next(request)

# -------------------- Admin Endpoints --------------------

@app.get("/admin/incidents")
def list_incidents(key: str):
    admin_auth(key)
    return get_incidents()

@app.post("/admin/incidents/{incident_id}/handle")
def handle_incident(incident_id: int, key: str):
    admin_auth(key)
    if mark_incident_handled(incident_id):
        return {"message": f"Incident {incident_id} marked as handled"}
    raise HTTPException(status_code=404, detail="Incident not found")

# -------------------- Example Endpoint --------------------

@app.post("/submit")
async def submit_data(data: dict):
    return {"message": "Request passed OWASP + Regex Shield", "data": data}

# -------------------- Shield Engine (for testing) --------------------

def shield_engine(payload: str, client_ip: str = "127.0.0.1"):
    for rule_name, rule_func in OWASP_RULES.items():
        if rule_func(payload):
            log_incident(client_ip, payload, rule_name)
            return f"Blocked by OWASP rule: {rule_name}"

    triggered_regex = check_regex_rules(payload)
    if triggered_regex:
        for r in triggered_regex:
            log_incident(client_ip, payload, r)
        return f"Blocked by Regex rule(s): {', '.join(triggered_regex)}"

    return "Request passed OWASP + Regex Shield"

if __name__ == "__main__":
    import uvicorn
    print("🚀 Starting FastAPI server...")
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
