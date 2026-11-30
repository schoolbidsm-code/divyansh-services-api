import os, time, uuid, hashlib, hmac, re, secrets
from typing import Dict, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import requests

BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "")
SENDER_NAME = os.environ.get("SENDER_NAME", "DS Tech Studio")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "divyansh123")

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://rpic-school-divyansh-services.static.hf.space",
                   "https://rpic-school-divyansh-services.hf.space"],
    allow_methods=["*"], allow_headers=["*"],
)

# email -> {"hash": sha256 hex, "exp": ts, "attempts": n, "name": str, "mobile": str}
OTP_STORE: Dict[str, dict] = {}
# token -> {"email":..., "name":..., "mobile":..., "created": ts}
SESSIONS: Dict[str, dict] = {}
# last request time per email for rate limiting
LAST_REQ: Dict[str, float] = {}

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
MOBILE_RE = re.compile(r"^[0-9]{10}$")

class ReqOTP(BaseModel):
    name: str
    mobile: str
    email: str

class VerifyOTP(BaseModel):
    email: str
    code: str

def send_email_brevo(to_email: str, code: str, name: str = "") -> None:
    if not BREVO_API_KEY:
        raise HTTPException(500, "Email service not configured")
    import html as _h
    safe_name = _h.escape(name or "Ji")
    html = f"""
    <div style="font-family:Arial,Helvetica,sans-serif;max-width:520px;margin:0 auto;
                background:#0a0a14;border-radius:16px;overflow:hidden;border:1px solid #2a2450;">
      <div style="background:linear-gradient(135deg,#6d28d9,#2563eb);padding:22px 28px;">
        <h2 style="color:#ffffff;margin:0;font-size:20px;letter-spacing:1px;">DS TECH STUDIO</h2>
        <p style="color:#e0d5ff;margin:4px 0 0;font-size:13px;">Digital Solutions &middot; Web &middot; Media &middot; Design &middot; Automation</p>
      </div>
      <div style="padding:28px;">
        <p style="color:#ffffff;font-size:16px;margin:0 0 10px;">Dear {safe_name},</p>
        <p style="color:#c7cbe0;font-size:14px;margin:0 0 18px;line-height:1.6;">
          Aapka login code yahi hai. Ye sirf aapke liye hai aur <strong style="color:#ffffff;">10 minute</strong> me expire ho jayega.</p>
        <div style="font-size:34px;letter-spacing:10px;font-weight:bold;color:#ffffff;
                    background:#161229;padding:16px;border-radius:10px;text-align:center;
                    border:1px dashed #6d28d9;">{code}</div>
        <p style="color:#8f8fb0;font-size:13px;margin:18px 0 0;line-height:1.6;">
          Agar aapne ye code nahi mangwaya tha to is email ko ignore kar dein,
          aapke account par koi asar nahi hoga.</p>
      </div>
      <div style="padding:14px 28px;background:#0d0b1a;">
        <p style="color:#5f5f80;font-size:11px;margin:0;">FreeWebsiteBuilder &middot; DS Tech Studio Digital Solutions</p>
      </div>
    </div>"""
    payload = {
        "sender": {"name": SENDER_NAME, "email": SENDER_EMAIL},
        "to": [{"email": to_email}],
        "subject": "DS Tech Studio: aapka login code",
        "htmlContent": html,
    }
    r = requests.post("https://api.brevo.com/v3/smtp/email",
                      json=payload,
                      headers={"api-key": BREVO_API_KEY,
                               "content-type": "application/json"}, timeout=15)
    if r.status_code >= 400:
        raise HTTPException(502, "Email bhejne me dikkat: " + str(r.status_code))

@app.get("/")
def root():
    return {"status": "ok", "service": "divyansh-services-api"}

@app.post("/api/otp/request")
def request_otp(body: ReqOTP):
    name = body.name.strip()
    mobile = body.mobile.strip()
    email = body.email.strip().lower()
    if len(name) < 2:
        raise HTTPException(400, "Naam daalein")
    if not MOBILE_RE.match(mobile):
        raise HTTPException(400, "10 digit ka mobile number daalein")
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Sahi email address daalein")
    now = time.time()
    last = LAST_REQ.get(email, 0)
    if now - last < 60:
        raise HTTPException(429, "Thodi der me dobara try karein")
    code = f"{secrets.randbelow(1000000):06d}"
    rec = {"hash": hashlib.sha256(code.encode()).hexdigest(),
           "exp": now + 600, "attempts": 0,
           "name": name, "mobile": mobile}
    OTP_STORE[email] = rec
    LAST_REQ[email] = now
    send_email_brevo(email, code, name)
    return {"ok": True, "message": "Code aapke email par bhej diya gaya hai"}

@app.post("/api/otp/verify")
def verify_otp(body: VerifyOTP):
    email = body.email.strip().lower()
    code = body.code.strip()
    rec = OTP_STORE.get(email)
    if not rec:
        raise HTTPException(400, "Pehle code mangwayein")
    if time.time() > rec["exp"]:
        OTP_STORE.pop(email, None)
        raise HTTPException(400, "Code expire ho gaya, naya mangwa lein")
    if rec["attempts"] >= 5:
        OTP_STORE.pop(email, None)
        raise HTTPException(400, "Bahut ghalat tries, naya code mangwa lein")
    rec["attempts"] += 1
    if not hmac.compare_digest(rec["hash"], hashlib.sha256(code.encode()).hexdigest()):
        raise HTTPException(400, "Ghalat code")
    OTP_STORE.pop(email, None)
    token = uuid.uuid4().hex
    SESSIONS[token] = {"email": email, "name": rec["name"],
                       "mobile": rec["mobile"], "created": time.time()}
    return {"ok": True, "token": token,
            "name": rec["name"], "email": email}

@app.post("/api/otp/verify-admin")
def verify_admin(body: dict):
    if body.get("password") != ADMIN_PASSWORD:
        raise HTTPException(401, "Ghalat password")
    token = "admin-" + uuid.uuid4().hex
    SESSIONS[token] = {"email": "admin@local", "name": "Admin",
                       "mobile": "", "created": time.time()}
    return {"ok": True, "token": token, "name": "Admin", "admin": True}
