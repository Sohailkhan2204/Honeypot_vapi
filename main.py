from fastapi import FastAPI, Header, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional, List, Dict, Any, Union
import os, re, httpx
from datetime import datetime

# ======================================================
# APP SETUP
# ======================================================

app = FastAPI(title="Agentic Honeypot API")

# ======================================================
# ENV VARIABLES
# ======================================================

HONEYPOT_API_KEY = os.getenv("HONEYPOT_API_KEY")
VAPI_API_KEY = os.getenv("VAPI_API_KEY")
VAPI_ASSISTANT_ID = os.getenv("VAPI_ASSISTANT_ID")

if not HONEYPOT_API_KEY:
    raise RuntimeError("HONEYPOT_API_KEY not set")
if not VAPI_API_KEY:
    raise RuntimeError("VAPI_API_KEY not set")
if not VAPI_ASSISTANT_ID:
    raise RuntimeError("VAPI_ASSISTANT_ID not set")

# ======================================================
# MODELS
# ======================================================

class Message(BaseModel):
    sender: str
    text: str
    timestamp: Union[int, str]

class Metadata(BaseModel):
    channel: Optional[str] = "SMS"
    language: Optional[str] = "English"
    locale: Optional[str] = "IN"

class HoneypotRequest(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: Optional[List[Message]] = []
    metadata: Optional[Metadata] = None

class HoneypotResponse(BaseModel):
    status: str
    reply: str

class Intelligence(BaseModel):
    bankAccounts: List[str] = []
    upiIds: List[str] = []
    phishingLinks: List[str] = []
    phoneNumbers: List[str] = []
    suspiciousKeywords: List[str] = []

# ======================================================
# SESSION STORE
# ======================================================

sessions: Dict[str, Dict[str, Any]] = {}

# ======================================================
# SCAM DETECTION
# ======================================================

SCAM_KEYWORDS = [
    "otp","urgent","verify","blocked","suspended","upi","bank","account",
    "kyc","immediately","click","link","transfer","payment","freeze"
]

def detect_scam(text: str, history: List[Message]) -> bool:
    combined = text.lower()
    for h in history:
        if h.sender == "scammer":
            combined += " " + h.text.lower()
    return sum(1 for k in SCAM_KEYWORDS if k in combined) >= 2

# ======================================================
# INTEL EXTRACTION
# ======================================================

def extract_intel(text: str, intel: Intelligence):
    for acc in re.findall(r"\b\d{9,18}\b", text):
        if acc not in intel.bankAccounts:
            intel.bankAccounts.append(acc)

    for upi in re.findall(r"[\w.+-]+@[\w]+", text):
        if not upi.endswith((".com",".in")) and upi not in intel.upiIds:
            intel.upiIds.append(upi)

    for ph in re.findall(r"(?:\+91[\-\s]?)?[6-9]\d{9}", text):
        if ph not in intel.phoneNumbers:
            intel.phoneNumbers.append(ph)

    for link in re.findall(r"https?://\S+", text):
        if link not in intel.phishingLinks:
            intel.phishingLinks.append(link)

    for k in SCAM_KEYWORDS:
        if k in text.lower() and k not in intel.suspiciousKeywords:
            intel.suspiciousKeywords.append(k)

# ======================================================
# VAPI AGENT
# ======================================================

async def vapi_reply(message: str, history: List[Message]) -> str:
    context = []
    for h in history:
        role = "Scammer" if h.sender == "scammer" else "You"
        context.append(f"{role}: {h.text}")
    context.append(f"Scammer: {message}")
    context.append("Reply as a confused, polite elderly person. Do not accuse.")

    async with httpx.AsyncClient() as client:
        r = await client.post(
            "https://api.vapi.ai/chat",
            headers={
                "Authorization": f"Bearer {VAPI_API_KEY}",
                "Content-Type": "application/json"
            },
            json={
                "assistantId": VAPI_ASSISTANT_ID,
                "input": "\n".join(context)
            },
            timeout=30
        )

        if r.status_code == 200:
            data = r.json()
            if data.get("output"):
                return data["output"][0]["content"]

    return "Sorry, could you explain that again?"

# ======================================================
# GUVI CALLBACK
# ======================================================

async def send_to_guvi(session_id: str, s: Dict[str, Any]):
    intel = s["intel"]
    payload = {
        "sessionId": session_id,
        "scamDetected": True,
        "totalMessagesExchanged": s["count"],
        "extractedIntelligence": intel.dict(),
        "agentNotes": s["notes"]
    }

    async with httpx.AsyncClient() as client:
        await client.post(
            "https://hackathon.guvi.in/api/updateHoneyPotFinalResult",
            json=payload,
            timeout=10
        )

# ======================================================
# MAIN ENDPOINT (BOTH PATHS)
# ======================================================

@app.post("/honeypot/message", response_model=HoneypotResponse)
@app.post("/honeypot/webhook", response_model=HoneypotResponse)
async def honeypot(
    req: HoneypotRequest,
    bg: BackgroundTasks,
    x_api_key: str = Header(None, alias="x-api-key")
):
    if x_api_key != HONEYPOT_API_KEY:
        raise HTTPException(status_code=401)

    sid = req.sessionId
    msg = req.message.text
    history = req.conversationHistory or []

    if sid not in sessions:
        sessions[sid] = {
            "count": 0,
            "scam": False,
            "final": False,
            "intel": Intelligence(),
            "notes": ""
        }

    s = sessions[sid]
    s["count"] += 1

    if req.message.sender == "scammer" and detect_scam(msg, history):
        s["scam"] = True

    extract_intel(msg, s["intel"])

    s["notes"] = "Scammer used urgency and payment redirection"

    reply = await vapi_reply(msg, history)

    should_send = (
        s["scam"] and not s["final"] and
        (s["count"] >= 3 or s["intel"].upiIds or s["intel"].phishingLinks)
    )

    if should_send:
        s["final"] = True
        bg.add_task(send_to_guvi, sid, s)

    return HoneypotResponse(status="success", reply=reply)

# ======================================================
# HEALTH
# ======================================================

@app.get("/health")
async def health():
    return {"status": "ok"}
