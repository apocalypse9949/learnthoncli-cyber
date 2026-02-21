from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
import uvicorn
import os
from pathlib import Path
from src.database.storage import Storage, Alert, IOC
from src.config import settings

app = FastAPI(title="TIS Fusion Dashboard")

# Setup Templates
BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Database Connection
storage = Storage()

@app.get("/", response_class=HTMLResponse)
async def read_dashboard(request: Request):
    # Fetch recent alerts
    alerts = storage.db.query(Alert).order_by(Alert.timestamp.desc()).limit(50).all()
    
    # Fetch IOC stats
    ioc_count = storage.db.query(IOC).count()
    alert_count = storage.db.query(Alert).count()
    
    return templates.TemplateResponse("index.html", {
        "request": request,
        "alerts": alerts,
        "ioc_count": ioc_count,
        "alert_count": alert_count,
        "mode": "Live"
    })

@app.get("/api/alerts")
async def get_alerts():
    alerts = storage.db.query(Alert).order_by(Alert.timestamp.desc()).limit(20).all()
    return [{"id": a.id, "timestamp": a.timestamp, "ioc": a.ioc_value, "risk": a.risk_score, "rule": a.rule_name} for a in alerts]

def run_server():
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")

if __name__ == "__main__":
    run_server()
