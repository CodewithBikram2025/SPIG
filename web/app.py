"""
SPIG Web Application Server.
High-performance FastAPI server providing:
- Role-based Authentication (SecOps Enterprise vs Standard User)
- Real-time 6-Layer Rust Scanner invocation with live evidence reporting
- Zero-Day Attack Simulation Studio
- Tamper-Evident SHA-256 Audit Ledger & Cryptographic Chain Verifier
- Quarantine Vault & Release Authorization
- Policy Engine Configuration
"""
import os
import sys
import json
import uuid
import time
import shutil
import sqlite3
from pathlib import Path
from typing import Optional, List, Dict, Any

from fastapi import FastAPI, Request, Response, Depends, HTTPException, UploadFile, File, Form, Header
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# Internal imports
sys.path.insert(0, str(Path("D:/SPIG/web")))
import auth
import scanner_service

app = FastAPI(
    title="SPIG - Secure Pipeline for Image Guarding",
    description="Enterprise Zero-Day Image Security Gateway & 6-Layer Inspection Engine",
    version="2.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = Path("D:/SPIG")
STATIC_DIR = BASE_DIR / "web" / "static"
TEMPLATES_DIR = BASE_DIR / "web" / "templates"
SAFE_DIR = BASE_DIR / "web" / "safe_downloads"

STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
SAFE_DIR.mkdir(parents=True, exist_ok=True)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Database initialization
auth.init_db()


# --- Dependency for User Authentication ---
async def get_current_user(request: Request, authorization: Optional[str] = Header(None)) -> Optional[Dict[str, Any]]:
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
    if not token:
        token = request.cookies.get("spig_session")
    if token:
        return auth.get_user_from_token(token)
    return None


async def require_user(current_user: Optional[Dict[str, Any]] = Depends(get_current_user)) -> Dict[str, Any]:
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return current_user


async def require_admin(current_user: Dict[str, Any] = Depends(require_user)) -> Dict[str, Any]:
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="SecOps Administrator privileges required")
    return current_user


# --- HTML Page Routes ---
@app.get("/", response_class=HTMLResponse)
async def index_page(request: Request, current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    html_file = TEMPLATES_DIR / "index.html"
    if not html_file.exists():
        return HTMLResponse("<h1>SPIG Web UI Loading...</h1>")
    with open(html_file, "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    html_file = TEMPLATES_DIR / "login.html"
    if not html_file.exists():
        return HTMLResponse("<h1>Login Page Initializing...</h1>")
    with open(html_file, "r", encoding="utf-8") as f:
        return HTMLResponse(f.read())


# --- Authentication API Models & Endpoints ---
class LoginRequest(BaseModel):
    username_or_email: str
    password: str


class SignupRequest(BaseModel):
    username: str
    email: str
    full_name: str
    password: str
    role: str = "user"


@app.post("/api/auth/login")
async def api_login(req: LoginRequest, response: Response):
    user = auth.authenticate_user(req.username_or_email, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username/email or password")

    token = auth.create_session(user["id"])
    response.set_cookie(
        key="spig_session",
        value=token,
        httponly=False,  # Allow frontend JS to read or use Authorization header
        max_age=86400 * 7,
        path="/"
    )
    scanner_service.append_audit_log("USER_LOGIN", {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"]
    })
    return {
        "success": True,
        "token": token,
        "user": user
    }


@app.post("/api/auth/signup")
async def api_signup(req: SignupRequest, response: Response):
    if len(req.username.strip()) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters")
    if len(req.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    if "@" not in req.email:
        raise HTTPException(status_code=400, detail="Invalid email address")

    role = "admin" if req.role == "admin" else "user"
    try:
        user = auth.create_user(
            username=req.username,
            email=req.email,
            full_name=req.full_name,
            password=req.password,
            role=role
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="Username or email is already registered")

    token = auth.create_session(user["id"])
    response.set_cookie(
        key="spig_session",
        value=token,
        httponly=False,
        max_age=86400 * 7,
        path="/"
    )
    scanner_service.append_audit_log("USER_REGISTERED", {
        "user_id": user["id"],
        "username": user["username"],
        "role": user["role"]
    })
    return {
        "success": True,
        "token": token,
        "user": user
    }


@app.get("/api/auth/me")
async def api_me(current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    if not current_user:
        return {"authenticated": False, "user": None}
    return {"authenticated": True, "user": current_user}


@app.post("/api/auth/switch-role")
async def api_switch_role(current_user: Dict[str, Any] = Depends(require_user)):
    """Dynamically toggle demo role between admin and user in both database and session."""
    new_role = "user" if current_user.get("role") == "admin" else "admin"
    conn = sqlite3.connect(str(auth.DB_PATH))
    c = conn.cursor()
    c.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, current_user["id"]))
    conn.commit()
    conn.close()
    current_user["role"] = new_role
    scanner_service.append_audit_log("USER_ROLE_SWITCHED", {
        "user_id": current_user["id"],
        "username": current_user["username"],
        "new_role": new_role
    })
    return {"success": True, "new_role": new_role, "user": current_user}


@app.post("/api/auth/logout")
async def api_logout(request: Request, response: Response, current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    token = request.cookies.get("spig_session")
    if token:
        auth.delete_session(token)
    response.delete_cookie("spig_session", path="/")
    return {"success": True}


# --- Scanning API Endpoints ---
@app.post("/api/scan/upload")
async def api_scan_upload(
    file: UploadFile = File(...),
    current_user: Optional[Dict[str, Any]] = Depends(get_current_user)
):
    user_id = current_user["id"] if current_user else None
    content = await file.read()
    if len(content) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty (0 bytes)")
    if len(content) > 256 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File size exceeds maximum cap of 256 MiB")

    result = await scanner_service.scan_uploaded_bytes(content, file.filename, user_id=user_id)
    return result


@app.get("/api/scans/history")
async def api_scan_history(current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    conn = sqlite3.connect(str(auth.DB_PATH))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    if current_user and current_user.get("role") == "admin":
        c.execute("""
            SELECT s.uuid, s.filename, s.file_size, s.sha256, s.verdict, s.anomaly_score, 
                   s.detected_format, s.scan_time_ms, s.created_at, u.username
            FROM user_scans s
            LEFT JOIN users u ON s.user_id = u.id
            ORDER BY s.id DESC LIMIT 100
        """)
    elif current_user:
        c.execute("""
            SELECT uuid, filename, file_size, sha256, verdict, anomaly_score, 
                   detected_format, scan_time_ms, created_at, NULL as username
            FROM user_scans
            WHERE user_id = ?
            ORDER BY id DESC LIMIT 50
        """, (current_user["id"],))
    else:
        c.execute("""
            SELECT uuid, filename, file_size, sha256, verdict, anomaly_score, 
                   detected_format, scan_time_ms, created_at, 'Anonymous' as username
            FROM user_scans
            ORDER BY id DESC LIMIT 20
        """)

    scans = [dict(r) for r in c.fetchall()]
    conn.close()
    return {"scans": scans}


# --- Zero-Day Attack Simulator Endpoints ---
class AttackRequest(BaseModel):
    attack_type: str


@app.post("/api/simulator/attack")
async def api_simulator_attack(req: AttackRequest, current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    user_id = current_user["id"] if current_user else None
    sim_dir = scanner_service.UPLOADS_DIR / "simulator"
    sim_dir.mkdir(parents=True, exist_ok=True)

    filename_map = {
        "malformed_jpeg": "malformed_jpeg.jpg",
        "decompression_bomb": "decompression_bomb.png",
        "polyglot_jpeg_zip": "polyglot_jpeg_zip.jpg",
        "executable_in_metadata": "executable_in_metadata.jpg",
        "valid_safe": "valid_safe.jpg"
    }
    filename = filename_map.get(req.attack_type, "exploit.bin")
    file_uuid = str(uuid.uuid4())
    file_path = sim_dir / f"{file_uuid}_{filename}"

    if req.attack_type == "malformed_jpeg" and scanner_service.simulator:
        scanner_service.simulator.create_malformed_jpeg(str(file_path))
    elif req.attack_type == "decompression_bomb" and scanner_service.simulator:
        scanner_service.simulator.create_decompression_bomb_png(str(file_path))
    elif req.attack_type == "polyglot_jpeg_zip" and scanner_service.simulator:
        scanner_service.simulator.create_polyglot_jpeg_zip(str(file_path))
    elif req.attack_type == "executable_in_metadata" and scanner_service.simulator:
        scanner_service.simulator.create_executable_in_metadata_jpeg(str(file_path))
    elif req.attack_type == "valid_safe" and scanner_service.simulator:
        scanner_service.simulator.create_valid_jpeg(str(file_path))
    else:
        sample_path = BASE_DIR / "test_samples" / filename
        if sample_path.exists():
            shutil.copy2(sample_path, file_path)
        else:
            raise HTTPException(status_code=400, detail=f"Attack type {req.attack_type} not found")

    result = await scanner_service.scan_file_path(file_path, filename, user_id=user_id)
    return result


@app.post("/api/simulator/benchmark")
async def api_simulator_benchmark(current_user: Optional[Dict[str, Any]] = Depends(get_current_user)):
    user_id = current_user["id"] if current_user else None
    attacks = [
        ("malformed_jpeg", "Malformed JPEG (Buffer Over-Read)"),
        ("decompression_bomb", "Decompression Bomb (Zip/Gz Memory Exhaustion)"),
        ("polyglot_jpeg_zip", "Polyglot JPEG + ZIP (Dual Format Injection)"),
        ("executable_in_metadata", "Embedded Executable in EXIF (PE Header MZ)"),
        ("valid_safe", "Standard Valid Safe Photo (Clean Baseline)")
    ]
    results = []
    sim_dir = scanner_service.UPLOADS_DIR / "simulator"
    sim_dir.mkdir(parents=True, exist_ok=True)

    for key, name in attacks:
        file_uuid = str(uuid.uuid4())
        filename = f"{key}.bin"
        file_path = sim_dir / f"{file_uuid}_{filename}"
        if key == "malformed_jpeg" and scanner_service.simulator:
            scanner_service.simulator.create_malformed_jpeg(str(file_path))
        elif key == "decompression_bomb" and scanner_service.simulator:
            scanner_service.simulator.create_decompression_bomb_png(str(file_path))
        elif key == "polyglot_jpeg_zip" and scanner_service.simulator:
            scanner_service.simulator.create_polyglot_jpeg_zip(str(file_path))
        elif key == "executable_in_metadata" and scanner_service.simulator:
            scanner_service.simulator.create_executable_in_metadata_jpeg(str(file_path))
        elif key == "valid_safe" and scanner_service.simulator:
            scanner_service.simulator.create_valid_jpeg(str(file_path))
        else:
            sample_path = BASE_DIR / "test_samples" / f"{key}.jpg"
            if sample_path.exists():
                shutil.copy2(sample_path, file_path)

        scan_res = await scanner_service.scan_file_path(file_path, name, user_id=user_id)
        results.append({
            "key": key,
            "name": name,
            "verdict": scan_res.get("verdict"),
            "anomaly_score": scan_res.get("anomaly_score"),
            "elapsed_ms": scan_res.get("scan_elapsed_ms"),
            "detected_format": scan_res.get("detected_format"),
            "layers": scan_res.get("layers", [])
        })

    return {"benchmark_results": results, "timestamp": time.time()}


# --- Quarantine Vault Endpoints ---
@app.get("/api/quarantine/list")
async def api_quarantine_list(current_user: Dict[str, Any] = Depends(require_user)):
    conn = sqlite3.connect(str(auth.DB_PATH))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM quarantine_queue ORDER BY intercepted_at DESC LIMIT 100")
    items = [dict(r) for r in c.fetchall()]
    conn.close()
    return {"quarantined_items": items}


@app.post("/api/quarantine/release/{uuid}")
async def api_quarantine_release(uuid: str, current_user: Dict[str, Any] = Depends(require_admin)):
    conn = sqlite3.connect(str(auth.DB_PATH))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM quarantine_queue WHERE uuid = ?", (uuid,))
    item = c.fetchone()
    if not item:
        conn.close()
        raise HTTPException(status_code=404, detail="Quarantine record not found")

    file_path = Path(item["file_path"])
    safe_dest = SAFE_DIR / f"{uuid}_{item['filename']}"
    if file_path.exists():
        shutil.copy2(file_path, safe_dest)

    now = time.time()
    c.execute("""
        UPDATE quarantine_queue
        SET status = 'RELEASED', reviewed_by = ?, reviewed_at = ?
        WHERE uuid = ?
    """, (current_user["username"], now, uuid))
    conn.commit()
    conn.close()

    scanner_service.append_audit_log("QUARANTINE_RELEASED_BY_ADMIN", {
        "uuid": uuid,
        "filename": item["filename"],
        "released_by": current_user["username"],
        "destination": str(safe_dest)
    })
    return {"success": True, "message": f"File {item['filename']} approved and released to Safe Vault."}


@app.delete("/api/quarantine/delete/{uuid}")
async def api_quarantine_delete(uuid: str, current_user: Dict[str, Any] = Depends(require_admin)):
    conn = sqlite3.connect(str(auth.DB_PATH))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT * FROM quarantine_queue WHERE uuid = ?", (uuid,))
    item = c.fetchone()
    if not item:
        conn.close()
        raise HTTPException(status_code=404, detail="Quarantine record not found")

    file_path = Path(item["file_path"])
    if file_path.exists():
        try:
            file_path.unlink()
        except Exception:
            pass

    now = time.time()
    c.execute("""
        UPDATE quarantine_queue
        SET status = 'DESTROYED', reviewed_by = ?, reviewed_at = ?
        WHERE uuid = ?
    """, (current_user["username"], now, uuid))
    conn.commit()
    conn.close()

    scanner_service.append_audit_log("QUARANTINE_DESTROYED_BY_ADMIN", {
        "uuid": uuid,
        "filename": item["filename"],
        "destroyed_by": current_user["username"]
    })
    return {"success": True, "message": f"File {item['filename']} permanently destroyed from quarantine."}


# --- Audit Explorer & Cryptographic Chain Endpoints ---
@app.get("/api/audit/logs")
async def api_audit_logs(
    limit: int = 150,
    filter: Optional[str] = None,
    search: Optional[str] = None,
    current_user: Dict[str, Any] = Depends(require_user)
):
    records = scanner_service.get_audit_records(limit=limit, event_filter=filter, search=search)
    return {"records": records, "count": len(records)}


@app.get("/api/audit/verify")
async def api_audit_verify(current_user: Dict[str, Any] = Depends(require_user)):
    verification_report = scanner_service.verify_cryptographic_audit_chain()
    return verification_report


# --- Dashboard Stats & System Config Endpoints ---
@app.get("/api/stats")
async def api_stats():
    return scanner_service.get_dashboard_metrics()


@app.get("/api/config")
async def api_get_config(current_user: Dict[str, Any] = Depends(require_user)):
    return scanner_service.get_config()


@app.post("/api/config")
async def api_save_config(config: Dict[str, Any], current_user: Dict[str, Any] = Depends(require_admin)):
    ok = scanner_service.save_config(config)
    if not ok:
        raise HTTPException(status_code=500, detail="Failed to write configuration file")
    scanner_service.append_audit_log("CONFIG_UPDATED_BY_ADMIN", {
        "admin": current_user["username"]
    })
    return {"success": True, "config": config}


# --- Safe File Download Route ---
@app.get("/api/download/safe/{filename}")
async def api_download_safe(filename: str):
    file_path = SAFE_DIR / filename
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="File not found in Safe Vault")
    return FileResponse(path=file_path, filename=filename.split("_", 1)[-1])
