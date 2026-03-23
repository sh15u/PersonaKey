from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from typing import Optional, Dict, Any, List

from fastapi import FastAPI, Depends, HTTPException, status, Header, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
from starlette.staticfiles import StaticFiles

from .db import (
    init_db,
    create_user,
    get_user_by_email,
    get_user_by_id,
    create_identity,
    list_identities,
    get_identity,
    update_identity,
    create_share,
    get_share_by_token,
    is_share_valid,
    audit_log,
    list_audit_logs,
    revoke_share,
    list_shares_for_owner,
    list_audit_logs_filtered,
    export_user_bundle,
    soft_delete_user,
)
from .security import hash_password, verify_password, create_access_token, decode_access_token


app = FastAPI(
    title="Identity & Profile Management API [CM3070]",
    version="FINAL",
    description="Context aware preferred names, locale variants, UI demonstration, consent sharing, audit logs, and rate limiting.",
)

@app.on_event("startup")
def _startup():
    init_db()


app.add_middleware(
    SessionMiddleware,
    secret_key=os.environ.get("SESSION_SECRET", "dev-secret-change-me"),
)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


# utilities section below
def _client_meta(request: Request):
    ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    return ip, ua


_RATE_BUCKETS = defaultdict(lambda: deque())

def rate_limit(key: str, limit: int, window_seconds: int) -> bool:
    """Return True if allowed, False if rate-limited (in-memory prototype)."""
    now = time.time()
    q = _RATE_BUCKETS[key]
    while q and (now - q[0]) > window_seconds:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


# models section below
class RegisterIn(BaseModel):
    email: str
    password: str = Field(..., min_length=8)
    display_name: Optional[str] = None

class LoginIn(BaseModel):
    email: str
    password: str

class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"

class ProfileIn(BaseModel):
    pronouns: Optional[str] = None
    public_bio: Optional[str] = None
    website: Optional[str] = None
    avatar_url: Optional[str] = None

class IdentityIn(BaseModel):
    contexts: Dict[str, str]
    i18n: Optional[Dict[str, Dict[str, str]]] = None
    is_public: bool = False
    profile: Optional[ProfileIn] = None

class IdentityOut(BaseModel):
    id: int
    owner_user_id: int
    contexts: Dict[str, str]
    i18n: Optional[Dict[str, Dict[str, str]]] = None
    is_public: bool
    profile: Optional[Dict[str, Any]] = None

class PreferredNameOut(BaseModel):
    identity_id: int
    context: str
    preferred_name: str
    locale_used: Optional[str] = None

class ShareCreateRequest(BaseModel):
    context: str = Field(..., example="professional")
    expires_in_hours: int = Field(24, ge=1, le=168)

class ShareCreateResponse(BaseModel):
    token: str
    url: str
    context: str
    expires_at: str


# auth dependency section below
bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Dict[str, Any]:
    if not credentials or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    token = credentials.credentials.strip()
    payload = decode_access_token(token)
    user = get_user_by_id(payload["sub"])
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User no longer exists")
    return user


# health section below
@app.get("/health")
def health():
    return {"status": "ok"}


# auth api section below
@app.post("/auth/register", status_code=201)
def register(data: RegisterIn, request: Request):
    ip, ua = _client_meta(request)
    if get_user_by_email(data.email):
        audit_log(action="register", outcome="fail", detail="Email already registered", ip=ip, user_agent=ua)
        raise HTTPException(status_code=409, detail="Email already registered")

    pw_hash = hash_password(data.password)
    user_id = create_user(email=data.email, pw_hash=pw_hash, display_name=data.display_name or "")
    audit_log(action="register", outcome="success", actor_user_id=user_id, ip=ip, user_agent=ua)
    return {"user_id": user_id}


@app.post("/auth/login", response_model=TokenOut)
def login(data: LoginIn, request: Request):
    ip, ua = _client_meta(request)

    if not rate_limit(f"login:{ip}", limit=5, window_seconds=60):
        audit_log(action="login", outcome="rate_limited", detail="Too many attempts", ip=ip, user_agent=ua)
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again soon.")

    user = get_user_by_email(data.email)
    if not user or not verify_password(data.password, user["pw_hash"]):
        audit_log(action="login", outcome="fail", detail="Invalid credentials", ip=ip, user_agent=ua)
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_access_token(subject=str(user["id"]))
    audit_log(action="login", outcome="success", actor_user_id=user["id"], ip=ip, user_agent=ua)
    return TokenOut(access_token=token)


# identities api section below
@app.post("/identities", response_model=IdentityOut, status_code=201)
def create_identity_route(data: IdentityIn, request: Request, user=Depends(get_current_user)):
    ip, ua = _client_meta(request)

    profile_dict = data.profile.dict() if data.profile else None
    new_id = create_identity(
        owner_user_id=user["id"],
        contexts=data.contexts,
        i18n=data.i18n,
        is_public=data.is_public,
        profile=profile_dict,
    )
    audit_log(action="identity_create", outcome="success", actor_user_id=user["id"], identity_id=new_id, ip=ip, user_agent=ua)
    ident = get_identity(new_id, owner_user_id=user["id"])
    return IdentityOut(**ident)


@app.get("/identities", response_model=List[IdentityOut])
def list_identities_route(user=Depends(get_current_user)):
    items = list_identities(owner_user_id=user["id"])
    return [IdentityOut(**x) for x in items]


@app.get("/identities/{identity_id}", response_model=IdentityOut)
def get_identity_route(identity_id: int, user=Depends(get_current_user)):
    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")
    return IdentityOut(**ident)


@app.put("/identities/{identity_id}", response_model=IdentityOut)
def update_identity_route(identity_id: int, data: IdentityIn, request: Request, user=Depends(get_current_user)):
    ip, ua = _client_meta(request)

    profile_dict = data.profile.dict() if data.profile else None
    ok = update_identity(
        identity_id=identity_id,
        owner_user_id=user["id"],
        contexts=data.contexts,
        i18n=data.i18n,
        is_public=data.is_public,
        profile=profile_dict,
    )
    if not ok:
        audit_log(action="identity_update", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, detail="Not found", ip=ip, user_agent=ua)
        raise HTTPException(status_code=404, detail="Not found")

    audit_log(action="identity_update", outcome="success", actor_user_id=user["id"], identity_id=identity_id, ip=ip, user_agent=ua)
    ident = get_identity(identity_id, owner_user_id=user["id"])
    return IdentityOut(**ident)


@app.get("/identities/{identity_id}/preferred-name", response_model=PreferredNameOut)
def preferred_name(
    identity_id: int,
    context: str,
    request: Request,
    accept_language: Optional[str] = Header(default=None, alias="Accept-Language"),
    user=Depends(get_current_user),
):
    ip, ua = _client_meta(request)

    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        audit_log(action="preferred_name", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, context=context, detail="Not found", ip=ip, user_agent=ua)
        raise HTTPException(status_code=404, detail="Not found")

    locale = None
    if accept_language:
        locale = accept_language.split(",")[0].strip()

    if locale and ident.get("i18n") and locale in ident["i18n"] and context in ident["i18n"][locale]:
        audit_log(action="preferred_name", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=context, detail=f"locale={locale}", ip=ip, user_agent=ua)
        return PreferredNameOut(identity_id=identity_id, context=context, preferred_name=ident["i18n"][locale][context], locale_used=locale)

    if context not in ident["contexts"]:
        audit_log(action="preferred_name", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, context=context, detail="Unknown context", ip=ip, user_agent=ua)
        raise HTTPException(status_code=422, detail=f"Unknown context '{context}'. Available: {list(ident['contexts'].keys())}")

    audit_log(action="preferred_name", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=context, ip=ip, user_agent=ua)
    return PreferredNameOut(identity_id=identity_id, context=context, preferred_name=ident["contexts"][context], locale_used=None)


# sharing api section below
@app.post("/identities/{identity_id}/shares", response_model=ShareCreateResponse)
def create_identity_share(identity_id: int, payload: ShareCreateRequest, request: Request, user=Depends(get_current_user)):
    ip, ua = _client_meta(request)

    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        audit_log(action="share_create", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, detail="Not found", ip=ip, user_agent=ua)
        raise HTTPException(status_code=404, detail="Identity not found")

    ctx = payload.context.strip()
    if ctx not in ident["contexts"]:
        audit_log(action="share_create", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, context=ctx, detail="Context missing", ip=ip, user_agent=ua)
        raise HTTPException(status_code=400, detail="Context not found on identity")

    share = create_share(owner_user_id=user["id"], identity_id=identity_id, context=ctx, expires_in_hours=payload.expires_in_hours)
    audit_log(action="share_create", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=ctx, share_token=share["token"], ip=ip, user_agent=ua)
    return ShareCreateResponse(token=share["token"], url=f"/share/{share['token']}", context=ctx, expires_at=share["expires_at"])


@app.get("/share/{token}")
def access_share(token: str, request: Request):
    ip, ua = _client_meta(request)

    if not rate_limit(f"share:{ip}", limit=30, window_seconds=60):
        audit_log(action="share_access", outcome="rate_limited", share_token=token, detail="Too many requests", ip=ip, user_agent=ua)
        raise HTTPException(status_code=429, detail="Too many requests. Try again soon.")

    share = get_share_by_token(token)
    if not share or not is_share_valid(share):
        audit_log(action="share_access", outcome="fail", share_token=token, detail="Invalid/expired/revoked", ip=ip, user_agent=ua)
        raise HTTPException(status_code=404, detail="Share link invalid or expired")

    ident = get_identity(int(share["identity_id"]), owner_user_id=int(share["owner_user_id"]))
    if not ident:
        audit_log(action="share_access", outcome="fail", share_token=token, detail="Identity missing", ip=ip, user_agent=ua)
        raise HTTPException(status_code=404, detail="Share link invalid")

    ctx = share["context"]
    value = ident["contexts"].get(ctx)
    audit_log(action="share_access", outcome="success", identity_id=ident["id"], context=ctx, share_token=token, ip=ip, user_agent=ua)
    return {"context": ctx, "value": value}


# ui helper section below
def get_ui_user(request: Request) -> Dict[str, Any]:
    token = request.session.get("access_token")
    if not token:
        raise HTTPException(status_code=401, detail="Not logged in")
    try:
        payload = decode_access_token(token)
    except Exception:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")
    user = get_user_by_id(payload["sub"])
    if not user:
        request.session.clear()
        raise HTTPException(status_code=401, detail="User no longer exists")
    return user


from fastapi.responses import RedirectResponse
from fastapi import HTTPException

@app.exception_handler(HTTPException)
async def ui_http_exception_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/ui") and exc.status_code == 401:
        return RedirectResponse(url="/ui/login", status_code=303)
    return HTMLResponse(content=str(exc.detail), status_code=exc.status_code)


# ui routes section below
@app.get("/ui/register", response_class=HTMLResponse)
def ui_register_get(request: Request):
    return templates.TemplateResponse("register.html", {"request": request, "error": None, "logged_in": False})

@app.post("/ui/register")
def ui_register_post(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    display_name: str = Form(""),
):
    ip, ua = _client_meta(request)
    if get_user_by_email(email):
        return templates.TemplateResponse("register.html", {"request": request, "error": "Email already registered", "logged_in": False})

    user_id = create_user(email=email, pw_hash=hash_password(password), display_name=display_name or "")
    audit_log(action="register_ui", outcome="success", actor_user_id=user_id, ip=ip, user_agent=ua)
    return RedirectResponse(url="/ui/login", status_code=303)


@app.get("/ui/login", response_class=HTMLResponse)
def ui_login_get(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "error": None, "logged_in": False})


@app.post("/ui/login")
def ui_login_post(request: Request, email: str = Form(...), password: str = Form(...)):
    ip, ua = _client_meta(request)

    if not rate_limit(f"login_ui:{ip}", limit=5, window_seconds=60):
        return templates.TemplateResponse("login.html", {"request": request, "error": "Too many attempts. Try again soon.", "logged_in": False})

    user = get_user_by_email(email)
    if not user or not verify_password(password, user["pw_hash"]):
        audit_log(action="login_ui", outcome="fail", detail="Invalid credentials", ip=ip, user_agent=ua)
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid email or password", "logged_in": False})

    token = create_access_token(subject=str(user["id"]))
    request.session["access_token"] = token
    audit_log(action="login_ui", outcome="success", actor_user_id=user["id"], ip=ip, user_agent=ua)
    return RedirectResponse(url="/ui", status_code=303)


@app.get("/ui/logout")
def ui_logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/ui/login", status_code=303)


@app.get("/ui/home", response_class=HTMLResponse)
def ui_home(request: Request):
    token = request.session.get("access_token")
    if token:
        return RedirectResponse(url="/ui", status_code=303)
    return templates.TemplateResponse("home.html", {"request": request, "logged_in": False})


@app.get("/ui/profile", response_class=HTMLResponse)
def ui_profile(request: Request):
    user = get_ui_user(request)
    logs = list_audit_logs(actor_user_id=user["id"], limit=100)
    last_login = None
    for row in logs:
        if row.get("action") in ("login_ui", "login"):
            last_login = row.get("ts")
            break

    return templates.TemplateResponse(
        "profile.html",
        {
            "request": request,
            "user": user,
            "last_login": last_login,
            "logged_in": True,
        },
    )

from fastapi.responses import JSONResponse

@app.get("/ui/export")
def ui_export(request: Request):
    user = get_ui_user(request)
    bundle = export_user_bundle(user_id=int(user["id"])) # redact secrets but just excluded pw_hash
    if bundle.get("user") and "pw_hash" in bundle["user"]:
        bundle["user"].pop("pw_hash", None)
    return JSONResponse(content=bundle)

@app.get("/ui/delete", response_class=HTMLResponse)
def ui_delete_get(request: Request):
    user = get_ui_user(request)
    return templates.TemplateResponse(
        "delete_confirm.html",
        {"request": request, "user": user, "logged_in": True},
    )


@app.post("/ui/delete")
def ui_delete_post(request: Request, confirm: str = Form("")):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)

    if confirm.strip().lower() != "delete":
        return templates.TemplateResponse(
            "delete_confirm.html",
            {
                "request": request,
                "user": user,
                "logged_in": True,
                "error": "Please type DELETE to confirm.",
            },
        )

    soft_delete_user(user_id=int(user["id"]))
    audit_log(action="account_delete_ui", outcome="success", actor_user_id=int(user["id"]), ip=ip, user_agent=ua)

    request.session.clear()
    return RedirectResponse(url="/ui/home", status_code=303)


@app.get("/ui/shares", response_class=HTMLResponse)
def ui_shares(request: Request):
    user = get_ui_user(request)
    shares = list_shares_for_owner(owner_user_id=user["id"], limit=30)
    return templates.TemplateResponse(
        "shares.html",
        {"request": request, "user": user, "shares": shares, "logged_in": True},
    )

@app.get("/ui/playground", response_class=HTMLResponse)
def ui_playground(request: Request):
    user = get_ui_user(request)
    items = list_identities(owner_user_id=user["id"])
    all_contexts = set()
    all_locales = set()
    for it in items:
        for k in it["contexts"].keys():
            all_contexts.add(k)
        if it.get("i18n"):
            for loc in it["i18n"].keys():
                all_locales.add(loc)

    common_locales = ["ja-JP", "en-US", "en-GB", "ko-KR", "zh-CN", "fr-FR", "de-DE"]
    for loc in sorted(all_locales):
        if loc not in common_locales:
            common_locales.append(loc)

    return templates.TemplateResponse(
        "playground.html",
        {
            "request": request,
            "user": user,
            "items": items,
            "contexts": sorted(all_contexts) if all_contexts else ["professional", "casual", "legal"],
            "common_locales": common_locales,
            "logged_in": True,
            "result": None,
            "share_link": None,
            "error": None,
        },
    )

@app.post("/ui/playground", response_class=HTMLResponse)
def ui_playground_post(
    request: Request,
    identity_id: int = Form(...),
    context: str = Form(...),
    locale_select: str = Form(""),
    locale_custom: str = Form(""),
    action: str = Form(...), 
    expires_in_hours: int = Form(24),
):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)

    items = list_identities(owner_user_id=user["id"])
    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        return templates.TemplateResponse(
            "playground.html",
            {
                "request": request,
                "user": user,
                "items": items,
                "contexts": ["professional", "casual", "legal"],
                "common_locales": ["ja-JP", "en-US", "en-GB", "ko-KR", "zh-CN", "fr-FR", "de-DE"],
                "logged_in": True,
                "result": None,
                "share_link": None,
                "error": "Identity not found.",
            },
        )

    ctx = (context or "").strip()
    locale = (locale_custom or "").strip() or (locale_select or "").strip() or None

    all_contexts = set()
    all_locales = set()
    for it in items:
        for k in it["contexts"].keys():
            all_contexts.add(k)
        if it.get("i18n"):
            for loc in it["i18n"].keys():
                all_locales.add(loc)
    common_locales = ["ja-JP", "en-US", "en-GB", "ko-KR", "zh-CN", "fr-FR", "de-DE"]
    for loc in sorted(all_locales):
        if loc not in common_locales:
            common_locales.append(loc)

    if action == "preview":
        locale_used = None
        preferred = None

        if locale and ident.get("i18n") and locale in ident["i18n"] and ctx in ident["i18n"][locale]:
            preferred = ident["i18n"][locale][ctx]
            locale_used = locale
        else:
            if ctx not in ident["contexts"]:
                audit_log(action="playground_preview", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, context=ctx, detail="Unknown context", ip=ip, user_agent=ua)
                return templates.TemplateResponse(
                    "playground.html",
                    {
                        "request": request,
                        "user": user,
                        "items": items,
                        "contexts": sorted(all_contexts) if all_contexts else ["professional","casual","legal"],
                        "common_locales": common_locales,
                        "logged_in": True,
                        "result": None,
                        "share_link": None,
                        "error": f"Unknown context '{ctx}'. Try one of: {sorted(list(ident['contexts'].keys()))}",
                    },
                )
            preferred = ident["contexts"][ctx]

        audit_log(action="playground_preview", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=ctx, detail=f"locale={locale_used or 'default'}", ip=ip, user_agent=ua)

        return templates.TemplateResponse(
            "playground.html",
            {
                "request": request,
                "user": user,
                "items": items,
                "contexts": sorted(all_contexts) if all_contexts else ["professional","casual","legal"],
                "common_locales": common_locales,
                "logged_in": True,
                "result": {"identity_id": identity_id, "context": ctx, "preferred_name": preferred, "locale_used": locale_used},
                "share_link": None,
                "error": None,
            },
        )

    if action == "share":
        if ctx not in ident["contexts"]:
            return templates.TemplateResponse(
                "playground.html",
                {
                    "request": request,
                    "user": user,
                    "items": items,
                    "contexts": sorted(all_contexts) if all_contexts else ["professional","casual","legal"],
                    "common_locales": common_locales,
                    "logged_in": True,
                    "result": None,
                    "share_link": None,
                    "error": "Context not found on identity.",
                },
            )
        share = create_share(owner_user_id=user["id"], identity_id=identity_id, context=ctx, expires_in_hours=int(expires_in_hours))
        link = f"/ui/share/{share['token']}"
        audit_log(action="playground_share_create", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=ctx, share_token=share["token"], ip=ip, user_agent=ua)

        return templates.TemplateResponse(
            "playground.html",
            {
                "request": request,
                "user": user,
                "items": items,
                "contexts": sorted(all_contexts) if all_contexts else ["professional","casual","legal"],
                "common_locales": common_locales,
                "logged_in": True,
                "result": None,
                "share_link": link,
                "error": None,
            },
        )

    return RedirectResponse(url="/ui/playground", status_code=303)

@app.post("/ui/shares/{token}/revoke")
def ui_revoke_share(request: Request, token: str):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)
    ok = revoke_share(owner_user_id=user["id"], token=token)
    audit_log(
        action="share_revoke_ui",
        outcome="success" if ok else "fail",
        actor_user_id=user["id"],
        share_token=token,
        detail="revoked" if ok else "not found",
        ip=ip,
        user_agent=ua,
    )
    return RedirectResponse(url="/ui/shares", status_code=303)


@app.get("/ui", response_class=HTMLResponse)
def ui_dashboard(request: Request):
    user = get_ui_user(request)
    items = list_identities(owner_user_id=user["id"])
    shares = list_shares_for_owner(owner_user_id=user["id"], limit=200)
    logs = list_audit_logs(actor_user_id=user["id"], limit=50)

    stats = {
        "identities": len(items),
        "shares": len(shares),
        "audit_events": len(logs),
    }

    return templates.TemplateResponse(
        "dashboard.html",
        {"request": request, "user": user, "items": items, "stats": stats, "logged_in": True},
    )


@app.get("/ui/identities/new", response_class=HTMLResponse)
def ui_identity_new_get(request: Request):
    _ = get_ui_user(request)
    return templates.TemplateResponse("identity_new.html", {"request": request, "error": None, "logged_in": True})


@app.post("/ui/identities/new")
def ui_identity_new_post(
    request: Request,
    legal: str = Form(""),
    professional: str = Form(""),
    casual: str = Form(""),
    locale_code_select: str = Form("ja-JP"),
    locale_code_custom: str = Form(""),
    loc_professional: str = Form(""),
    loc_casual: str = Form(""),
    pronouns: str = Form(""),
    public_bio: str = Form(""),
    website: str = Form(""),
    avatar_url: str = Form(""),
    is_public: str = Form("off"),
    label: str = Form(""),
):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)

    contexts: Dict[str, str] = {}
    if legal: contexts["legal"] = legal
    if professional: contexts["professional"] = professional
    if casual: contexts["casual"] = casual

    if not contexts:
        return templates.TemplateResponse("identity_new.html", {"request": request, "error": "Please enter at least one context name.", "logged_in": True})

    i18n = None
    lc = (locale_code_custom or "").strip() or (locale_code_select or "").strip()
    if (loc_professional or loc_casual) and lc:
        i18n = {lc: {}}
        if loc_professional:
            i18n[lc]["professional"] = loc_professional
        if loc_casual:
            i18n[lc]["casual"] = loc_casual

    profile = {
        "pronouns": pronouns.strip() or None,
        "public_bio": public_bio.strip() or None,
        "website": website.strip() or None,
        "avatar_url": avatar_url.strip() or None,
        "label": label.strip() or None,
    }
    profile = {k: v for k, v in profile.items() if v}

    new_id = create_identity(
        owner_user_id=user["id"],
        contexts=contexts,
        i18n=i18n,
        is_public=(is_public == "on"),
        profile=profile or None,
    )
    audit_log(action="identity_create_ui", outcome="success", actor_user_id=user["id"], identity_id=new_id, ip=ip, user_agent=ua)
    return RedirectResponse(url=f"/ui/identities/{new_id}", status_code=303)


@app.get("/ui/identities/{identity_id}", response_class=HTMLResponse)
def ui_identity_detail(request: Request, identity_id: int):
    user = get_ui_user(request)
    ident = get_identity(identity_id, owner_user_id=user["id"])
    last_link = None
    if request.session.get("last_share_identity_id") == identity_id:
        last_link = request.session.get("last_share_link")
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")
    return templates.TemplateResponse(
        "identity_detail.html",
        {"request": request, "user": user, "ident": ident, "logged_in": True, "recent_share_link": last_link,},
    )


@app.post("/ui/identities/{identity_id}/preview", response_class=HTMLResponse)
def ui_identity_preview(
    request: Request,
    identity_id: int,
    context: str = Form(...),
    lang: str = Form(""),
):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)
    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")

    ctx = (context or "").strip()
    locale = (lang or "").strip() or None

    locale_used = None
    preferred = None

    if locale and ident.get("i18n") and locale in ident["i18n"] and ctx in ident["i18n"][locale]:
        preferred = ident["i18n"][locale][ctx]
        locale_used = locale
    else:
        if ctx not in ident["contexts"]:
            audit_log(action="preferred_name_ui", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, context=ctx, detail="Unknown context", ip=ip, user_agent=ua)
            return templates.TemplateResponse(
                "identity_detail.html",
                {
                    "request": request,
                    "user": user,
                    "ident": ident,
                    "logged_in": True,
                    "preview_error": f"Unknown context '{ctx}'. Available: {list(ident['contexts'].keys())}",
                },
            )
        preferred = ident["contexts"][ctx]

    audit_log(action="preferred_name_ui", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=ctx, detail=f"locale={locale_used or 'default'}", ip=ip, user_agent=ua)

    return templates.TemplateResponse(
        "identity_detail.html",
        {
            "request": request,
            "user": user,
            "ident": ident,
            "logged_in": True,
            "preview_result": {
                "context": ctx,
                "preferred_name": preferred,
                "locale_used": locale_used,
            },
        },
    )


# ui edit identity section below
@app.get("/ui/identities/{identity_id}/edit", response_class=HTMLResponse)
def ui_identity_edit_get(request: Request, identity_id: int):
    user = get_ui_user(request)
    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")
    return templates.TemplateResponse(
        "identity_edit.html",
        {"request": request, "user": user, "ident": ident, "error": None, "logged_in": True},
    )


@app.post("/ui/identities/{identity_id}/edit")
def ui_identity_edit_post(
    request: Request,
    identity_id: int,
    legal: str = Form(""),
    professional: str = Form(""),
    casual: str = Form(""),
    locale_code_select: str = Form("ja-JP"),
    locale_code_custom: str = Form(""),
    loc_professional: str = Form(""),
    loc_casual: str = Form(""),
    pronouns: str = Form(""),
    public_bio: str = Form(""),
    website: str = Form(""),
    avatar_url: str = Form(""),
    is_public: str = Form("off"),
    label: str = Form(""),
):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)

    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")

    contexts: Dict[str, str] = {}
    if legal: contexts["legal"] = legal
    if professional: contexts["professional"] = professional
    if casual: contexts["casual"] = casual

    if not contexts:
        return templates.TemplateResponse(
            "identity_edit.html",
            {"request": request, "user": user, "ident": ident, "error": "Please enter at least one context.", "logged_in": True},
        )

    i18n = None
    lc = (locale_code_custom or "").strip() or (locale_code_select or "").strip()
    if (loc_professional or loc_casual) and lc:
        i18n = {lc: {}}
        if loc_professional:
            i18n[lc]["professional"] = loc_professional
        if loc_casual:
            i18n[lc]["casual"] = loc_casual

    profile = {
        "pronouns": pronouns.strip() or None,
        "public_bio": public_bio.strip() or None,
        "website": website.strip() or None,
        "avatar_url": avatar_url.strip() or None,
        "label": label.strip() or None,
    }
    profile = {k: v for k, v in profile.items() if v}

    ok = update_identity(
        identity_id=identity_id,
        owner_user_id=user["id"],
        contexts=contexts,
        i18n=i18n,
        is_public=(is_public == "on"),
        profile=profile or None,
    )
    if not ok:
        audit_log(action="identity_update_ui", outcome="fail", actor_user_id=user["id"], identity_id=identity_id, detail="Update failed", ip=ip, user_agent=ua)
        raise HTTPException(status_code=404, detail="Not found")

    audit_log(action="identity_update_ui", outcome="success", actor_user_id=user["id"], identity_id=identity_id, ip=ip, user_agent=ua)
    return RedirectResponse(url=f"/ui/identities/{identity_id}", status_code=303)


@app.get("/ui/identities/{identity_id}/share", response_class=HTMLResponse)
def ui_share_get(request: Request, identity_id: int):
    user = get_ui_user(request)
    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")
    return templates.TemplateResponse("share_create.html", {"request": request, "ident": ident, "error": None, "logged_in": True})


@app.post("/ui/identities/{identity_id}/share", response_class=HTMLResponse)
def ui_share_post(request: Request, identity_id: int, context: str = Form("professional"), expires_in_hours: int = Form(24)):
    user = get_ui_user(request)
    ip, ua = _client_meta(request)

    ident = get_identity(identity_id, owner_user_id=user["id"])
    if not ident:
        raise HTTPException(status_code=404, detail="Not found")

    context = (context or "").strip()
    if context not in ident["contexts"]:
        return templates.TemplateResponse("share_create.html", {"request": request, "ident": ident, "error": "Context not found on identity.", "logged_in": True})

    share = create_share(owner_user_id=user["id"], identity_id=identity_id, context=context, expires_in_hours=int(expires_in_hours))
    audit_log(action="share_create_ui", outcome="success", actor_user_id=user["id"], identity_id=identity_id, context=context, share_token=share["token"], ip=ip, user_agent=ua)
    link = f"/ui/share/{share['token']}"
    request.session["last_share_identity_id"] = identity_id
    request.session["last_share_link"] = link
    return templates.TemplateResponse("share_create.html", {"request": request, "ident": ident, "error": None, "share_link": link, "logged_in": True})


@app.get("/ui/share/{token}", response_class=HTMLResponse)
def ui_share_view(request: Request, token: str):
    ip, ua = _client_meta(request)

    share = get_share_by_token(token)
    if not share or not is_share_valid(share):
        audit_log(
            action="share_access_ui",
            outcome="fail",
            actor_user_id=int(share["owner_user_id"]) if share and share.get("owner_user_id") else None,
            share_token=token,
            detail="Invalid/expired/revoked",
            ip=ip,
            user_agent=ua,
        )
        return templates.TemplateResponse("share_view.html", {"request": request, "error": "Share link invalid or expired.", "logged_in": False})

    ident = get_identity(int(share["identity_id"]), owner_user_id=int(share["owner_user_id"]))
    if not ident:
        audit_log(
            action="share_access_ui",
            outcome="fail",
            actor_user_id=int(share["owner_user_id"]),
            share_token=token,
            detail="Identity missing",
            ip=ip,
            user_agent=ua,
        )
        return templates.TemplateResponse("share_view.html", {"request": request, "error": "Share link invalid.", "logged_in": False})

    ctx = share["context"]
    value = ident["contexts"].get(ctx)

    audit_log(
        action="share_access_ui",
        outcome="success",
        actor_user_id=int(share["owner_user_id"]),
        identity_id=ident["id"],
        context=ctx,
        share_token=token,
        ip=ip,
        user_agent=ua,
    )
    return templates.TemplateResponse("share_view.html", {"request": request, "context": ctx, "value": value, "logged_in": False})


@app.get("/ui/audit", response_class=HTMLResponse)
def ui_audit(request: Request):
    user = get_ui_user(request)

    selected_action = (request.query_params.get("action") or "").strip() or None
    selected_outcome = (request.query_params.get("outcome") or "").strip() or None

    logs = list_audit_logs_filtered(
        actor_user_id=user["id"],
        action=selected_action,
        outcome=selected_outcome,
        limit=50,
    )
    action_options = sorted({row.get("action") for row in logs if row.get("action")})
    outcome_options = sorted({row.get("outcome") for row in logs if row.get("outcome")})

    return templates.TemplateResponse(
        "audit.html",
        {
            "request": request,
            "user": user,
            "logs": logs,
            "logged_in": True,
            "selected_action": selected_action,
            "selected_outcome": selected_outcome,
            "action_options": action_options,
            "outcome_options": outcome_options,
        },
    )
