"""admintake - noyau déterministe : modèles, store, guard, HTTP, oracles, planner."""
from __future__ import annotations

import asyncio
import hashlib
import json
import random
import re
import sqlite3
import sys
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import httpx

LEVELS = {"info": 0, "win": 1, "warn": 2, "err": 3}
VERBOSE = 0


def log(level: str, msg: str) -> None:
    if LEVELS.get(level, 0) >= VERBOSE:
        print(f"[{level:4}] {msg}", file=sys.stderr, flush=True)


class Fail(str, Enum):
    HARD = "hard"
    SOFT = "soft"
    BLOCKED = "blocked"
    LOCKOUT = "lockout"
    TRANSIENT = "transient"


class Phase(str, Enum):
    RECON = "recon"
    DISCOVERY = "discovery"
    ACCESS = "access"
    AUTH = "auth"
    CREDS = "creds"
    COMPONENT = "component"
    POST = "post"


@dataclass
class Raw:
    status: int = 0
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    url: str = ""
    elapsed: float = 0.0
    error: str | None = None
    timeout: bool = False
    waf_hint: bool = False
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    technique: str
    severity: str
    title: str
    evidence: str


@dataclass
class Target:
    base: str
    host: str
    facts: dict[str, Any] = field(default_factory=dict)
    endpoints: set[str] = field(default_factory=set)
    tech: dict[str, str] = field(default_factory=dict)
    creds: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    baselines: list[Raw] = field(default_factory=list)
    seen_creds: set[tuple[str, str]] = field(default_factory=set)

    def url(self, path: str = "/") -> str:
        if path.startswith("http"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return self.base.rstrip("/") + path

    def has(self, key: str) -> bool:
        return key in self.facts or key in self.tech or key in self.endpoints

    def set_fact(self, key: str, value: Any = True) -> None:
        self.facts[key] = value

    def add_endpoint(self, path: str) -> None:
        if path and len(path) < 300:
            self.endpoints.add(path)

    def add_cred(self, user: str, pwd: str) -> bool:
        if (user, pwd) in self.seen_creds:
            return False
        self.seen_creds.add((user, pwd))
        self.creds.append((user, pwd))
        return True


@dataclass
class Technique:
    id: str
    phase: Phase
    requires: tuple[str, ...]
    produces: tuple[str, ...]
    impact: int
    cost: int
    lockout_risk: int
    oracle: str
    run: Callable[..., Awaitable[Raw]]
    variants: tuple[str, ...] = ("default",)
    description: str = ""
    remediation: str = ""
    unlock: float = 0.0

    def eligible(self, t: Target) -> bool:
        return all(t.has(k) for k in self.requires)


# ------------------------------------------------------------------- store

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
  id TEXT PRIMARY KEY, target TEXT, started REAL, budget INTEGER,
  sent INTEGER DEFAULT 0, status TEXT DEFAULT 'running');
CREATE TABLE IF NOT EXISTS facts(run_id TEXT, key TEXT, value TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, tech TEXT, variant TEXT,
  ts REAL, status INTEGER, verdict TEXT, fail TEXT, url TEXT, excerpt TEXT);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, tech TEXT, severity TEXT,
  title TEXT, evidence TEXT, remediation TEXT, ts REAL);
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.cx = sqlite3.connect(path)
        self.cx.executescript(SCHEMA)
        self.cx.commit()

    def new_run(self, target: str, budget: int) -> str:
        rid = uuid.uuid4().hex[:12]
        self.cx.execute(
            "INSERT INTO runs(id,target,started,budget) VALUES(?,?,?,?)",
            (rid, target, time.time(), budget))
        self.cx.commit()
        return rid

    def bump(self, rid: str) -> None:
        self.cx.execute("UPDATE runs SET sent=sent+1 WHERE id=?", (rid,))
        self.cx.commit()

    def end(self, rid: str, status: str) -> None:
        self.cx.execute("UPDATE runs SET status=? WHERE id=?", (status, rid))
        self.cx.commit()

    def fact(self, rid: str, key: str, value: Any) -> None:
        self.cx.execute(
            "INSERT INTO facts(run_id,key,value,ts) VALUES(?,?,?,?)",
            (rid, key, json.dumps(value, default=str), time.time()))
        self.cx.commit()

    def load_facts(self, rid: str) -> list[tuple[str, Any]]:
        out = []
        for key, value in self.cx.execute(
                "SELECT key,value FROM facts WHERE run_id=?", (rid,)):
            try:
                out.append((key, json.loads(value)))
            except Exception:
                out.append((key, value))
        return out

    def attempt(self, rid, tech, variant, raw, verdict, fail) -> None:
        self.cx.execute(
            "INSERT INTO attempts(run_id,tech,variant,ts,status,verdict,fail,url,"
            "excerpt) VALUES(?,?,?,?,?,?,?,?,?)",
            (rid, tech, variant, time.time(), raw.status, verdict,
             fail.value if fail else None, raw.url, raw.body[:500]))
        self.cx.commit()

    def finding(self, rid: str, f: Finding) -> bool:
        exists = self.cx.execute(
            "SELECT 1 FROM findings WHERE run_id=? AND technique=?",
            (rid, f.technique)).fetchone()
        if exists:
            return False
        self.cx.execute(
            "INSERT INTO findings(run_id,tech,severity,title,evidence,"
            "remediation,ts) VALUES(?,?,?,?,?,?,?)",
            (rid, f.technique, f.severity, f.title, f.evidence,
             f.remediation, time.time()))
        self.cx.commit()
        return True

    def findings(self, rid: str) -> list:
        return self.cx.execute(
            "SELECT tech,severity,title,evidence,remediation FROM findings"
            " WHERE run_id=?", (rid,)).fetchall()

    def attempts(self, rid: str) -> list:
        return self.cx.execute(
            "SELECT tech,variant,status,verdict,fail FROM attempts"
            " WHERE run_id=?", (rid,)).fetchall()

    def stats(self, rid: str) -> tuple[int, int]:
        row = self.cx.execute(
            "SELECT COUNT(*), SUM(verdict='success') FROM attempts"
            " WHERE run_id=?", (rid,)).fetchone()
        return (row[0] or 0, row[1] or 0)


# ------------------------------------------------------------------- guard

PHASE_SHARE = {Phase.RECON: 0.15, Phase.DISCOVERY: 0.25, Phase.ACCESS: 0.20,
               Phase.AUTH: 0.22, Phase.CREDS: 0.10, Phase.COMPONENT: 0.05,
               Phase.POST: 0.03}


class Guard:
    """Budget global, plafond par phase, cadence adaptative, cache négatif."""

    def __init__(self, rps: float = 5.0, budget: int = 1500,
                 retry_soft: int = 900, max_lockouts: int = 3,
                 max_seconds: float = 0.0):
        self.base_rps = rps
        self.rps = rps
        self.budget = budget
        self.retry_soft = retry_soft
        self.max_lockouts = max_lockouts
        self.max_seconds = max_seconds
        self.sent = 0
        self.lockouts = 0
        self.throttles = 0
        self.started = time.monotonic()
        self._last = 0.0
        self._lk = asyncio.Lock()
        self.seen: dict[str, tuple[float, Fail]] = {}
        self.cooldown: dict[str, float] = {}
        self.phase_count: dict[str, int] = {}

    @property
    def interval(self) -> float:
        return 1.0 / self.rps if self.rps > 0 else 0.0

    async def wait(self) -> None:
        gap = self.interval
        if not gap:
            return
        async with self._lk:
            delta = time.monotonic() - self._last
            if delta < gap:
                await asyncio.sleep(gap - delta)
            self._last = time.monotonic()

    def _key(self, tech: Technique, t: Target) -> str:
        return hashlib.sha1(f"{tech.id}|{t.host}".encode()).hexdigest()

    def _phase_cap(self, phase: Phase) -> int:
        return max(3, int(self.budget * PHASE_SHARE.get(phase, 0.05)))

    def allow(self, tech: Technique, t: Target) -> tuple[bool, str]:
        if self.exhausted:
            return False, "budget"
        if self.phase_count.get(tech.phase.value, 0) >= self._phase_cap(tech.phase):
            return False, "phase-cap"
        if time.time() < self.cooldown.get(tech.phase.value, 0):
            return False, "cooldown"
        prev = self.seen.get(self._key(tech, t))
        if prev:
            when, fail = prev
            if fail is Fail.HARD:
                return False, "hard"
            if fail is Fail.LOCKOUT:
                return False, "lockout"
            if fail is Fail.SOFT and time.time() - when < self.retry_soft:
                return False, "soft"
        return True, "ok"

    def consume(self, tech: Technique) -> None:
        self.sent += 1
        self.phase_count[tech.phase.value] = self.phase_count.get(
            tech.phase.value, 0) + 1

    def register(self, fail: Fail, tech: Technique, t: Target) -> None:
        self.seen[self._key(tech, t)] = (time.time(), fail)
        if fail is Fail.LOCKOUT:
            self.lockouts += 1
            self.cooldown[tech.phase.value] = time.time() + 900
            log("warn", f"lockout sur {tech.phase.value}, gel 15 min "
                        f"({self.lockouts}/{self.max_lockouts})")
        elif fail is Fail.BLOCKED:
            self.throttles += 1
            self.rps = max(0.5, self.rps / 2)
            pause = min(2 ** min(self.throttles, 5), 60)
            self.cooldown[tech.phase.value] = time.time() + pause
            log("warn", f"blocage : cadence -> {self.rps:.1f} rps, pause {pause}s")

    @property
    def exhausted(self) -> bool:
        if self.sent >= self.budget or self.lockouts >= self.max_lockouts:
            return True
        if self.max_seconds and time.monotonic() - self.started > self.max_seconds:
            return True
        return False


# ------------------------------------------------------------------- http

UAS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/17.4",
]
WAF_RE = re.compile(
    r"(cloudflare|incapsula|akamai|sucuri|mod_security|access denied"
    r"|request blocked|just a moment|are you a robot)", re.I)


class HttpClient:
    """Jar de cookies partagé : une session obtenue sert aux techniques suivantes."""

    def __init__(self, guard: Guard, timeout: float = 15.0,
                 proxy: str | None = None):
        self.guard = guard
        self.client = httpx.AsyncClient(
            follow_redirects=False, timeout=timeout, verify=False, proxy=proxy)

    async def request(self, method: str, url: str, **kw) -> Raw:
        await self.guard.wait()
        headers = kw.pop("headers", {})
        headers.setdefault("User-Agent", random.choice(UAS))
        before = set(self.client.cookies.keys())
        start = time.monotonic()
        try:
            r = await self.client.request(method, url, headers=headers, **kw)
        except httpx.TimeoutException:
            return Raw(url=url, timeout=True, error="timeout")
        except httpx.HTTPError as exc:
            return Raw(url=url, error=type(exc).__name__)
        after = set(self.client.cookies.keys())
        body = r.text[:150_000]
        return Raw(
            status=r.status_code, body=body, headers=dict(r.headers),
            url=str(r.url), elapsed=time.monotonic() - start,
            waf_hint=bool(WAF_RE.search(body)) or r.status_code in (406, 429),
            data={"new_cookies": sorted(after - before)})

    async def get(self, url: str, **kw) -> Raw:
        return await self.request("GET", url, **kw)

    async def post(self, url: str, **kw) -> Raw:
        return await self.request("POST", url, **kw)

    async def close(self) -> None:
        await self.client.aclose()


# ------------------------------------------------------------------- oracles

SQL_ERR = re.compile(
    r"(SQL syntax|mysql_fetch|ORA-\d{4,}|PostgreSQL.*ERROR|SQLite3?::"
    r"|unclosed quotation|SQLSTATE|Division by zero)", re.I)
DASH = ("dashboard", "tableau de bord", "logout", "sign out", "déconnexion",
        "admin panel", "back-office", "sidebar", "menu principal")
LOGIN = ("type=\"password\"", "name=\"password\"", "forgot password",
         "mot de passe oublié", "se connecter")
OTP = ("otp", "totp", "2fa", "code de vérification", "verification code",
       "one-time")
WORD_RE = re.compile(r"\w+")


def _similar(a: str, b: str) -> bool:
    ta = set(WORD_RE.findall(a.lower())[:600])
    tb = set(WORD_RE.findall(b.lower())[:600])
    if not ta or not tb:
        return True
    return len(ta & tb) / len(ta | tb) > 0.75


def is_baseline(raw: Raw, t: Target) -> bool:
    for b in t.baselines:
        if raw.status == b.status and abs(len(raw.body) - len(b.body)) < max(
                80, len(b.body) * 0.15):
            if _similar(raw.body, b.body):
                return True
    return False


def or_never(raw: Raw, t: Target) -> bool:
    return False


def or_endpoint(raw: Raw, t: Target) -> bool:
    if raw.status not in (200, 401, 403):
        return False
    return not (raw.status == 200 and is_baseline(raw, t))


def or_dashboard(raw: Raw, t: Target) -> bool:
    b = raw.body.lower()
    return (raw.status == 200 and any(m in b for m in DASH)
            and not any(m in b for m in LOGIN))


def or_admin(raw: Raw, t: Target) -> bool:
    return raw.status == 200 and not any(m in raw.body.lower() for m in LOGIN)


def or_no_otp(raw: Raw, t: Target) -> bool:
    return raw.status == 200 and not any(m in raw.body.lower() for m in OTP)


def or_sql(raw: Raw, t: Target) -> bool:
    return bool(SQL_ERR.search(raw.body))


def or_delta(raw: Raw, t: Target) -> bool:
    return raw.data.get("delta", 0.0) >= 3.0


def or_session(raw: Raw, t: Target) -> bool:
    return bool(raw.data.get("new_cookies")) and not is_baseline(raw, t)


def or_creds(raw: Raw, t: Target) -> bool:
    if raw.status not in (200, 302, 303):
        return False
    if raw.data.get("new_cookies"):
        b = raw.body.lower()
        return not any(m in b for m in LOGIN) or any(m in b for m in DASH)
    return False


def or_basic_ok(raw: Raw, t: Target) -> bool:
    return raw.status == 200 and "www-authenticate" not in {
        k.lower() for k in raw.headers}


def or_role(raw: Raw, t: Target) -> bool:
    return raw.data.get("role") in ("admin", "administrator", "superuser")


def or_passwd(raw: Raw, t: Target) -> bool:
    return "root:x:0:0" in raw.body


def or_apidoc(raw: Raw, t: Target) -> bool:
    b = raw.body.lower()
    return raw.status == 200 and ("swagger" in b or "openapi" in b
                                  or '"paths"' in b)


def or_gql(raw: Raw, t: Target) -> bool:
    return raw.status == 200 and "__schema" in raw.body


def or_paths(raw: Raw, t: Target) -> bool:
    return bool(raw.data.get("found"))


def or_jwt(raw: Raw, t: Target) -> bool:
    return bool(raw.data.get("jwt_ok"))


def or_basic(raw: Raw, t: Target) -> bool:
    return raw.status == 401 and "www-authenticate" in {
        k.lower() for k in raw.headers}


def or_cookie(raw: Raw, t: Target) -> bool:
    c = raw.headers.get("set-cookie", "").lower()
    return bool(c) and ("httponly" not in c or "secure" not in c)


def or_cors(raw: Raw, t: Target) -> bool:
    h = {k.lower(): v for k, v in raw.headers.items()}
    return (h.get("access-control-allow-origin") in ("*", "https://evil.example")
            and h.get("access-control-allow-credentials") == "true")


def or_profiler(raw: Raw, t: Target) -> bool:
    return raw.status == 200 and any(
        m in raw.body for m in ("_profiler", "djdt", "pprof", "Symfony Profiler"))


def or_token(raw: Raw, t: Target) -> bool:
    return bool(re.search(r"(token|reset)[\"'=:\s]+[A-Za-z0-9_\-.]{16,}",
                          raw.body, re.I))


def or_xmlrpc(raw: Raw, t: Target) -> bool:
    return raw.status == 200 and "isAdmin" in raw.body


ORACLES: dict[str, Callable[[Raw, Target], bool]] = {
    "never": or_never, "endpoint": or_endpoint, "dashboard": or_dashboard,
    "admin": or_admin, "no_otp": or_no_otp, "sql": or_sql, "delta": or_delta,
    "session": or_session, "creds": or_creds, "basic_ok": or_basic_ok,
    "role": or_role, "passwd": or_passwd, "apidoc": or_apidoc, "gql": or_gql,
    "paths": or_paths, "jwt": or_jwt, "basic": or_basic, "cookie": or_cookie,
    "cors": or_cors, "profiler": or_profiler, "token": or_token,
    "xmlrpc": or_xmlrpc,
}

LOCKOUT_RE = re.compile(
    r"(too many (failed )?attempts|trop de tentatives|account locked"
    r"|compte (est )?verrouill|try again later|réessayez plus tard"
    r"|captcha|temporarily blocked)", re.I)


def classify(raw: Raw, tech: Technique) -> Fail:
    if raw.timeout or raw.error or raw.status >= 500:
        return Fail.TRANSIENT
    if raw.status == 429:
        return Fail.BLOCKED
    if raw.status == 403:
        return Fail.BLOCKED if raw.waf_hint else Fail.SOFT
    if tech.phase in (Phase.AUTH, Phase.CREDS) and LOCKOUT_RE.search(raw.body):
        return Fail.LOCKOUT
    if raw.status in (0, 404):
        return Fail.HARD
    if raw.waf_hint:
        return Fail.BLOCKED
    return Fail.SOFT


# ------------------------------------------------------------------- planner

PHASE_WEIGHT = {Phase.RECON: 1.00, Phase.DISCOVERY: 1.10, Phase.ACCESS: 1.35,
                Phase.AUTH: 1.20, Phase.CREDS: 1.10, Phase.COMPONENT: 0.85,
                Phase.POST: 0.70}


class Planner:
    """Score EV pondéré : phase, profondeur de chaîne, valeur de déblocage."""

    def __init__(self, registry: list[Technique]):
        self.registry = registry
        needs: dict[str, int] = {}
        for tech in registry:
            for fact in tech.requires:
                needs[fact] = needs.get(fact, 0) + 1
        for tech in registry:
            tech.unlock = sum(needs.get(p, 0) for p in tech.produces)

    def score(self, tech: Technique, t: Target, fired: int) -> float:
        conf = 1.0 if any(p in t.facts for p in tech.produces) else 0.6
        depth = 1.0 + 0.15 * len(tech.requires)
        unlock = 1.0 + 0.08 * min(tech.unlock, 6)
        fatigue = 1.0 + 0.5 * fired
        return (tech.impact * PHASE_WEIGHT.get(tech.phase, 0.5) * conf * depth
                * unlock) / max(tech.cost * tech.lockout_risk * fatigue, 1)

    def rank(self, t: Target) -> list[Technique]:
        return sorted((x for x in self.registry if x.eligible(t)),
                      key=lambda x: self.score(x, t, 0), reverse=True)