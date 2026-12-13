"""admintake - boucle fermée, CLI, rapport."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import core
from core import (Fail, Finding, Guard, HttpClient, ORACLES, Phase, Planner,
                  Raw, Store, Target, classify, log)
from techniques import ALL

SEV = {Phase.AUTH: "critical", Phase.CREDS: "critical", Phase.ACCESS: "high",
       Phase.COMPONENT: "high", Phase.POST: "medium", Phase.DISCOVERY: "info",
       Phase.RECON: "low"}
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

PROFILES = {
    "safe": dict(rps=2.0, budget=300, max_lockouts=1),
    "normal": dict(rps=5.0, budget=1500, max_lockouts=3),
    "aggressive": dict(rps=10.0, budget=5000, max_lockouts=6),
}


class Engine:
    def __init__(self, target: str, *, rps: float = 5.0, budget: int = 1500,
                 iters: int = 600, out: Path = Path("runs"),
                 proxy: str | None = None, max_seconds: float = 0.0,
                 phases: set[str] | None = None, max_lockouts: int = 3):
        base = target if "://" in target else "https://" + target
        self.t = Target(base=base.rstrip("/"), host=urlparse(base).netloc)
        self.out = out
        self.store = Store(out / "state.db")
        self.guard = Guard(rps=rps, budget=budget, max_seconds=max_seconds,
                           max_lockouts=max_lockouts)
        self.http = HttpClient(self.guard, proxy=proxy)
        registry = [t for t in ALL if not phases or t.phase.value in phases]
        self.planner = Planner(registry)
        self.iters = iters

    def dry(self) -> None:
        print("Plan initial :")
        for tech in self.planner.rank(self.t):
            print(f"  {tech.impact}/{tech.cost}/{tech.lockout_risk}  {tech.id}")

    def resume(self, run_id: str) -> None:
        for key, value in self.store.load_facts(run_id):
            self.t.set_fact(key, value)
            if isinstance(value, str) and value.startswith("/"):
                self.t.add_endpoint(value)
        log("info", f"repris depuis {run_id} : {len(self.t.facts)} faits")

    async def run(self) -> str:
        rid = self.store.new_run(self.t.base, self.guard.budget)
        try:
            await self._loop(rid)
        finally:
            await self.http.close()
            self.store.end(rid, "budget" if self.guard.exhausted else "done")
        return rid

    async def _loop(self, rid: str) -> None:
        for _ in range(self.iters):
            if self.guard.exhausted:
                break
            cands = [c for c in self.planner.rank(self.t)
                     if self.guard.allow(c, self.t)[0]]
            if not cands:
                break
            for tech in cands:
                if self.guard.exhausted:
                    break
                await self._fire(rid, tech)

    async def _fire(self, rid: str, tech) -> None:
        for variant in tech.variants:
            if self.guard.exhausted:
                return
            self.guard.consume(tech)
            self.store.bump(rid)
            raw = await tech.run(self, self.t, variant)

            if ORACLES[tech.oracle](raw, self.t):
                self._win(rid, tech, raw, variant)
                return

            fail = classify(raw, tech)
            self.store.attempt(rid, tech.id, variant, raw, "fail", fail)
            self.guard.register(fail, tech, self.t)
            if fail in (Fail.HARD, Fail.BLOCKED, Fail.LOCKOUT):
                return
            if fail is Fail.TRANSIENT:
                await asyncio.sleep(2)

    def _win(self, rid, tech, raw, variant) -> None:
        self.store.attempt(rid, tech.id, variant, raw, "success", None)
        f = Finding(tech.id, SEV.get(tech.phase, "info"),
                    tech.description or tech.id,
                    f"{raw.status} {raw.url} :: {raw.body[:300]}",
                    tech.remediation)
        if self.store.finding(rid, f):
            self.t.findings.append(f)
        for produced in tech.produces:
            self.t.set_fact(produced)
            self.store.fact(rid, produced, True)
        print(f"  [+] {tech.id} [{variant}] -> {raw.status} {raw.url}")


def write_report(store: Store, rid: str, path: Path, as_json: bool,
                 target: str) -> None:
    rows = sorted(store.findings(rid), key=lambda r: ORDER.get(r[1], 9))
    total, ok = store.stats(rid)
    if as_json:
        path.write_text(json.dumps({
            "run": rid, "target": target, "attempts": total, "verified": ok,
            "findings": [{"technique": t, "severity": s, "title": ti,
                          "evidence": e, "remediation": r}
                         for t, s, ti, e, r in rows],
            "history": [{"technique": t, "variant": v, "status": st,
                         "verdict": ve, "fail": f}
                        for t, v, st, ve, f in store.attempts(rid)],
        }, indent=2, ensure_ascii=False))
        return

    lines = ["# Rapport admintake", "", f"- run : `{rid}`", f"- cible : {target}",
             f"- date : {time.strftime('%Y-%m-%d %H:%M:%S')}",
             f"- tentatives : {total}", f"- vérifiés : {ok}", "",
             "## Constats vérifiés", ""]
    if not rows:
        lines.append("_Aucun constat vérifié._")
    for tech, sev, title, evidence, fix in rows:
        lines += [f"### [{sev.upper()}] {title}", "",
                  f"- technique : `{tech}`",
                  f"- preuve : `{evidence[:200]}`"]
        if fix:
            lines.append(f"- remédiation : {fix}")
        lines.append("")
    lines += ["## Constats douteux", "",
              "_Voir la table `attempts` : verdict=fail, fail=soft._"]
    path.write_text("\n".join(lines))


def cli() -> int:
    env = Path(__file__).parent / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, val = line.partition("=")
                __import__("os").environ.setdefault(k.strip(), val.strip())

    p = argparse.ArgumentParser(prog="admintake")
    p.add_argument("--target", required=True)
    p.add_argument("--profile", choices=PROFILES, default="normal")
    p.add_argument("--rps", type=float, default=None)
    p.add_argument("--budget", type=int, default=None)
    p.add_argument("--iters", type=int, default=600)
    p.add_argument("--max-seconds", type=float, default=0.0)
    p.add_argument("--proxy", default=None)
    p.add_argument("--out", default="runs")
    p.add_argument("--phases", default="",
                   help="recon,discovery,access,auth,creds,component,post")
    p.add_argument("--resume", default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="count", default=0)
    a = p.parse_args()

    core.VERBOSE = a.verbose
    prof = PROFILES[a.profile]
    rps = a.rps if a.rps is not None else prof["rps"]
    budget = a.budget if a.budget is not None else prof["budget"]
    phases = {x.strip() for x in a.phases.split(",") if x.strip()} or None
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    eng = Engine(a.target, rps=rps, budget=budget, iters=a.iters, out=out,
                 proxy=a.proxy, max_seconds=a.max_seconds, phases=phases,
                 max_lockouts=prof["max_lockouts"])
    if a.resume:
        eng.resume(a.resume)
    if a.dry_run:
        eng.dry()
        return 0

    try:
        rid = asyncio.run(eng.run())
    except KeyboardInterrupt:
        log("warn", "interrompu")
        return 130

    path = out / f"report-{rid}.{'json' if a.json else 'md'}"
    write_report(eng.store, rid, path, a.json, eng.t.base)
    total, ok = eng.store.stats(rid)
    print(f"[+] terminé : {total} tentatives, {ok} vérifiées -> {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli())