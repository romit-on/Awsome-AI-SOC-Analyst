#!/usr/bin/env python3
"""AI SOC control console — single-file Flask app.

Run:
    AI_SOC_HOME=/opt/ai-soc /opt/ai-soc/venv/bin/python -m soc.webapp

MANUAL MODE: nothing in this app runs on a schedule. Every pull, every
investigation, every verdict re-run is an explicit button press that launches a
real subprocess (soc/control.py) whose exact command line and live output are
shown in the UI. The systemd timer is deliberately not used while testing.

Security: binds 0.0.0.0 (LAN) by default, no auth layer — firewall it, or set
AI_SOC_WEB_HOST=127.0.0.1. It can start/kill processes and edit config, so do
not expose it to an untrusted network.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

import yaml
from flask import (Flask, abort, flash, redirect, render_template_string,
                   request, url_for)

from . import control, runview, settings, state

app = Flask(__name__)
app.secret_key = os.environ.get("AI_SOC_WEB_SECRET", "ai-soc-dev-secret-change-me")

SKILLS_DIR = settings.HOME / "hermes-skills"
RUNS_DIR = Path(settings.DATA_DIR) / "runs"
QID_RE = re.compile(r"^[0-9a-f]{12}$")
JID_RE = re.compile(r"^[0-9]{6}-[0-9a-f]{4}$")
ATTENTION = ("stalled", "orphaned", "failed", "no-case", "not-acked", "needs-human")
WINDOWS = [("checkpoint", "since last pull (checkpoint)"), ("now-1h", "last 1 hour"),
           ("now-24h", "last 24 hours"), ("now-7d", "last 7 days"), ("now-30d", "last 30 days"),
           ("now-1y", "everything (1 year)")]
KNOWN_MODELS = ["qwen3.7-max", "qwen3.8-max", "qwen3.8-flash", "qwen3.7-plus",
                "glm-5.3-flash", "glm-5.3", "deepseek-v4-flash", "deepseek-v4-pro",
                "kimi-k2.7-code", "kimi-k2.6", "kimi-k3", "mimo-v2.5", "minimax-m3"]

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _skill_meta(path: Path) -> dict:
    meta = {"name": path.parent.name, "description": "", "version": "", "enabled": True}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return meta
    m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
    if m:
        try:
            fm = yaml.safe_load(m.group(1)) or {}
            meta["name"] = fm.get("name", meta["name"])
            meta["description"] = fm.get("description", "")
            meta["version"] = fm.get("version", "")
        except yaml.YAMLError:
            pass
    meta["lines"] = text.count("\n")
    return meta


def list_skills() -> list[dict]:
    out = []
    for md in sorted(SKILLS_DIR.glob("*/SKILL.md")):
        m = _skill_meta(md)
        m["enabled"] = not (SKILLS_DIR / f"{m['name']}.disabled").exists()
        out.append(m)
    return out


def cfg_models() -> dict:
    return settings.models_cfg()


def save_models_cfg(cfg: dict) -> None:
    p = settings.CONFIG_DIR / "models.yaml"
    p.with_suffix(".yaml.bak").write_text(p.read_text())
    with p.open("w") as f:
        yaml.safe_dump(cfg, f, default_flow_style=False, sort_keys=False)


def env_defaults() -> dict:
    return {
        "session_model": os.environ.get("HERMES_MODEL", "glm-5.3-flash"),
        "timeout": int(os.environ.get("INVESTIGATION_TIMEOUT", "900")),
        "batch": int(cfg_models().get("max_batch_per_poll", 5)),
    }


def status_strip() -> dict:
    control.reap()
    cfg = cfg_models()
    cost = state.cost_stats()
    caps = cfg.get("budget_usd") or {}
    q = state.queue_list(limit=2000)
    active = state.job_list(limit=10, active_only=True)
    procs = runview.hermes_processes()
    return {
        "pending": sum(1 for x in q if x["_status"] == "pending"),
        "running": sum(1 for x in q if x["_status"] == "running"),
        "failed": sum(1 for x in q if x["_status"] == "failed"),
        "done": sum(1 for x in q if x["_status"] == "done"),
        "paused": state.runner_paused(),
        "jobs": active, "hermes": procs,
        "usd_day": cost["usd_day"], "usd_5h": cost["usd_5h"],
        "cap_day": caps.get("per_day", 0), "cap_5h": caps.get("per_5h", 0),
        "budget": state.budget_stats(int(cfg.get("max_investigations_5h", 40)),
                                     int(cfg.get("max_investigations_day", 120))),
        "cost": cost, "cfg": cfg, "env": env_defaults(),
    }


def _form_int(name: str, default: int, lo: int = 1, hi: int = 100) -> int:
    try:
        return max(lo, min(hi, int(request.form.get(name, default))))
    except (TypeError, ValueError):
        return default


def _job_flash(job: dict, extra: str = "") -> None:
    flash(f"Started job {job['id']} — {job['label']}. {extra}".strip(), "ok")


# ---------------------------------------------------------------------------
# styles + base
# ---------------------------------------------------------------------------

CSS = """
:root{
  --bg:#0a0d12; --panel:#11161d; --panel2:#161c25; --line:#232c39; --line2:#2f3a4a;
  --fg:#dbe3ee; --dim:#8fa0b6; --faint:#61708a;
  --accent:#4c8dff; --ok:#3fb950; --warn:#e0a437; --err:#f2545b; --purple:#a877f0; --cyan:#3ecfd4;
  --mono:ui-monospace,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font-family:var(--sans);font-size:14px;line-height:1.5}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
code,.mono,pre{font-family:var(--mono)}
h1,h2,h3{font-weight:650;letter-spacing:-.01em}
h2{font-size:1.05rem;margin:1.6rem 0 .7rem;display:flex;align-items:center;gap:.6rem}
h2 .n{color:var(--faint);font-weight:400;font-size:.85rem}
h3{font-size:.78rem;margin:0 0 .6rem;color:var(--dim);text-transform:uppercase;letter-spacing:.07em}

/* header */
header{position:sticky;top:0;z-index:20;background:#070a0e;border-bottom:1px solid var(--line)}
.hrow{display:flex;align-items:center;gap:1.2rem;padding:.6rem 1.4rem}
.brand{font-weight:700;font-size:.95rem;letter-spacing:-.02em;white-space:nowrap}
.brand .dot{color:var(--accent)}
nav{display:flex;gap:.15rem;flex-wrap:wrap}
nav a{color:var(--dim);padding:.3rem .7rem;border-radius:6px;font-size:.85rem}
nav a:hover{background:var(--panel2);color:var(--fg);text-decoration:none}
nav a.active{background:var(--panel2);color:var(--fg);box-shadow:inset 0 -2px 0 var(--accent)}
.strip{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;padding:.4rem 1.4rem;
       border-top:1px solid var(--line);background:#0b0f15;font-size:.78rem}
.chip{display:inline-flex;align-items:center;gap:.35rem;padding:.15rem .55rem;border-radius:5px;
      background:var(--panel2);border:1px solid var(--line);color:var(--dim);white-space:nowrap}
.chip b{color:var(--fg);font-variant-numeric:tabular-nums}
.chip.live{border-color:var(--accent);color:#cfe0ff} .chip.warn{border-color:var(--warn);color:#f0d199}
.chip.err{border-color:var(--err);color:#ffc0c3} .chip.ok{border-color:var(--ok);color:#b7f0c2}
.led{width:7px;height:7px;border-radius:50%;background:var(--faint);flex:none}
.led.on{background:var(--ok);box-shadow:0 0 6px var(--ok)} .led.busy{background:var(--accent);box-shadow:0 0 6px var(--accent);animation:blink 1.2s infinite}
.led.off{background:var(--faint)} .led.bad{background:var(--err);box-shadow:0 0 6px var(--err)}
@keyframes blink{50%{opacity:.35}}
main{padding:1.1rem 1.4rem 4rem;max-width:1560px;margin:0 auto}

/* cards + layout */
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:.95rem 1.05rem}
.card.tight{padding:.7rem .8rem}
.grid{display:grid;gap:.8rem}
.g2{grid-template-columns:repeat(auto-fit,minmax(330px,1fr))}
.g3{grid-template-columns:repeat(auto-fit,minmax(240px,1fr))}
.g4{grid-template-columns:repeat(auto-fit,minmax(180px,1fr))}
.row{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}
.spread{display:flex;justify-content:space-between;align-items:center;gap:1rem}
.stat{font-size:1.7rem;font-weight:700;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.stat small{font-size:.72rem;font-weight:400;color:var(--faint)}
.dim{color:var(--dim)} .faint{color:var(--faint)} .ok{color:var(--ok)} .warn{color:var(--warn)} .err{color:var(--err)}
.sub{color:var(--dim);font-size:.78rem}
hr{border:0;border-top:1px solid var(--line);margin:.9rem 0}

/* buttons + forms */
.btn{display:inline-flex;align-items:center;gap:.35rem;padding:.34rem .75rem;border:1px solid var(--line2);
     border-radius:7px;background:var(--panel2);color:var(--fg);cursor:pointer;font-size:.82rem;
     font-family:var(--sans);white-space:nowrap;transition:.12s}
.btn:hover{background:#1e2733;border-color:#3d4a5d;text-decoration:none}
.btn:disabled{opacity:.4;cursor:not-allowed}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#05080d;font-weight:650}
.btn.primary:hover{background:#639dff}
.btn.go{border-color:var(--ok);color:#8ee89c} .btn.go:hover{background:#12321c}
.btn.danger{border-color:var(--err);color:#ff9ea2} .btn.danger:hover{background:#3a1114}
.btn.warn{border-color:var(--warn);color:#f0cd8e}
.btn.sm{padding:.16rem .5rem;font-size:.75rem}
.btn.big{padding:.6rem 1.2rem;font-size:.95rem}
input,select,textarea{background:#0b0f15;border:1px solid var(--line2);border-radius:6px;color:var(--fg);
      padding:.3rem .5rem;font-size:.82rem;font-family:var(--mono)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent)}
input[type=number]{width:5.5rem} label{font-size:.78rem;color:var(--dim)}
.field{display:flex;flex-direction:column;gap:.2rem}
.chk{display:inline-flex;align-items:center;gap:.3rem;font-size:.78rem;color:var(--dim)}

/* tables */
table{width:100%;border-collapse:collapse;font-size:.82rem}
th{color:var(--faint);font-weight:600;text-transform:uppercase;font-size:.67rem;letter-spacing:.06em;
   text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--line2);white-space:nowrap}
td{padding:.5rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:hover{background:#131a23}
tr.attn td{box-shadow:inset 2px 0 0 var(--warn)}
tr.live td{box-shadow:inset 2px 0 0 var(--accent)}

/* badges */
.h{display:inline-block;padding:.1rem .5rem;border-radius:5px;font-size:.7rem;font-weight:700;white-space:nowrap}
.h-running{background:#12305e;color:#8fbcff;border:1px solid #2a5aa8}
.h-stalled{background:#3a2a06;color:#f0cd8e;border:1px solid #7a5a10}
.h-orphaned,.h-failed{background:#3a1114;color:#ff9ea2;border:1px solid #8a262c}
.h-no-case,.h-not-acked{background:#3a2a06;color:#f0cd8e;border:1px solid #7a5a10}
.h-needs-human{background:#2a1b4a;color:#c9a4f5;border:1px solid #5b3b9e}
.h-ok{background:#12321c;color:#8ee89c;border:1px solid #226b34}
.h-pending{background:#1c232e;color:var(--dim);border:1px solid var(--line2)}
.h-skipped,.h-unknown{background:#151a22;color:var(--faint);border:1px solid var(--line)}
.h-done{background:#12321c;color:#8ee89c;border:1px solid #226b34}
.h-killed{background:#3a1114;color:#ff9ea2;border:1px solid #8a262c}
.v{display:inline-block;padding:.08rem .45rem;border-radius:4px;font-weight:700;font-size:.75rem}
.v-TP{background:#3a1114;color:#ff9ea2;border:1px solid #8a262c}
.v-SUSPICIOUS{background:#3a2a06;color:#f0cd8e;border:1px solid #7a5a10}
.v-FP{background:#12321c;color:#8ee89c;border:1px solid #226b34}
.v-BENIGN_TP{background:#06302f;color:#7ce0dd;border:1px solid #1a6f6c}
.v-UNVERIFIED{background:#2a1b4a;color:#c9a4f5;border:1px solid #5b3b9e}
.sev{font-size:.66rem;padding:.03rem .35rem;border-radius:3px;border:1px solid var(--line2);color:var(--dim);text-transform:uppercase}
.sev-critical{color:#ff9ea2;border-color:#8a262c} .sev-high{color:#f0b48e;border-color:#8a5226}
.sev-medium{color:#f0cd8e;border-color:#7a5a10} .sev-low{color:var(--dim)}

/* pipeline pips */
.pips{display:inline-flex;gap:2px}
.pip{width:12px;height:9px;border-radius:2px;background:#1a212b;border:1px solid var(--line2)}
.pip.on{background:#226b34;border-color:#2f9147} .pip.cur{background:#2a5aa8;border-color:var(--accent);animation:blink 1.2s infinite}
.pip.bad{background:#8a262c;border-color:var(--err)}
.timeline{list-style:none;padding:0;margin:0;display:flex;gap:.35rem;flex-wrap:wrap}
.timeline li{padding:.3rem .55rem;border:1px solid var(--line);border-radius:6px;font-size:.72rem;min-width:96px;background:var(--panel2)}
.timeline li.on{border-color:#2f9147} .timeline li.cur{border-color:var(--accent);background:#12213a}
.timeline li.off{opacity:.4}

/* code / logs */
pre{background:#070a0e;border:1px solid var(--line);border-radius:8px;padding:.8rem;overflow:auto;
    font-size:.75rem;line-height:1.45;margin:.4rem 0}
pre.log{max-height:52vh;white-space:pre-wrap;word-break:break-word}
.cmd{background:#070a0e;border:1px solid var(--line);border-left:2px solid var(--accent);border-radius:6px;
     padding:.4rem .6rem;font-family:var(--mono);font-size:.73rem;color:#9fd0ff;overflow-x:auto;white-space:nowrap}
.banner{padding:.7rem .95rem;border-radius:9px;border:1px solid var(--line);margin-bottom:.7rem;
        display:flex;gap:.85rem;align-items:center;background:var(--panel)}
.banner.ok{border-color:#226b34;background:#0d1f14} .banner.bad{border-color:#8a262c;background:#1f0f11}
.banner.warn{border-color:#7a5a10;background:#1f1a0a} .banner.info{border-color:#2a5aa8;background:#0d1729}
.flash{padding:.55rem .9rem;border-radius:8px;margin-bottom:.7rem;font-size:.85rem}
.flash.ok{background:#0d1f14;border:1px solid #226b34;color:#b7f0c2}
.flash.err{background:#1f0f11;border:1px solid #8a262c;color:#ffc0c3}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:.3rem .9rem;font-size:.82rem;margin:0}
dl.kv dt{color:var(--faint)} dl.kv dd{margin:0;word-break:break-word}
details summary{cursor:pointer;color:var(--dim);font-size:.82rem;padding:.3rem 0}
details summary:hover{color:var(--fg)}
.tag{display:inline-block;padding:.05rem .4rem;border-radius:4px;background:var(--panel2);
     border:1px solid var(--line2);color:var(--dim);font-size:.7rem;font-family:var(--mono)}
.split{display:grid;grid-template-columns:1fr 1fr;gap:.8rem}
@media(max-width:900px){.split{grid-template-columns:1fr}}
"""

BASE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ page_title|default('AI SOC Console') }}</title>
<style>__CSS__</style>
{% block head %}{% endblock %}
</head><body>
<header>
  <div class="hrow">
    <span class="brand">AI SOC<span class="dot">.</span>console</span>
    <nav>
      <a href="{{ url_for('dashboard') }}" class="{{ 'active' if request.endpoint=='dashboard' }}">Control</a>
      <a href="{{ url_for('queue') }}" class="{{ 'active' if request.endpoint=='queue' }}">Queue</a>
      <a href="{{ url_for('runs') }}" class="{{ 'active' if request.endpoint in ('runs','run_detail') }}">Runs</a>
      <a href="{{ url_for('jobs') }}" class="{{ 'active' if request.endpoint in ('jobs','job_detail') }}">Jobs</a>
      <a href="{{ url_for('models') }}" class="{{ 'active' if request.endpoint=='models' }}">Models</a>
      <a href="{{ url_for('skills') }}" class="{{ 'active' if request.endpoint=='skills' }}">Skills</a>
      <a href="{{ url_for('config') }}" class="{{ 'active' if request.endpoint=='config' }}">Policy</a>
    </nav>
    <span style="margin-left:auto" class="chip {{ 'warn' if S.paused }}">
      <span class="led {{ 'off' if S.paused else 'on' }}"></span>
      {{ 'RUNNER PAUSED' if S.paused else 'MANUAL MODE' }}
    </span>
  </div>
  <div class="strip">
    <span class="chip {{ 'live' if S.hermes }}"><span class="led {{ 'busy' if S.hermes else 'off' }}"></span>
      hermes <b>{{ S.hermes|length }}</b></span>
    <span class="chip {{ 'live' if S.jobs }}"><span class="led {{ 'busy' if S.jobs else 'off' }}"></span>
      jobs <b>{{ S.jobs|length }}</b></span>
    <span class="chip {{ 'warn' if S.pending }}">pending <b>{{ S.pending }}</b></span>
    <span class="chip">running <b>{{ S.running }}</b></span>
    <span class="chip {{ 'err' if S.failed }}">failed <b>{{ S.failed }}</b></span>
    <span class="chip">done <b>{{ S.done }}</b></span>
    <span class="chip {{ 'err' if S.cap_5h and S.usd_5h >= S.cap_5h }}">$5h <b>{{ '%.4f'|format(S.usd_5h) }}</b>/{{ S.cap_5h }}</span>
    <span class="chip {{ 'err' if S.cap_day and S.usd_day >= S.cap_day }}">$day <b>{{ '%.4f'|format(S.usd_day) }}</b>/{{ S.cap_day }}</span>
    <span class="chip">inv 5h <b>{{ S.budget.spent_5h }}</b>/{{ S.budget.max_5h }}</span>
    <span class="chip">tok today <b>{{ S.cost.prompt_tokens_day + S.cost.completion_tokens_day }}</b></span>
    <span class="chip"><span class="led off"></span>no timer</span>
    <span style="margin-left:auto" class="faint mono">{{ now }}</span>
  </div>
</header>
<main>
  {% with msgs = get_flashed_messages(with_categories=true) %}
    {% for cat,msg in msgs %}<div class="flash {{ cat }}">{{ msg }}</div>{% endfor %}
  {% endwith %}
  {% block content %}{% endblock %}
</main>
</body></html>""".replace("__CSS__", CSS)


def page(body: str, head: str = "") -> str:
    out = BASE.replace("{% block content %}{% endblock %}", body)
    return out.replace("{% block head %}{% endblock %}", head)


# --- shared macro: run rows -------------------------------------------------

RUNS_TABLE = """
{% macro runs_table(rows, dense=False) %}
<table>
  <thead><tr><th>Started</th><th>Run / target</th><th>Health</th><th>Pipeline</th><th>Verdict</th>
  <th>Case</th><th>Alerts</th><th>Tokens</th><th>Cost</th><th>Dur</th><th></th></tr></thead>
  <tbody>
  {% for x in rows %}
  <tr class="{{ 'live' if x.status == 'running' else ('attn' if x.health in ATTENTION) }}">
    <td class="mono faint" style="white-space:nowrap">{{ x.started | ts }}</td>
    <td><a href="{{ url_for('run_detail', qid=x.qid) }}" class="mono">{{ x.qid }}</a>
        <span class="sev sev-{{ x.severity }}">{{ x.severity or '?' }}</span>
        <div class="sub">{{ (x.rule_name or '(unknown rule)')[:46] }} · <b>{{ x.host }}</b>{% if x.user and x.user != '-' %} / {{ x.user }}{% endif %}</div></td>
    <td><span class="h h-{{ x.health }}">{{ x.health }}</span>{% if x.attempt and x.attempt > 1 %} <span class="faint">×{{ x.attempt }}</span>{% endif %}
        {% if not dense %}<div class="sub">{{ x.health_why[:74] }}</div>{% endif %}</td>
    <td><span class="pips" title="{{ x.stage_n }}/{{ x.stage_total }} — {{ x.stage }}">
        {% for st in x.stages %}<span class="pip {{ 'on' if st.done else ('cur' if loop.index0 == x.stage_n and x.status == 'running' else ('bad' if loop.index0 == x.stage_n and x.health in ('failed','orphaned','stalled') else '')) }}" title="{{ loop.index }}. {{ st.label }}{{ ' ✓' if st.done }}"></span>{% endfor %}</span>
        <div class="sub">{{ x.stage }}{% if x.status == 'running' and x.last_line %} · {{ x.last_line[:44] }}{% endif %}</div></td>
    <td>{% if x.verdict %}<span class="v v-{{ x.verdict }}">{{ x.verdict }}</span>
        <span class="faint">{{ '%.2f'|format(x.confidence) if x.confidence is not none }}</span>
        <div class="sub">{{ x.tier or '' }}{% if x.verdict_model and x.verdict_model != 'none' %} · {{ x.verdict_model }}{% endif %}</div>
        {% else %}<span class="faint">—</span>{% endif %}</td>
    <td>{% if x.case_id %}<a href="{{ x.case_url }}" target="_blank" title="{{ x.case_title }}" class="mono">{{ x.case_id[:8] }}</a>
        <div class="sub">{% if x.alerts_attached is not none %}{{ x.alerts_attached }} attached{% else %}src: {{ x.case_source }}{% endif %}</div>
        {% elif x.status in ('done','failed') %}<span class="err">none</span>{% else %}<span class="faint">—</span>{% endif %}</td>
    <td>{% if x.alerts_acked and x.alerts_acked > 0 %}<span class="ok">{{ x.alerts_acked }}/{{ x.alert_count or x.alert_ids|length }}</span>
        {% elif x.alerts_acked == -1 %}<span class="ok">yes</span>
        {% elif x.status == 'done' %}<span class="err">no</span>{% else %}<span class="faint">{{ x.alert_count or '' }}</span>{% endif %}</td>
    <td class="mono faint">{{ x.tokens or '—' }}</td>
    <td class="mono faint">{% if x.usd %}${{ '%.4f'|format(x.usd) }}{% else %}—{% endif %}</td>
    <td class="mono faint">{{ x.duration_s | dur }}{% if x.status == 'running' and x.log_idle_s is not none %}<div class="sub">idle {{ x.log_idle_s | dur }}</div>{% endif %}</td>
    <td style="white-space:nowrap"><a class="btn sm" href="{{ url_for('run_detail', qid=x.qid) }}">open</a></td>
  </tr>
  {% else %}<tr><td colspan="11" class="faint">no runs</td></tr>{% endfor %}
  </tbody>
</table>
{% endmacro %}
"""

# ---------------------------------------------------------------------------
# templates
# ---------------------------------------------------------------------------

CONTROL = page(RUNS_TABLE + """
<div class="banner info">
  <span class="led {{ 'busy' if S.jobs or S.hermes else 'on' }}"></span>
  <div style="flex:1">
    <b>Manual mode.</b> <span class="sub">No timer is installed — the pipeline only moves when you press a button here.
    Each action starts a real subprocess; its command line and live output are on the <a href="{{ url_for('jobs') }}">Jobs</a> page.</span>
  </div>
  <form method="post" action="{{ url_for('toggle_runner') }}">
    <input type="hidden" name="action" value="{{ 'resume' if S.paused else 'pause' }}">
    <button class="btn {{ 'go' if S.paused else 'warn' }}">{{ 'Resume runner' if S.paused else 'Pause runner' }}</button>
  </form>
</div>

<h2>Pipeline control</h2>
<div class="grid g3">
  <form method="post" action="{{ url_for('act_pull_run') }}" class="card">
    <h3>1 · Pull &amp; run</h3>
    <p class="sub" style="margin:.2rem 0 .7rem">Fetch new open alerts from Elastic, enqueue them, then investigate up to N. This is the single button that does everything.</p>
    <div class="row" style="margin-bottom:.6rem">
      <span class="field"><label>alert window</label><select name="since">{% for v,l in windows %}<option value="{{ v }}">{{ l }}</option>{% endfor %}</select></span>
      <span class="field"><label>max new groups</label><input type="number" name="max_enqueue" value="5" min="1" max="500"></span>
      <span class="field"><label>max investigations</label><input type="number" name="limit" value="{{ S.env.batch }}" min="1" max="50"></span>
      <span class="field"><label>session model</label>
        <select name="model">{% for m in models %}<option value="{{ m }}" {{ 'selected' if m == S.env.session_model }}>{{ m }}</option>{% endfor %}</select></span>
      <span class="field"><label>timeout (s)</label><input type="number" name="timeout" value="{{ S.env.timeout }}" min="60" max="7200"></span>
    </div>
    <label class="chk"><input type="checkbox" name="force" checked> ignore budget gates (testing)</label>
    <div class="cmd" style="margin:.6rem 0">poller.py --limit N [--force] → run_investigations.sh</div>
    <button class="btn primary big" {{ 'disabled' if S.paused }}>▶ Pull &amp; run</button>
  </form>

  <form method="post" action="{{ url_for('act_pull') }}" class="card">
    <h3>2 · Pull only</h3>
    <p class="sub" style="margin:.2rem 0 .7rem">Fetch + enqueue alerts and stop. Nothing is investigated; inspect the queue first, then run items one at a time.</p>
    <div class="row" style="margin-bottom:.6rem">
      <span class="field"><label>alert window</label><select name="since">{% for v,l in windows %}<option value="{{ v }}">{{ l }}</option>{% endfor %}</select></span>
      <span class="field"><label>max new groups</label><input type="number" name="max_enqueue" value="5" min="1" max="500"></span>
    </div>
    <label class="chk"><input type="checkbox" name="hold"> keep checkpoint (replay this window again)</label>
    <div class="cmd" style="margin:.6rem 0">poller.py --no-run --since W --max-enqueue N</div>
    <button class="btn go big">⤓ Pull alerts</button>
    <p class="sub" style="margin-top:.6rem">Checkpoint: <span class="mono">{{ checkpoint }}</span></p>
  </form>

  <form method="post" action="{{ url_for('act_run') }}" class="card">
    <h3>3 · Run queue</h3>
    <p class="sub" style="margin:.2rem 0 .7rem">Investigate items already queued, without pulling anything new. {{ S.pending }} pending.</p>
    <div class="row" style="margin-bottom:.6rem">
      <span class="field"><label>max items</label><input type="number" name="limit" value="{{ S.env.batch }}" min="1" max="50"></span>
      <span class="field"><label>session model</label>
        <select name="model">{% for m in models %}<option value="{{ m }}" {{ 'selected' if m == S.env.session_model }}>{{ m }}</option>{% endfor %}</select></span>
      <span class="field"><label>timeout (s)</label><input type="number" name="timeout" value="{{ S.env.timeout }}" min="60" max="7200"></span>
    </div>
    <label class="chk"><input type="checkbox" name="force" checked> ignore budget gates</label>
    <div class="cmd" style="margin:.6rem 0">run_investigations.sh N</div>
    <button class="btn go big" {{ 'disabled' if not S.pending }}>▶ Run {{ S.pending }} pending</button>
  </form>
</div>

{% if S.jobs %}
<h2>Active jobs <span class="n">{{ S.jobs|length }}</span></h2>
{% for j in S.jobs %}
<div class="card tight" style="margin-bottom:.5rem">
  <div class="spread">
    <div style="flex:1;min-width:0">
      <span class="h h-running">running</span> <a href="{{ url_for('job_detail', jid=j.id) }}" class="mono">{{ j.id }}</a>
      <b>{{ j.label }}</b> <span class="faint">pid {{ j.pid }} · {{ (now_ts - j.started) | dur }}</span>
      <div class="cmd" style="margin-top:.4rem">$ {{ j.cmd }}</div>
    </div>
    <div class="row">
      <a class="btn sm" href="{{ url_for('job_detail', jid=j.id) }}">output</a>
      <form method="post" action="{{ url_for('job_kill', jid=j.id) }}"><button class="btn sm danger">kill</button></form>
    </div>
  </div>
</div>
{% endfor %}
{% endif %}

{% if running %}
<h2>Live investigations <span class="n">{{ running|length }}</span></h2>
{% for x in running %}
<div class="banner {{ 'info' if x.health == 'running' else 'warn' }}">
  <span class="h h-{{ x.health }}">{{ x.health }}</span>
  <div style="flex:1;min-width:0">
    <a href="{{ url_for('run_detail', qid=x.qid) }}" class="mono">{{ x.qid }}</a> — {{ x.rule_name }} on <b>{{ x.host }}</b>
    <span class="sub">· {{ x.duration_s | dur }} · stage <b>{{ x.stage }}</b> ({{ x.stage_n }}/{{ x.stage_total }}) · {{ x.health_why }}</span>
    {% if x.last_line %}<div class="sub mono">↳ {{ x.last_line }}</div>{% endif %}
  </div>
  <span class="pips">{% for st in x.stages %}<span class="pip {{ 'on' if st.done else ('cur' if loop.index0 == x.stage_n) }}"></span>{% endfor %}</span>
  <form method="post" action="{{ url_for('run_kill', qid=x.qid) }}" onsubmit="return confirm('Kill this investigation?')"><button class="btn sm danger">kill</button></form>
</div>
{% endfor %}
{% endif %}

{% if attention %}
<h2>Needs attention <span class="n">{{ attention|length }}</span></h2>
{{ runs_table(attention) }}
{% endif %}

<h2>Recent runs <a class="btn sm" href="{{ url_for('runs') }}">all →</a></h2>
{{ runs_table(recent, dense=True) }}

<h2>Spend by model <span class="n">last 24h</span></h2>
<div class="card">
  <table><thead><tr><th>Model</th><th>Calls</th><th>Tokens</th><th>USD</th></tr></thead><tbody>
  {% for m in S.cost.by_model_day %}<tr><td class="mono">{{ m.model }}</td><td>{{ m.calls }}</td><td>{{ m.tokens }}</td><td class="mono">${{ '%.4f'|format(m.usd) }}</td></tr>
  {% else %}<tr><td colspan="4" class="faint">no LLM calls in the last 24h</td></tr>{% endfor %}</tbody></table>
  <p class="sub" style="margin-top:.5rem">Tool-layer calls only (verdicts). The Hermes session model is billed by OpenCode Go and is not metered here.
  {% if S.cost.failed_calls_day %}<b class="err">{{ S.cost.failed_calls_day }} failed call(s) today.</b>{% endif %}</p>
</div>
""", '<meta http-equiv="refresh" content="{{ refresh }}">' )

QUEUE = page("""
<h2>Queue <span class="n">{{ items|length }} shown</span></h2>
<div class="row" style="margin-bottom:.7rem">
  {% for k,l in filters %}<a class="btn sm {{ 'primary' if k == active }}" href="{{ url_for('queue', status=k or None) }}">{{ l }}</a>{% endfor %}
  <form method="post" action="{{ url_for('act_pull') }}" style="margin-left:auto"><button class="btn go sm">⤓ Pull alerts</button></form>
</div>
<table>
  <thead><tr><th>Queue ID</th><th>Rule</th><th>Host / user</th><th>Sev</th><th>Alerts</th><th>Status</th>
  <th>Att</th><th>Created</th><th>Actions</th></tr></thead>
  <tbody>
  {% for q in items %}
  <tr class="{{ 'live' if q._status == 'running' }}">
    <td><a href="{{ url_for('run_detail', qid=q._queue_id) }}" class="mono">{{ q._queue_id }}</a></td>
    <td>{{ q.rule_name }}<div class="sub mono">{{ (q.rule_uuid or '')[:18] }}</div></td>
    <td>{{ q.host }}<div class="sub">{{ q.user }}{% if q.source_ip and q.source_ip != '-' %} · {{ q.source_ip }}{% endif %}</div></td>
    <td><span class="sev sev-{{ q.severity }}">{{ q.severity }}</span></td>
    <td>{{ q.alert_count }}</td>
    <td><span class="h h-{{ q._status }}">{{ q._status }}</span></td>
    <td class="faint">{{ q._attempt }}</td>
    <td class="mono faint">{{ q._created | ts }}</td>
    <td style="white-space:nowrap">
      {% if q._status in ('pending','failed','skipped') %}
      <form method="post" action="{{ url_for('act_run_one', qid=q._queue_id) }}" style="display:inline">
        <input type="hidden" name="model" value="{{ S.env.session_model }}">
        <button class="btn sm primary" title="Investigate only this item now">▶ run</button></form>
      {% endif %}
      {% if q._status in ('failed','skipped','done') %}
      <form method="post" action="{{ url_for('queue_action', qid=q._queue_id, action='requeue') }}" style="display:inline"><button class="btn sm">requeue</button></form>
      {% endif %}
      {% if q._status == 'pending' %}
      <form method="post" action="{{ url_for('queue_action', qid=q._queue_id, action='skip') }}" style="display:inline"><button class="btn sm warn">skip</button></form>
      {% endif %}
      {% if q._status == 'running' %}
      <form method="post" action="{{ url_for('run_kill', qid=q._queue_id) }}" style="display:inline" onsubmit="return confirm('Kill?')"><button class="btn sm danger">kill</button></form>
      {% endif %}
      <form method="post" action="{{ url_for('queue_action', qid=q._queue_id, action='delete') }}" style="display:inline" onsubmit="return confirm('Delete queue item?')"><button class="btn sm danger">del</button></form>
    </td>
  </tr>
  {% else %}<tr><td colspan="9" class="faint">queue is empty — press <b>Pull alerts</b></td></tr>{% endfor %}
  </tbody>
</table>
""")

RUNS = page(RUNS_TABLE + """
<h2>Runs <span class="n">{{ rows|length }} shown</span></h2>
<div class="row" style="margin-bottom:.7rem">
  {% for k,l in filters %}<a class="btn sm {{ 'primary' if k == active }}" href="{{ url_for('runs', f=k) }}">{{ l }}</a>{% endfor %}
  <span class="sub" style="margin-left:auto">{% if any_running %}auto-refresh 10s · <a href="{{ url_for('runs', f=active, refresh=0) }}">stop</a>{% endif %}</span>
</div>
<div class="card tight" style="margin-bottom:.7rem"><span class="sub">
<b>Health</b>: <span class="h h-running">running</span> hermes process alive ·
<span class="h h-stalled">stalled</span> no log output 5 min ·
<span class="h h-orphaned">orphaned</span> queue says running, no process ·
<span class="h h-failed">failed</span> gave up ·
<span class="h h-no-case">no-case</span>/<span class="h h-not-acked">not-acked</span> Kibana write-back incomplete ·
<span class="h h-needs-human">needs-human</span> UNVERIFIED verdict ·
<span class="h h-ok">ok</span> case filed + alerts acked.
<b>Pipeline</b>: alert › triage › evidence › investigation › verdict › report › case › acked.
</span></div>
{{ runs_table(rows) }}
""", '<meta http-equiv="refresh" content="{{ refresh }}">')

RUN_DETAIL = page("""
<div class="spread" style="margin-bottom:.2rem">
  <h2 style="margin:0"><span class="mono">{{ x.qid }}</span> <span class="sev sev-{{ x.severity }}">{{ x.severity }}</span></h2>
  <div class="row">
    <a class="btn sm" href="{{ url_for('runs') }}">← runs</a>
    {% if x.log_file %}<a class="btn sm" href="{{ url_for('run_log', name=x.log_file) }}">full log</a>{% endif %}
  </div>
</div>
<p class="sub">{{ x.rule_name }} · host <b>{{ x.host }}</b> · user <b>{{ x.user }}</b> · {{ x.alert_count or x.alert_ids|length }} alert(s) ·
attempt {{ x.attempt or 1 }} · started {{ x.started | ts }} · {{ x.duration_s | dur }}{% if x.session_model %} · session <span class="mono">{{ x.session_model }}</span>{% endif %}</p>

<div class="banner {{ 'ok' if x.health == 'ok' else ('info' if x.health in ('running','pending') else ('warn' if x.health in ('stalled','no-case','not-acked','needs-human') else 'bad')) }}">
  <span class="h h-{{ x.health }}" style="font-size:.85rem">{{ x.health }}</span>
  <div style="flex:1">{{ x.health_why }}{% if x.status == 'running' and x.last_line %}<div class="sub mono">↳ {{ x.last_line }}</div>{% endif %}</div>
</div>

<h2>Actions</h2>
<div class="grid g2">
  <form method="post" action="{{ url_for('act_run_one', qid=x.qid) }}" class="card tight">
    <h3>Re-investigate</h3>
    <p class="sub">Claims this item and runs a fresh Hermes session over it. Existing artifacts are overwritten.</p>
    <div class="row" style="margin:.4rem 0">
      <span class="field"><label>session model</label><select name="model">{% for m in models %}<option value="{{ m }}" {{ 'selected' if m == S.env.session_model }}>{{ m }}</option>{% endfor %}</select></span>
      <span class="field"><label>timeout (s)</label><input type="number" name="timeout" value="{{ S.env.timeout }}"></span>
    </div>
    <div class="cmd">run_investigations.sh 1 {{ x.qid }}</div>
    <button class="btn primary" style="margin-top:.5rem" {{ 'disabled' if x.status == 'running' }}>▶ run this item</button>
  </form>

  <form method="post" action="{{ url_for('act_rerun_verdict', qid=x.qid) }}" class="card tight">
    <h3>Re-run verdict</h3>
    <p class="sub">Re-scores the existing evidence — no new queries, no Hermes session. Cheap. Rewrites verdict.json.</p>
    <div class="row" style="margin:.4rem 0">
      <span class="field"><label>tier</label><select name="tier">
        <option value="auto">auto (routing decides)</option><option value="routine">routine (flash)</option><option value="escalated">escalated (strong)</option></select></span>
      <span class="field"><label>model override</label><select name="model">
        <option value="">— per role —</option>{% for m in models %}<option value="{{ m }}">{{ m }}</option>{% endfor %}</select></span>
    </div>
    <div class="cmd">verdict.py data/runs/{{ x.qid }} --tier T [--model M]</div>
    <button class="btn go" style="margin-top:.5rem" {{ 'disabled' if not has_investigation }}>↻ re-run verdict</button>
    {% if not has_investigation %}<p class="sub err">no investigation.json — run the investigation first</p>{% endif %}
  </form>

  <div class="card tight">
    <h3>Kibana write-back</h3>
    <p class="sub">Check what actually landed, or re-do a step that failed.</p>
    <div class="row" style="margin-top:.5rem">
      <form method="post" action="{{ url_for('run_verify', qid=x.qid) }}"><button class="btn">⇄ verify in Kibana</button></form>
      {% if x.case_id %}<a class="btn" href="{{ x.case_url }}" target="_blank">open case ↗</a>{% endif %}
      {% if has_report and has_finding %}
      <form method="post" action="{{ url_for('act_file_case', qid=x.qid) }}" onsubmit="return confirm('Create ANOTHER Kibana case for this run?')">
        <button class="btn warn">file case</button></form>{% endif %}
      {% if x.alert_ids %}<form method="post" action="{{ url_for('act_ack', qid=x.qid) }}"><button class="btn">acknowledge alerts</button></form>{% endif %}
    </div>
  </div>

  <div class="card tight">
    <h3>Queue state</h3>
    <div class="row" style="margin-top:.5rem">
      {% if x.status == 'running' %}<form method="post" action="{{ url_for('run_kill', qid=x.qid) }}" onsubmit="return confirm('Kill the hermes session?')"><button class="btn danger">kill investigation</button></form>{% endif %}
      <form method="post" action="{{ url_for('run_requeue', qid=x.qid) }}"><button class="btn">reset to pending</button></form>
      <form method="post" action="{{ url_for('queue_action', qid=x.qid, action='delete') }}" onsubmit="return confirm('Delete the queue item? Artifacts stay on disk.')"><button class="btn danger">delete queue item</button></form>
    </div>
  </div>
</div>

<h2>Pipeline</h2>
<ul class="timeline">
  {% for st in x.stages %}<li class="{{ 'on' if st.done else ('cur' if loop.index0 == x.stage_n and x.status == 'running' else 'off') }}">
    <b>{{ loop.index }}. {{ st.label }}</b><div class="sub">{{ (st.at | ts) if st.at else ('← now' if loop.index0 == x.stage_n and x.status == 'running' else '—') }}</div></li>{% endfor %}
</ul>

<div class="split" style="margin-top:.9rem">
  <div class="card">
    <h3>Kibana case</h3>
    {% if x.case_id %}
    <dl class="kv">
      <dt>case</dt><dd><a href="{{ x.case_url }}" target="_blank" class="mono">{{ x.case_id }}</a> <span class="tag">{{ x.case_source }}</span></dd>
      <dt>title</dt><dd>{{ x.case_title or '—' }}</dd>
      <dt>alerts attached</dt><dd>{{ x.alerts_attached if x.alerts_attached is not none else 'unknown' }}</dd>
      <dt>finding doc</dt><dd class="mono">{{ x.finding_doc or '—' }}</dd>
      <dt>verified</dt><dd>{% if x.verified_at %}{{ x.verified_at | ts }}<div class="sub">{{ x.verify_note }}</div>{% else %}<span class="faint">never — press “verify in Kibana”</span>{% endif %}</dd>
    </dl>
    {% else %}
    <p class="err">No case recorded.</p>
    <p class="sub">{% if x.status == 'running' %}Not filed yet — the case is the second-to-last step.
      {% elif x.status == 'pending' %}Not started.
      {% else %}The run ended before <span class="mono">case_write.py</span> succeeded — check the log below, then re-investigate or file the case manually.{% endif %}</p>
    {% endif %}
    <h3 style="margin-top:1rem">Alerts</h3>
    <dl class="kv">
      <dt>acknowledged</dt><dd>{% if x.alerts_acked and x.alerts_acked > 0 %}<span class="ok">{{ x.alerts_acked }} of {{ x.alert_ids|length or x.alert_count }}</span>
        {% elif x.alerts_acked == -1 %}<span class="ok">yes</span> <span class="sub">(from log; verify for a count)</span>
        {% elif x.status == 'done' %}<span class="err">no</span>{% else %}<span class="faint">not yet</span>{% endif %}</dd>
      <dt>ids</dt><dd class="mono sub">{% for a in x.alert_ids %}{{ a }}<br>{% else %}—{% endfor %}</dd>
    </dl>
  </div>

  <div class="card">
    <h3>Verdict</h3>
    {% if v %}
    <p><span class="v v-{{ v.verdict }}" style="font-size:.9rem">{{ v.verdict }}</span>
      conf <b>{{ v.confidence }}</b> · tier <b>{{ v.tier or x.tier }}</b> · <span class="mono">{{ v.model or x.verdict_model }}</span>
      {% if v.routine_verdict %}<div class="sub">flash said {{ v.routine_verdict.verdict }} ({{ v.routine_verdict.confidence }}) → strong model confirmed</div>{% endif %}</p>
    <dl class="kv">
      <dt>ATT&amp;CK</dt><dd>{{ v.mitre_techniques | join(', ') or '—' }} <span class="faint">{{ v.kill_chain_stage or '' }}</span></dd>
      <dt>route</dt><dd class="sub">{{ v.route_reasons | join(' · ') if v.route_reasons else '—' }}</dd>
      <dt>cited</dt><dd class="mono sub">{{ v.cited_refs | join(', ') }}</dd>
      {% if v.gate_warnings %}<dt class="warn">gate warn</dt><dd class="warn">{{ v.gate_warnings | join('; ') }}</dd>{% endif %}
      {% if v.citation_gate %}<dt class="err">gate</dt><dd class="err">{{ v.citation_gate.problems | join('; ') }}</dd>{% endif %}
      {% if v.error %}<dt class="err">error</dt><dd class="err">{{ v.error }}</dd>{% endif %}
      <dt>calls</dt><dd class="sub">{% for c in v.calls or [] %}<span class="mono">{{ c.role }} → {{ c.model }}</span>: {{ c.tokens }} tok{% if c.reasoning_tokens %} ({{ c.reasoning_tokens }} reasoning){% endif %} · ${{ '%.4f'|format(c.usd) }} · {{ c.latency_ms }}ms<br>{% endfor %}{% if not v.calls %}—{% endif %}</dd>
    </dl>
    <p style="white-space:pre-wrap;font-size:.82rem;margin-top:.6rem">{{ v.reasoning }}</p>
    {% if v.recommended_actions %}<h3 style="margin-top:.8rem">Recommended actions</h3>
    <ol style="font-size:.82rem;margin:0;padding-left:1.2rem">{% for a in v.recommended_actions %}<li>{{ a }}</li>{% endfor %}</ol>{% endif %}
    {% else %}<p class="faint">No verdict yet.</p>{% endif %}
  </div>
</div>

<div class="split" style="margin-top:.9rem">
  <div class="card">
    <h3>Triage</h3>
    {% if triage %}
    <dl class="kv">
      <dt>disposition</dt><dd><b>{{ triage.disposition }}</b> · sev {{ triage.severity_est }}{% if triage.ambiguous %} · <span class="warn">ambiguous</span>{% endif %}</dd>
      <dt>questions</dt><dd><ol style="margin:0;padding-left:1.1rem">{% for q in triage.investigation_questions or [] %}<li>{{ q }}</li>{% endfor %}</ol></dd>
      <dt>notes</dt><dd class="sub">{{ triage.notes }}</dd>
    </dl>{% else %}<p class="faint">none</p>{% endif %}
  </div>
  <div class="card">
    <h3>Evidence index</h3>
    {% if evidence_md %}<pre style="max-height:26vh">{{ evidence_md }}</pre>{% else %}<p class="faint">none</p>{% endif %}
  </div>
</div>

<details {{ 'open' if x.status == 'running' }} style="margin-top:.8rem">
  <summary>Hermes log tail — {{ x.log_file or 'no log' }}{% if x.log_idle_s is not none %} · last write {{ x.log_idle_s | dur }} ago{% endif %}</summary>
  <pre class="log">{{ log_tail }}</pre></details>
<details><summary>Report (report.md)</summary><pre class="log">{{ report_md or '—' }}</pre></details>
<details><summary>Artifacts ({{ x.artifacts|length }})</summary>
  <p class="sub">{% for a in x.artifacts %}<a href="{{ url_for('run_file', qid=x.qid, name=a) }}" class="tag">{{ a }}</a> {% else %}none{% endfor %}</p></details>
""", '<meta http-equiv="refresh" content="{{ refresh }}">')

JOBS = page("""
<h2>Jobs <span class="n">every action this console launched</span></h2>
<table>
  <thead><tr><th>Started</th><th>Job</th><th>Kind</th><th>Command</th><th>Status</th><th>Dur</th><th></th></tr></thead>
  <tbody>
  {% for j in items %}
  <tr class="{{ 'live' if j.status == 'running' }}">
    <td class="mono faint">{{ j.started | ts }}</td>
    <td><a href="{{ url_for('job_detail', jid=j.id) }}" class="mono">{{ j.id }}</a><div class="sub">{{ j.label }}</div></td>
    <td><span class="tag">{{ j.kind }}</span></td>
    <td><div class="cmd">{{ j.cmd }}</div></td>
    <td><span class="h h-{{ j.status }}">{{ j.status }}</span>{% if j.exit_code %} <span class="faint">exit {{ j.exit_code }}</span>{% endif %}</td>
    <td class="mono faint">{{ (( j.finished or now_ts) - j.started) | dur }}</td>
    <td style="white-space:nowrap"><a class="btn sm" href="{{ url_for('job_detail', jid=j.id) }}">output</a>
      {% if j.status == 'running' %}<form method="post" action="{{ url_for('job_kill', jid=j.id) }}" style="display:inline"><button class="btn sm danger">kill</button></form>{% endif %}</td>
  </tr>
  {% else %}<tr><td colspan="7" class="faint">no jobs yet</td></tr>{% endfor %}
  </tbody>
</table>
""", '<meta http-equiv="refresh" content="{{ refresh }}">')

JOB_DETAIL = page("""
<div class="spread"><h2 style="margin:0"><span class="mono">{{ j.id }}</span> — {{ j.label }}</h2>
  <div class="row"><a class="btn sm" href="{{ url_for('jobs') }}">← jobs</a>
  {% if j.status == 'running' %}<form method="post" action="{{ url_for('job_kill', jid=j.id) }}"><button class="btn sm danger">kill</button></form>{% endif %}</div></div>
<div class="banner {{ 'info' if j.status == 'running' else ('ok' if j.status == 'done' else 'bad') }}">
  <span class="h h-{{ j.status }}">{{ j.status }}</span>
  <div style="flex:1"><span class="sub">pid {{ j.pid }} · started {{ j.started | ts }} · {{ ((j.finished or now_ts) - j.started) | dur }}{% if j.exit_code is not none %} · exit code {{ j.exit_code }}{% endif %}{% if j.qid %} · run <a href="{{ url_for('run_detail', qid=j.qid) }}" class="mono">{{ j.qid }}</a>{% endif %}</span></div>
</div>
<div class="cmd">$ {{ j.cmd }}</div>
<h2>Output {% if j.status == 'running' %}<span class="n">live · refreshes every 3s</span>{% endif %}</h2>
<pre class="log" style="max-height:70vh" id="out">{{ log }}</pre>
<script>var o=document.getElementById('out');o.scrollTop=o.scrollHeight;</script>
""", '<meta http-equiv="refresh" content="{{ refresh }}">')

MODELS = page("""
<h2>Model roles <span class="n">config/models.yaml</span></h2>
<p class="sub">Every tool-layer LLM call goes through <span class="mono">soc/llm.py</span> with one of these roles.
<b>fallback</b> is used automatically on 429/5xx/timeout/empty output. <b>reasoning</b> <span class="mono">none</span> disables hidden
thinking tokens on Qwen/DeepSeek/MiMo; GLM refuses it and is auto-mapped to <span class="mono">low</span>.
<b>max_tokens</b> covers reasoning + answer.</p>
<form method="post" action="{{ url_for('models_save') }}">
<table>
  <thead><tr><th>Role</th><th>Primary</th><th>Fallback</th><th>Reasoning</th><th>Max tokens</th><th>Temp</th><th>Used by</th></tr></thead>
  <tbody>
  {% for name, r in roles.items() %}
  <tr>
    <td class="mono"><b>{{ name }}</b></td>
    <td><select name="{{ name }}__primary">{% for m in models %}<option value="{{ m }}" {{ 'selected' if m == r.primary }}>{{ m }}</option>{% endfor %}</select></td>
    <td><select name="{{ name }}__fallback"><option value="">— none —</option>{% for m in models %}<option value="{{ m }}" {{ 'selected' if m == r.fallback }}>{{ m }}</option>{% endfor %}</select></td>
    <td><select name="{{ name }}__reasoning">{% for o in ['none','low','high','max'] %}<option value="{{ o }}" {{ 'selected' if o == r.reasoning }}>{{ o }}</option>{% endfor %}</select></td>
    <td><input type="number" name="{{ name }}__max_tokens" value="{{ r.max_tokens }}" min="200" max="64000" step="100"></td>
    <td><input type="number" name="{{ name }}__temperature" value="{{ r.temperature }}" min="0" max="2" step="0.1" style="width:4.5rem"></td>
    <td class="sub">{{ role_use.get(name, '') }}</td>
  </tr>
  {% endfor %}
  </tbody>
</table>
<div class="grid g2" style="margin-top:.9rem">
  <div class="card">
    <h3>Session model (Hermes)</h3>
    <p class="sub">The model that drives the investigation itself (triage, queries, report). Set per run from the Control page, or
    permanently via <span class="mono">HERMES_MODEL</span> in .env. Currently: <b class="mono">{{ S.env.session_model }}</b>.
    Not metered by this console — OpenCode Go bills it directly.</p>
  </div>
  <div class="card">
    <h3>Banned models</h3>
    <textarea name="banned_models" rows="4" style="width:100%">{{ cfg.banned_models | join('\n') }}</textarea>
    <p class="sub">Enforced in code by <span class="mono">soc/llm.py</span> — a banned id can never be called, even via override.</p>
  </div>
</div>
<h2>Escalation policy</h2>
<div class="grid g3">
  <div class="card"><h3>Escalate severities</h3>
    <input name="escalate_severities" value="{{ cfg.escalate_severities | join(',') }}" style="width:100%">
    <p class="sub">Alert or triage severity in this list → straight to the strong model.</p></div>
  <div class="card"><h3>Routine → strong</h3>
    <input name="routine_verdicts_escalate" value="{{ (cfg.escalation_rules or {}).get('routine_verdicts_escalate', []) | join(',') }}" style="width:100%">
    <label style="display:block;margin-top:.5rem">min confidence
      <input type="number" step="0.05" min="0" max="1" name="routine_min_confidence" value="{{ (cfg.escalation_rules or {}).get('routine_min_confidence', 0.7) }}"></label>
    <p class="sub">A flash verdict of these types — or below this confidence — gets a strong-model second opinion.</p></div>
  <div class="card"><h3>Other rules</h3>
    <label class="chk"><input type="checkbox" name="on_ambiguous" {{ 'checked' if (cfg.escalation_rules or {}).get('on_ambiguous', True) }}> escalate when triage says ambiguous</label><br>
    <label class="chk"><input type="checkbox" name="retry_unverified_on_strong" {{ 'checked' if (cfg.escalation_rules or {}).get('retry_unverified_on_strong', True) }}> retry failed citation gate on strong model</label><br>
    <label style="display:block;margin-top:.5rem">duplicate reuse (h)
      <input type="number" name="duplicate_reuse_hours" value="{{ (cfg.escalation_rules or {}).get('duplicate_reuse_hours', 24) }}" min="0" max="168"></label></div>
</div>
<h2>Budgets &amp; prompt limits</h2>
<div class="grid g3">
  <div class="card"><h3>Dollar caps (USD)</h3>
    <div class="row">
      <span class="field"><label>per 5h</label><input type="number" step="0.5" name="usd_5h" value="{{ (cfg.budget_usd or {}).get('per_5h', 9) }}"></span>
      <span class="field"><label>per day</label><input type="number" step="1" name="usd_day" value="{{ (cfg.budget_usd or {}).get('per_day', 20) }}"></span>
      <span class="field"><label>per month</label><input type="number" step="1" name="usd_month" value="{{ (cfg.budget_usd or {}).get('per_month', 50) }}"></span>
    </div>
    <p class="sub">Checked before every model call and by the runner. Provider caps: $12/5h, $30/wk, $60/mo.</p></div>
  <div class="card"><h3>Investigation caps</h3>
    <div class="row">
      <span class="field"><label>per 5h</label><input type="number" name="max_investigations_5h" value="{{ cfg.max_investigations_5h }}"></span>
      <span class="field"><label>per day</label><input type="number" name="max_investigations_day" value="{{ cfg.max_investigations_day }}"></span>
      <span class="field"><label>batch</label><input type="number" name="max_batch_per_poll" value="{{ cfg.max_batch_per_poll }}"></span>
    </div></div>
  <div class="card"><h3>Verdict prompt compaction</h3>
    <div class="row">
      <span class="field"><label>evidence items</label><input type="number" name="max_evidence_items" value="{{ (cfg.token_limits or {}).get('max_evidence_items', 24) }}"></span>
      <span class="field"><label>summary chars</label><input type="number" name="max_summary_chars" value="{{ (cfg.token_limits or {}).get('max_summary_chars', 500) }}"></span>
      <span class="field"><label>prompt chars</label><input type="number" name="max_prompt_chars" value="{{ (cfg.token_limits or {}).get('max_prompt_chars', 14000) }}"></span>
    </div>
    <p class="sub">Caps how much of investigation.json reaches the verdict model.</p></div>
</div>
<div class="row" style="margin-top:1rem"><button class="btn primary big">Save models.yaml</button>
  <span class="sub">A backup is written to <span class="mono">config/models.yaml.bak</span> on every save.</span></div>
</form>
<h2>Pricing table <span class="n">USD per 1M tokens</span></h2>
<div class="card"><table><thead><tr><th>Model</th><th>Input</th><th>Output</th></tr></thead><tbody>
{% for m, pr in (cfg.pricing or {}).items() %}<tr><td class="mono">{{ m }}</td><td class="mono">{{ pr[0] }}</td><td class="mono">{{ pr[1] }}</td></tr>{% endfor %}
</tbody></table><p class="sub">Edit in <span class="mono">config/models.yaml</span>. Values marked ESTIMATE there are unverified — cost figures inherit that error.</p></div>
""")

SKILLS = page("""
<h2>Skills <span class="n">{{ items|length }} · {{ skills_dir }}</span></h2>
<p class="sub">Disabling writes a <span class="mono">&lt;name&gt;.disabled</span> marker. <b class="warn">Known gap:</b> the investigation flow does not read that marker yet — disabling is cosmetic until the runner honours it.</p>
<table><thead><tr><th>Skill</th><th>Ver</th><th>Lines</th><th>Description</th><th>Status</th><th></th></tr></thead><tbody>
{% for s in items %}
<tr><td class="mono"><b>{{ s.name }}</b></td><td class="faint">{{ s.version }}</td><td class="faint">{{ s.lines }}</td>
  <td class="sub">{{ s.description[:150] }}</td>
  <td><span class="h {{ 'h-done' if s.enabled else 'h-skipped' }}">{{ 'enabled' if s.enabled else 'disabled' }}</span></td>
  <td><form method="post" action="{{ url_for('skill_toggle', name=s.name) }}"><input type="hidden" name="enabled" value="{{ '0' if s.enabled else '1' }}">
    <button class="btn sm {{ 'danger' if s.enabled else 'go' }}">{{ 'disable' if s.enabled else 'enable' }}</button></form></td></tr>
{% endfor %}</tbody></table>
""")

CONFIG = page("""
<h2>Runtime policy</h2>
<div class="grid g2">
  <div class="card"><h3>Endpoints</h3><dl class="kv">
    <dt>Elasticsearch</dt><dd class="mono">{{ es_url }}</dd>
    <dt>Kibana</dt><dd class="mono">{{ kibana_url }}</dd>
    <dt>Alerts index</dt><dd class="mono">{{ alerts_index }}</dd>
    <dt>Findings index</dt><dd class="mono">{{ findings_index }}</dd>
    <dt>OpenCTI</dt><dd class="mono">{{ opencti or '— not configured —' }}</dd>
    <dt>OpenCode Go</dt><dd class="mono">{{ go_base }}</dd>
    <dt>ALLOW_CLOSE</dt><dd>{{ 'ENABLED — the AI may close alerts' if allow_close else 'off (acknowledged is the ceiling)' }}</dd>
    <dt>checkpoint</dt><dd class="mono">{{ checkpoint }}</dd>
  </dl><p class="sub">Edit in <span class="mono">/opt/ai-soc/.env</span> and restart the console.</p></div>
  <div class="card"><h3>Rule opt-in</h3>
    <form method="post" action="{{ url_for('config_save') }}">
      <textarea name="rule_optin" rows="6" style="width:100%">{{ cfg.rule_optin | join('\n') }}</textarea>
      <p class="sub">One rule name or uuid per line. Empty = investigate alerts from all rules.</p>
      <button class="btn primary">Save</button></form></div>
</div>
<h2>Danger zone</h2>
<div class="card">
  <div class="row">
    <form method="post" action="{{ url_for('reset_checkpoint') }}" onsubmit="return confirm('Reset the poller checkpoint to now-1h? Alerts already seen stay deduped.')">
      <button class="btn warn">reset poll checkpoint</button></form>
    <form method="post" action="{{ url_for('clear_seen') }}" onsubmit="return confirm('Clear the seen-alerts dedup table? The next pull may re-enqueue old alerts.')">
      <button class="btn danger">clear alert dedup</button></form>
  </div>
  <p class="sub" style="margin-top:.5rem">Testing helpers — they change what the next pull returns.</p>
</div>
""")

RUN_LOG = page("""<h2 class="mono">{{ name }}</h2><pre class="log" style="max-height:80vh">{{ content }}</pre>""")


# ---------------------------------------------------------------------------
# filters
# ---------------------------------------------------------------------------

@app.template_filter("ts")
def _ts(v):
    try:
        return time.strftime("%m-%d %H:%M:%S", time.localtime(float(v)))
    except (TypeError, ValueError):
        return "—"


@app.template_filter("dur")
def _dur(v):
    return runview._fmt_dur(v)


@app.context_processor
def _ctx():
    return {"ATTENTION": ATTENTION, "models": KNOWN_MODELS,
            "now": time.strftime("%H:%M:%S"), "now_ts": time.time(),
            "refresh": 10, "request": request}


# ---------------------------------------------------------------------------
# pages
# ---------------------------------------------------------------------------

@app.route("/")
def dashboard():
    S = status_strip()
    rows = runview.list_runs(limit=200)
    running = [x for x in rows if x["status"] == "running"]
    return render_template_string(
        CONTROL, S=S, running=running,
        attention=[x for x in rows if x["health"] in ATTENTION and x["status"] != "running"][:12],
        recent=[x for x in rows if x["status"] != "running"][:8],
        checkpoint=state.get_checkpoint("now-1h"), windows=WINDOWS,
        refresh=8 if (running or S["jobs"]) else 60)


@app.route("/queue")
def queue():
    S = status_strip()
    status = request.args.get("status")
    items = state.queue_list(status=status, limit=500)
    return render_template_string(
        QUEUE, S=S, items=items, active=status or "",
        filters=[("", "All"), ("pending", "Pending"), ("running", "Running"),
                 ("failed", "Failed"), ("done", "Done"), ("skipped", "Skipped")])


@app.route("/runs")
def runs():
    S = status_strip()
    f = request.args.get("f", "all")
    rows = runview.list_runs(limit=300)
    if f == "running":
        rows = [x for x in rows if x["status"] == "running"]
    elif f == "attention":
        rows = [x for x in rows if x["health"] in ATTENTION]
    elif f == "ok":
        rows = [x for x in rows if x["health"] == "ok"]
    elif f in ("pending", "done", "failed"):
        rows = [x for x in rows if x["status"] == f]
    any_running = any(x["status"] == "running" for x in rows) and request.args.get("refresh") != "0"
    return render_template_string(
        RUNS, S=S, rows=rows, active=f, any_running=any_running,
        refresh=10 if any_running else 3600,
        filters=[("all", "All"), ("running", "Running"), ("attention", "Needs attention"),
                 ("ok", "OK"), ("pending", "Pending"), ("done", "Done"), ("failed", "Failed")])


@app.route("/runs/<qid>")
def run_detail(qid):
    if not QID_RE.match(qid):
        abort(404)
    S = status_strip()
    x = runview.collect(qid, with_artifacts=True)
    rd = RUNS_DIR / qid
    if not rd.is_dir() and x["status"] == "unknown" and not x["rule_name"]:
        abort(404)

    def _txt(name, limit=20000):
        try:
            return (rd / name).read_text(encoding="utf-8", errors="replace")[:limit]
        except OSError:
            return ""

    def _json(name):
        try:
            return json.loads((rd / name).read_text())
        except (OSError, ValueError):
            return None

    tail = "\n".join(runview.log_tail(runview.latest_log(qid), 14000).splitlines()[-90:])
    return render_template_string(
        RUN_DETAIL, S=S, x=x, v=x.get("verdict_doc"), triage=_json("triage.json"),
        evidence_md=_txt("evidence_index.md", 6000), report_md=_txt("report.md"),
        log_tail=tail, has_investigation=(rd / "investigation.json").exists(),
        has_report=(rd / "report.md").exists(), has_finding=(rd / "finding.json").exists(),
        refresh=8 if x["status"] == "running" else 3600)


@app.route("/runs/<qid>/file/<name>")
def run_file(qid, name):
    if not QID_RE.match(qid) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        abort(404)
    p = RUNS_DIR / qid / name
    if not p.is_file() or p.suffix not in (".json", ".md", ".txt", ".log"):
        abort(404)
    return app.response_class(p.read_text(encoding="utf-8", errors="replace"), mimetype="text/plain")


@app.route("/logs/<name>")
def run_log(name):
    p = RUNS_DIR / name
    if not p.exists() or p.suffix != ".log" or "/" in name:
        abort(404)
    return render_template_string(RUN_LOG, S=status_strip(), name=name,
                                  content=p.read_text(encoding="utf-8", errors="replace"))


@app.route("/jobs")
def jobs():
    S = status_strip()
    items = state.job_list(limit=60)
    return render_template_string(JOBS, S=S, items=items,
                                  refresh=5 if S["jobs"] else 3600)


@app.route("/jobs/<jid>")
def job_detail(jid):
    if not JID_RE.match(jid):
        abort(404)
    S = status_strip()
    j = state.job_get(jid)
    if not j:
        abort(404)
    return render_template_string(JOB_DETAIL, S=S, j=j, log=control.job_log(jid, 60000),
                                  refresh=3 if j["status"] == "running" else 3600)


@app.route("/models")
def models():
    S = status_strip()
    cfg = cfg_models()
    roles = {}
    for name, r in (cfg.get("roles") or {}).items():
        roles[name] = {"primary": r.get("primary", ""), "fallback": r.get("fallback", ""),
                       "reasoning": r.get("reasoning", "none"), "max_tokens": r.get("max_tokens", 4000),
                       "temperature": r.get("temperature", 0.1)}
    return render_template_string(
        MODELS, S=S, cfg=cfg, roles=roles,
        role_use={"verdict": "routine verdicts (low/medium, unambiguous)",
                  "verdict_escalated": "high/critical, ambiguous, or second opinion",
                  "query_gen": "defined, not wired yet (bin/query_plan.py)",
                  "triage_second_opinion": "defined, not wired yet (dual triage)"})


@app.route("/skills")
def skills():
    return render_template_string(SKILLS, S=status_strip(), items=list_skills(),
                                  skills_dir=str(SKILLS_DIR))


@app.route("/config")
def config():
    return render_template_string(
        CONFIG, S=status_strip(), cfg=cfg_models(), es_url=settings.ES_URL,
        kibana_url=settings.KIBANA_URL, alerts_index=settings.ALERTS_INDEX,
        findings_index=settings.FINDINGS_INDEX, opencti=settings.OPENCTI_URL,
        go_base=settings.OPENCODE_GO_BASE, allow_close=settings.ALLOW_CLOSE,
        checkpoint=state.get_checkpoint("now-1h"))


# ---------------------------------------------------------------------------
# actions
# ---------------------------------------------------------------------------

@app.route("/act/pull", methods=["POST"])
def act_pull():
    _job_flash(control.pull(force=bool(request.form.get("force")),
                            since=request.form.get("since"),
                            max_enqueue=_form_int("max_enqueue", 5, 1, 500),
                            hold_checkpoint=bool(request.form.get("hold"))),
               "Alerts are being fetched; nothing will be investigated.")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/act/pull-run", methods=["POST"])
def act_pull_run():
    if state.runner_paused():
        flash("Runner is paused — resume it first.", "err")
        return redirect(url_for("dashboard"))
    limit = _form_int("limit", env_defaults()["batch"], 1, 50)
    _job_flash(control.pull_and_run(limit, force=bool(request.form.get("force")),
                                    since=request.form.get("since"),
                                    max_enqueue=_form_int("max_enqueue", 5, 1, 500)))
    return redirect(url_for("dashboard"))


@app.route("/act/run", methods=["POST"])
def act_run():
    if state.runner_paused():
        flash("Runner is paused — resume it first.", "err")
        return redirect(url_for("dashboard"))
    _job_flash(control.run_queue(_form_int("limit", env_defaults()["batch"], 1, 50),
                                 force=bool(request.form.get("force")),
                                 model=request.form.get("model") or None,
                                 timeout=_form_int("timeout", env_defaults()["timeout"], 60, 7200)))
    return redirect(url_for("dashboard"))


@app.route("/act/run-one/<qid>", methods=["POST"])
def act_run_one(qid):
    if not QID_RE.match(qid):
        abort(404)
    _job_flash(control.run_one(qid, model=request.form.get("model") or None,
                               timeout=_form_int("timeout", env_defaults()["timeout"], 60, 7200)))
    return redirect(url_for("run_detail", qid=qid))


@app.route("/act/verdict/<qid>", methods=["POST"])
def act_rerun_verdict(qid):
    if not QID_RE.match(qid):
        abort(404)
    tier = request.form.get("tier", "auto")
    _job_flash(control.rerun_verdict(qid, tier if tier in ("auto", "routine", "escalated") else "auto",
                                     request.form.get("model") or None))
    return redirect(url_for("run_detail", qid=qid))


@app.route("/act/case/<qid>", methods=["POST"])
def act_file_case(qid):
    if not QID_RE.match(qid):
        abort(404)
    x = runview.collect(qid)
    sev = {"TP": "high", "SUSPICIOUS": "medium", "UNVERIFIED": "medium"}.get(x["verdict"] or "", "low")
    title = f"AI: {x['verdict'] or 'UNKNOWN'} - {x['rule_name']} - {x['host']}"
    _job_flash(control.file_case(qid, sev, title, f"ai-triaged,verdict-{x['verdict']},refiled"))
    return redirect(url_for("run_detail", qid=qid))


@app.route("/act/ack/<qid>", methods=["POST"])
def act_ack(qid):
    if not QID_RE.match(qid):
        abort(404)
    ids = runview.collect(qid)["alert_ids"]
    if not ids:
        flash("No alert ids recorded for this run.", "err")
    else:
        _job_flash(control.acknowledge(qid, ids))
    return redirect(url_for("run_detail", qid=qid))


@app.route("/jobs/<jid>/kill", methods=["POST"])
def job_kill(jid):
    if not JID_RE.match(jid):
        abort(404)
    flash(control.kill(jid), "ok")
    return redirect(request.referrer or url_for("jobs"))


@app.route("/runs/<qid>/kill", methods=["POST"])
def run_kill(qid):
    if not QID_RE.match(qid):
        abort(404)
    flash(control.kill_investigation(qid), "ok")
    return redirect(request.referrer or url_for("run_detail", qid=qid))


@app.route("/runs/<qid>/verify", methods=["POST"])
def run_verify(qid):
    if not QID_RE.match(qid):
        abort(404)
    try:
        flash(f"Kibana/ES says: {runview.verify(qid)['note']}", "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Verification failed: {e}", "err")
    return redirect(url_for("run_detail", qid=qid))


@app.route("/runs/<qid>/requeue", methods=["POST"])
def run_requeue(qid):
    if not QID_RE.match(qid):
        abort(404)
    state.requeue(qid)
    state.run_finish(qid, "pending")
    flash(f"{qid} reset to pending — press Run to investigate it.", "ok")
    return redirect(request.referrer or url_for("runs"))


@app.route("/queue/<qid>/<action>", methods=["POST"])
def queue_action(qid, action):
    if not QID_RE.match(qid):
        abort(404)
    if action == "requeue":
        state.requeue(qid)
        state.run_finish(qid, "pending")
        flash(f"Requeued {qid}", "ok")
    elif action == "skip":
        state.finish(qid, "skipped")
        flash(f"Skipped {qid}", "ok")
    elif action == "delete":
        state.delete_item(qid)
        flash(f"Deleted queue item {qid} (artifacts kept on disk)", "ok")
    else:
        abort(400)
    return redirect(request.referrer or url_for("queue"))


@app.route("/runner/toggle", methods=["POST"])
def toggle_runner():
    pause = request.form.get("action") == "pause"
    state.set_runner_paused(pause)
    flash("Runner paused — Pull & run and Run queue are blocked." if pause
          else "Runner resumed.", "ok")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/skills/<name>/toggle", methods=["POST"])
def skill_toggle(name):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        abort(404)
    flag = SKILLS_DIR / f"{name}.disabled"
    if request.form.get("enabled") == "1":
        flag.unlink(missing_ok=True)
        flash(f"Skill {name} enabled.", "ok")
    else:
        flag.touch()
        flash(f"Skill {name} disabled (marker only — flow does not read it yet).", "ok")
    return redirect(url_for("skills"))


@app.route("/models", methods=["POST"])
def models_save():
    cfg = cfg_models()
    form = request.form
    try:
        roles = cfg.get("roles") or {}
        for name in list(roles):
            r = roles[name]
            r["primary"] = form.get(f"{name}__primary", r.get("primary"))
            fb = form.get(f"{name}__fallback", "").strip()
            if fb:
                r["fallback"] = fb
            else:
                r.pop("fallback", None)
            r["reasoning"] = form.get(f"{name}__reasoning", r.get("reasoning", "none"))
            r["max_tokens"] = int(form.get(f"{name}__max_tokens", r.get("max_tokens", 4000)))
            r["temperature"] = float(form.get(f"{name}__temperature", r.get("temperature", 0.1)))
        cfg["roles"] = roles
        cfg["escalation_model"] = (roles.get("verdict_escalated") or {}).get("primary", cfg.get("escalation_model"))
        cfg["banned_models"] = [m.strip() for m in form.get("banned_models", "").splitlines() if m.strip()]
        cfg["escalate_severities"] = [s.strip() for s in form.get("escalate_severities", "").split(",") if s.strip()]
        er = cfg.get("escalation_rules") or {}
        er["on_ambiguous"] = bool(form.get("on_ambiguous"))
        er["retry_unverified_on_strong"] = bool(form.get("retry_unverified_on_strong"))
        er["routine_verdicts_escalate"] = [s.strip() for s in form.get("routine_verdicts_escalate", "").split(",") if s.strip()]
        er["routine_min_confidence"] = float(form.get("routine_min_confidence", 0.7))
        er["duplicate_reuse_hours"] = int(form.get("duplicate_reuse_hours", 24))
        cfg["escalation_rules"] = er
        cfg["budget_usd"] = {"per_5h": float(form.get("usd_5h", 9)), "per_day": float(form.get("usd_day", 20)),
                             "per_month": float(form.get("usd_month", 50))}
        for k in ("max_investigations_5h", "max_investigations_day", "max_batch_per_poll"):
            cfg[k] = int(form.get(k, cfg.get(k, 0)))
        tl = cfg.get("token_limits") or {}
        for k in ("max_evidence_items", "max_summary_chars", "max_prompt_chars"):
            tl[k] = int(form.get(k, tl.get(k, 0)))
        cfg["token_limits"] = tl
        save_models_cfg(cfg)
        flash("models.yaml saved (backup: config/models.yaml.bak).", "ok")
    except (ValueError, TypeError, yaml.YAMLError, OSError) as e:
        flash(f"Save failed: {e}", "err")
    return redirect(url_for("models"))


@app.route("/config", methods=["POST"])
def config_save():
    cfg = cfg_models()
    cfg["rule_optin"] = [r.strip() for r in request.form.get("rule_optin", "").splitlines() if r.strip()]
    try:
        save_models_cfg(cfg)
        flash("Rule opt-in saved.", "ok")
    except (OSError, yaml.YAMLError) as e:
        flash(f"Save failed: {e}", "err")
    return redirect(url_for("config"))


@app.route("/config/checkpoint", methods=["POST"])
def reset_checkpoint():
    state.set_checkpoint("now-1h")
    flash("Poll checkpoint reset to now-1h.", "ok")
    return redirect(url_for("config"))


@app.route("/config/seen", methods=["POST"])
def clear_seen():
    with state.conn() as c:
        n = c.execute("SELECT COUNT(*) FROM seen_alerts").fetchone()[0]
        c.execute("DELETE FROM seen_alerts")
    flash(f"Cleared {n} seen-alert ids — the next pull may re-enqueue old alerts.", "ok")
    return redirect(url_for("config"))


# ---------------------------------------------------------------------------
# JSON API
# ---------------------------------------------------------------------------

@app.route("/api/status")
def api_status():
    cfg = cfg_models()
    control.reap()
    return {"mode": "manual", "timer": False,
            "queue": {"pending": state.pending_count()},
            "runner_paused": state.runner_paused(),
            "hermes": runview.hermes_processes(),
            "jobs_active": state.job_list(active_only=True),
            "budget": state.budget_stats(int(cfg.get("max_investigations_5h", 40)),
                                         int(cfg.get("max_investigations_day", 120)))}


@app.route("/api/cost")
def api_cost():
    cfg = cfg_models()
    ok, why = state.cost_ok(cfg.get("budget_usd"))
    return {"cost": state.cost_stats(), "caps": cfg.get("budget_usd") or {},
            "usd_ok": ok, "usd_reason": why, "runs": state.run_list(25)}


@app.route("/api/runs")
def api_runs():
    rows = runview.list_runs(limit=int(request.args.get("limit", 100)),
                             status=request.args.get("status"), health=request.args.get("health"))
    for x in rows:
        x.pop("verdict_doc", None)
        x.pop("finding_doc_body", None)
    return {"runs": rows}


@app.route("/api/runs/<qid>")
def api_run(qid):
    if not QID_RE.match(qid):
        abort(404)
    return runview.collect(qid, with_artifacts=True)


@app.route("/api/runs/<qid>/verify", methods=["POST"])
def api_run_verify(qid):
    if not QID_RE.match(qid):
        abort(404)
    return runview.verify(qid)


@app.route("/api/jobs")
def api_jobs():
    control.reap()
    return {"jobs": state.job_list(limit=int(request.args.get("limit", 30)))}


@app.route("/api/jobs/<jid>")
def api_job(jid):
    if not JID_RE.match(jid):
        abort(404)
    j = state.job_get(jid)
    if not j:
        abort(404)
    j["log"] = control.job_log(jid, 40000)
    return j


@app.route("/api/queue")
def api_queue():
    return {"items": state.queue_list(status=request.args.get("status"), limit=200)}


@app.route("/api/queue/<qid>", methods=["DELETE"])
def api_queue_delete(qid):
    if not QID_RE.match(qid):
        abort(404)
    state.delete_item(qid)
    return {"ok": True}


@app.route("/health")
def health():
    return {"ok": True}


def main() -> None:
    port = int(os.environ.get("AI_SOC_WEB_PORT", "8080"))
    host = os.environ.get("AI_SOC_WEB_HOST", "0.0.0.0")
    app.run(host=host, port=port, threaded=True)


if __name__ == "__main__":
    main()
