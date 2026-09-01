"""Central settings: loads .env (simple parser, no dependency) + YAML config files.

Everything reads from /opt/ai-soc by default; override with AI_SOC_HOME.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

HOME = Path(os.environ.get("AI_SOC_HOME", "/opt/ai-soc"))
CONFIG_DIR = HOME / "config"
DATA_DIR = Path(os.environ.get("AI_SOC_DATA", str(HOME / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)


def _load_env_file(path: Path) -> None:
    """Minimal .env loader; real env vars always win."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k, v = k.strip(), v.strip().strip('"').strip("'")
        os.environ.setdefault(k, v)


_load_env_file(HOME / ".env")


def env(key: str, default: str | None = None, required: bool = False) -> str:
    val = os.environ.get(key, default)
    if required and not val:
        raise SystemExit(f"[settings] missing required env var: {key}")
    return val or ""


def load_yaml(name: str) -> dict:
    p = CONFIG_DIR / name
    if not p.exists():
        raise SystemExit(f"[settings] missing config file: {p}")
    with p.open() as f:
        return yaml.safe_load(f) or {}


# --- Elastic ---------------------------------------------------------------
ES_URL = env("ES_URL", "https://localhost:9200")
KIBANA_URL = env("KIBANA_URL", "https://localhost:5601")
ES_READ_KEY = env("ES_READ_KEY")        # base64 "id:key" ES API key — read-only role
ES_WRITE_KEY = env("ES_WRITE_KEY")      # write-scoped key (cases, findings, status)
ES_CA_CERT = env("ES_CA_CERT", "")      # path to CA pem; empty + ES_INSECURE=1 to skip verify (lab only)
ES_INSECURE = env("ES_INSECURE", "0") == "1"
ALERTS_INDEX = env("ALERTS_INDEX", ".alerts-security.alerts-default")
FINDINGS_INDEX = env("FINDINGS_INDEX", "ai-soc-findings")

# --- OpenCTI ---------------------------------------------------------------
OPENCTI_URL = env("OPENCTI_URL", "")
OPENCTI_TOKEN = env("OPENCTI_TOKEN", "")

# --- OpenCode Go (direct API for escalation verdicts) ----------------------
OPENCODE_GO_API_KEY = env("OPENCODE_GO_API_KEY", "")
OPENCODE_GO_BASE = env("OPENCODE_GO_BASE", "https://opencode.ai/zen/go/v1")

# --- Safety switches -------------------------------------------------------
ALLOW_CLOSE = env("ALLOW_CLOSE", "0") == "1"   # never enable in v1


def models_cfg() -> dict:
    return load_yaml("models.yaml")


def indices_cfg() -> dict:
    return load_yaml("indices.yaml")


def benign_cfg() -> dict:
    return load_yaml("benign_patterns.yaml")
