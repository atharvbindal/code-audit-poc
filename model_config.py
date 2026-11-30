"""OpenAI-compatible model settings shared by the CLI and the web UI.

Settings live in openai_config.txt in the project folder (git-ignored):

    BASE_URL=https://api.openai.com/v1
    MODEL=model-name
    API_KEY=sk-...

Any provider that implements the OpenAI chat-completions API with tool calling
works: OpenAI, OpenRouter, Groq, Together, Mistral, DeepSeek, or a local
server such as Ollama or LM Studio (local servers may omit the key).
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlparse

CONFIG_FILE_NAME = "openai_config.txt"
CONFIG_PATH = Path(__file__).resolve().parent / CONFIG_FILE_NAME
DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = ""  # no default: the user must name a model
PLACEHOLDER_KEYS = {"your-burner-key-here", "your-api-key", "sk-..."}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
NO_KEY_PLACEHOLDER = "not-needed"


def read_model_config(path: Path | None = None) -> dict[str, str]:
    """Return saved settings with defaults filled in; never raises for a missing file."""

    cfg = {"api_key": "", "base_url": DEFAULT_BASE_URL, "model": DEFAULT_MODEL}
    path = path or CONFIG_PATH
    if not path.is_file():
        return cfg
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in ("api_key", "key"):
            cfg["api_key"] = "" if value in PLACEHOLDER_KEYS else value
        elif key in ("base_url", "url"):
            cfg["base_url"] = value or DEFAULT_BASE_URL
        elif key in ("model", "model_name"):
            cfg["model"] = value or DEFAULT_MODEL
    return cfg


def is_local_url(base_url: str) -> bool:
    return (urlparse(base_url).hostname or "").lower() in LOCAL_HOSTS


def settings_problem(base_url: str, model: str, api_key: str = "", *, require_key: bool = True) -> str | None:
    """Explain why settings cannot be used, or return None."""

    if any(ch in (base_url + model + api_key) for ch in "\r\n\x00"):
        return "Settings cannot contain line breaks."
    parsed = urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "Base URL must look like https://host/v1."
    if parsed.scheme == "http" and not is_local_url(base_url):
        return "Use https for remote providers; plain http is only allowed for local servers."
    if not model.strip():
        return "Enter a model name."
    if require_key and not api_key and not is_local_url(base_url):
        return "Enter an API key (only local servers such as Ollama can run without one)."
    return None


def load_model_config(path: Path | None = None) -> dict[str, str]:
    """Return usable settings or raise ValueError with a fix-it message."""

    cfg = read_model_config(path)
    problem = settings_problem(cfg["base_url"], cfg["model"], cfg["api_key"])
    if problem:
        raise ValueError(
            f"Model is not configured: {problem} Set it in the web UI (Settings) "
            f"or in {CONFIG_FILE_NAME} (BASE_URL=..., MODEL=..., API_KEY=...)."
        )
    return cfg


def save_model_config(base_url: str, model: str, api_key: str | None, path: Path | None = None) -> dict[str, str]:
    """Validate and save settings. api_key=None keeps the saved key; "" removes it."""

    path = path or CONFIG_PATH
    current = read_model_config(path)
    base_url = base_url.strip().rstrip("/")
    model = model.strip()
    key = current["api_key"] if api_key is None else api_key.strip()
    problem = settings_problem(base_url, model, key)
    if problem:
        raise ValueError(problem)
    text = (
        "# OpenAI-compatible model settings. Written by the web UI; you can edit it by hand.\n"
        "# Keep this file private: it contains your API key.\n"
        f"BASE_URL={base_url}\n"
        f"MODEL={model}\n"
        f"API_KEY={key}\n"
    )
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)
    return read_model_config(path)


def key_hint(api_key: str) -> str:
    """Show only the last four characters of a key."""

    return "" if not api_key else ("..." + api_key[-4:] if len(api_key) > 8 else "(saved)")


def client_api_key(cfg: dict[str, str]) -> str:
    """The OpenAI client requires a value even for servers that ignore it."""

    return cfg.get("api_key") or NO_KEY_PLACEHOLDER
