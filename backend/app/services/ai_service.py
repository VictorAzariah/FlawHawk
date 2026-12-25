"""
Optional AI Service supporting three independently configurable providers + Master Disable switch:
1. OpenRouter (OS-vaulted API key + explicit external transmission disclosure)
2. Ollama (local/custom endpoint + model discovery)
3. Built-in lightweight Qwen 3.5 2B profile (`qwen3.5:2b` ~1.3 GB Q4_K_M via local runtime)

AI never overrides deterministic severity rules, expands scope, or executes shell commands.
"""

from __future__ import annotations

import os
import shutil
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.core.database import Database
from app.core.security import SecretVault, redact_secrets
from app.models.schemas import AIAnalyzeRequest, AIConfigUpdate

_EXPLICIT_OLLAMA_URL = os.environ.get("FLAWHAWK_OLLAMA_URL", os.environ.get("CYBERRECONIX_OLLAMA_URL", "")).strip()
_ENV_OLLAMA_URL = _EXPLICIT_OLLAMA_URL or "http://127.0.0.1:11434"

OPENROUTER_DATA_DISCLOSURE = (
    "Enabling OpenRouter transmits sanitized finding/scan context to external OpenRouter API servers "
    "(https://openrouter.ai). API keys, raw credentials, and confidential targets are never transmitted "
    "without explicit acknowledgement. Choose Ollama or built-in qwen3.5:2b for 100% local inference."
)

_LOCAL_AI_HOSTS = {"127.0.0.1", "localhost", "::1", "host.docker.internal", "ollama"}


def is_local_ai_endpoint(url: str) -> bool:
    host = (urlparse((url or "").strip()).hostname or "").lower()
    return host in _LOCAL_AI_HOSTS or host.startswith("127.")


TASK_GUIDANCE: Dict[str, str] = {
    "analyze_http": "Analyze the HTTP request/response excerpt, security headers, cookies, auth flow, and highlight potential defensive weaknesses (without exploit payloads).",
    "analyze_js": "Analyze the JavaScript/TypeScript snippet or discovered endpoints/parameters, flag potential logic flaws, exposed internal routes, or sensitive storage risks.",
    "suggest_next_steps": "Recommend prioritized, safe, non-destructive verification steps for the engineer based on the observed services, endpoints, or findings.",
    "false_positive_check": "Evaluate whether the evidence genuinely proves a security issue or indicates a likely false positive / distro backport caveat, stating what manual check confirms it.",
    "owasp_cwe_map": "Map the described findings precisely to CWE IDs and OWASP Top 10 / API Top 10 categories with technical rationale.",
    "dedup_review": "Identify overlapping or duplicate findings across scanners and explain how to consolidate them cleanly without losing evidence.",
    "remediation_plan": "Provide prioritized, actionable hardening steps and configuration examples for engineering remediation.",
}

BUILTIN_QWEN_METADATA = {
    "model_id": "qwen3.5:2b",
    "quantization": "Q4_K_M",
    "estimated_ram_gb": 2.9,
    "gguf_sources": [
        "unsloth/Qwen3.5-2B-GGUF",
        "bartowski/Qwen_Qwen3.5-2B-GGUF",
    ],
    "note": "Lightweight 2B quantized model (~2.7 GB on disk, ~2.9 GB RSS) suited for 16 GB RAM hosts or GPU-backed Ollama runtimes.",
}


class AIService:
    """Read-only AI analyst & FlawHawk chatbot assistant."""

    def __init__(self, db: Database, vault: SecretVault) -> None:
        self.db = db
        self.vault = vault

    def get_config_public(self) -> Dict[str, Any]:
        cfg = self.db.get_setting("ai_config", {}) or {}
        has_key = self.vault.has_secret("openrouter_api_key")
        local_only = bool(cfg.get("local_ai_only", True))
        master_disabled = bool(cfg.get("master_ai_disabled", False))
        eff_provider = "none" if master_disabled else cfg.get("provider", "none")
        if local_only and eff_provider == "openrouter":
            privacy_mode = "local_only_blocked_cloud"
        elif master_disabled or eff_provider == "none":
            privacy_mode = "disabled"
        elif local_only:
            privacy_mode = "local_only"
        else:
            privacy_mode = "external_openrouter" if eff_provider == "openrouter" else "local_and_external_enabled"

        return {
            "master_ai_disabled": master_disabled,
            "local_ai_only": local_only,
            "privacy_mode": privacy_mode,
            "provider": eff_provider,
            "ollama_binary_detected": bool(shutil.which("ollama")),
            "openrouter_has_key": has_key,
            "openrouter_key_masked": self.vault.mask_secret("openrouter_api_key") if has_key else None,
            "openrouter_model": cfg.get("openrouter_model", "openai/gpt-4o-mini"),
            "openrouter_custom_model": cfg.get("openrouter_custom_model", ""),
            "openrouter_disclosure_accepted": bool(cfg.get("openrouter_disclosure_accepted", False)),
            "openrouter_disclosure_text": OPENROUTER_DATA_DISCLOSURE,
            "ollama_url": cfg.get("ollama_url", _ENV_OLLAMA_URL),
            "ollama_model": cfg.get("ollama_model", "llama3.1"),
            "builtin_qwen_model": cfg.get("builtin_qwen_model", "qwen3.5:2b"),
            "builtin_qwen_endpoint": cfg.get("builtin_qwen_endpoint", _ENV_OLLAMA_URL),
            "builtin_qwen_meta": BUILTIN_QWEN_METADATA,
        }

    def update_config(self, req: AIConfigUpdate) -> Dict[str, Any]:
        if req.openrouter_api_key is not None and req.openrouter_api_key.strip():
            self.vault.set_secret("openrouter_api_key", req.openrouter_api_key.strip())
        self.db.set_setting(
            "ai_config",
            {
                "master_ai_disabled": req.master_ai_disabled,
                "local_ai_only": req.local_ai_only,
                "provider": "none" if req.master_ai_disabled else req.provider,
                "openrouter_model": req.openrouter_model,
                "openrouter_custom_model": req.openrouter_custom_model,
                "openrouter_disclosure_accepted": req.openrouter_disclosure_accepted,
                "ollama_url": req.ollama_url.rstrip("/"),
                "ollama_model": req.ollama_model,
                "builtin_qwen_model": req.builtin_qwen_model,
                "builtin_qwen_endpoint": req.builtin_qwen_endpoint.rstrip("/"),
            },
        )
        return self.get_config_public()

    def clear_credentials(self) -> Dict[str, Any]:
        self.vault.delete_secret("openrouter_api_key")
        cfg = self.db.get_setting("ai_config", {}) or {}
        if cfg.get("provider") == "openrouter":
            cfg["provider"] = "none"
            self.db.set_setting("ai_config", cfg)
        return self.get_config_public()

    def _ollama_candidate_urls(self, preferred: Optional[str]) -> List[str]:
        pref_clean = (preferred or "").strip().rstrip("/")
        # Prefer explicit custom endpoints, then Docker/dedicated FlawHawk Ollama (11435) over host 11434
        is_generic = pref_clean in ("", "http://127.0.0.1:11434", "http://localhost:11434")
        raw = [
            "" if is_generic else pref_clean,
            _EXPLICIT_OLLAMA_URL,
            "http://ollama:11434",
            "http://127.0.0.1:11435",
            "http://host.docker.internal:11434",
            pref_clean,
            "http://127.0.0.1:11434",
        ]
        out: List[str] = []
        for u in raw:
            clean = u.strip().rstrip("/")
            if clean and clean not in out:
                out.append(clean)
        return out

    async def test_ollama(self, ollama_url: Optional[str] = None) -> Dict[str, Any]:
        cfg = self.get_config_public()
        base = (ollama_url or cfg["ollama_url"]).rstrip("/")
        if cfg["local_ai_only"] and not is_local_ai_endpoint(base):
            return {"connected": False, "url": base, "models": [], "qwen_2b_ready": False, "error": "Local AI Only mode blocks non-local endpoints."}
        is_default_url = not ollama_url or base in ("http://127.0.0.1:11434", "http://ollama:11434", _ENV_OLLAMA_URL.rstrip("/"))
        cands = self._ollama_candidate_urls(base) if is_default_url else [base]
        last_err = ""
        for cand in cands:
            if cfg["local_ai_only"] and not is_local_ai_endpoint(cand):
                continue
            try:
                async with httpx.AsyncClient(timeout=8.0) as client:
                    resp = await client.get(f"{cand}/api/tags")
                    resp.raise_for_status()
                    models = [m.get("name") for m in (resp.json().get("models") or []) if m.get("name")]
                    qwen_ready = any("qwen3.5:2b" in m for m in models)
                    return {"connected": True, "url": cand, "models": models, "qwen_2b_ready": qwen_ready, "error": None}
            except Exception as exc:
                last_err = redact_secrets(str(exc))
        return {"connected": False, "url": base, "models": [], "qwen_2b_ready": False, "error": last_err}

    async def get_privacy_status(self) -> Dict[str, Any]:
        cfg = self.get_config_public()
        probe_arg = None if cfg["ollama_url"] in ("", _ENV_OLLAMA_URL, "http://127.0.0.1:11434") else cfg["ollama_url"]
        ollama_probe = await self.test_ollama(probe_arg)
        return {
            "local_ai_only": cfg["local_ai_only"],
            "master_ai_disabled": cfg["master_ai_disabled"],
            "privacy_mode": cfg["privacy_mode"],
            "provider": cfg["provider"],
            "ollama_binary_detected": cfg["ollama_binary_detected"],
            "ollama_running": ollama_probe["connected"],
            "ollama_url": ollama_probe.get("url") or cfg["ollama_url"],
            "ollama_models": ollama_probe["models"],
            "cloud_ai_blocked": bool(cfg["local_ai_only"] or cfg["master_ai_disabled"]),
        }

    def _active_vault_secrets(self) -> List[str]:
        out: List[str] = []
        for k in ("openrouter_api_key", "wpscan_api_key", "burp_rest_api_key"):
            val = self.vault.get_secret(k)
            if val:
                out.append(val)
        return out

    async def pull_builtin_qwen(self, endpoint: Optional[str] = None, model_name: Optional[str] = None) -> Dict[str, Any]:
        cfg = self.get_config_public()
        model_id = (model_name or cfg["builtin_qwen_model"] or "qwen3.5:2b").strip()
        cands = [(endpoint or cfg["builtin_qwen_endpoint"]).rstrip("/")]
        if not endpoint:
            cands = self._ollama_candidate_urls(cands[0])
        last_err = ""
        for base in cands:
            if cfg["local_ai_only"] and not is_local_ai_endpoint(base):
                continue
            try:
                async with httpx.AsyncClient(timeout=600.0) as client:
                    # Verify endpoint reachable before issuing pull
                    tag_r = await client.get(f"{base}/api/tags", timeout=4.0)
                    tag_r.raise_for_status()
                    resp = await client.post(f"{base}/api/pull", json={"name": model_id, "stream": False})
                    resp.raise_for_status()
                    return {"pulled": True, "model": model_id, "endpoint": base, "detail": resp.json()}
            except Exception as exc:
                last_err = redact_secrets(str(exc))
        return {"pulled": False, "model": model_id, "error": last_err or "No reachable local Ollama endpoint found."}

    async def test_openrouter(self) -> Dict[str, Any]:
        cfg = self.get_config_public()
        if cfg["local_ai_only"]:
            return {"connected": False, "error": "Local AI Only Privacy Mode is active; external OpenRouter requests are blocked."}
        key = self.vault.get_secret("openrouter_api_key")
        if not key:
            return {"connected": False, "error": "No OpenRouter API key stored in OS credential vault."}
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    "https://openrouter.ai/api/v1/auth/key",
                    headers={"Authorization": f"Bearer {key}"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data") or {}
                    return {
                        "connected": True,
                        "usage": data.get("usage"),
                        "limit": data.get("limit"),
                        "label": data.get("label"),
                        "error": None,
                    }
                return {"connected": False, "error": f"OpenRouter returned HTTP {resp.status_code}"}
        except Exception as exc:
            return {"connected": False, "error": redact_secrets(str(exc), [key])}

    def sanitize_text(self, text: str) -> str:
        return redact_secrets(text or "", self._active_vault_secrets())

    async def analyze(
        self,
        req: AIAnalyzeRequest,
        context_text: str,
        history: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        cfg = self.get_config_public()
        if cfg["master_ai_disabled"] or cfg["provider"] == "none":
            raise ValueError("AI features are currently disabled. FlawHawk operates deterministically without AI.")

        provider = cfg["provider"]
        if cfg["local_ai_only"] and provider == "openrouter":
            raise ValueError("Local AI Only Privacy Mode is enabled. External cloud AI (OpenRouter) is blocked.")

        guidance = TASK_GUIDANCE.get(req.task_type, "")
        system_prompt = (
            "You are the FlawHawk defensive security analyst assistant. "
            "Explain findings, map to CWE and OWASP Top 10, summarize outputs, and provide defensive remediation. "
            "Never suggest exploitation payloads, credential attacks, or scope bypasses, and never override evidence-based severity. "
            + guidance
        ).strip()
        active_secrets = self._active_vault_secrets()
        safe_context = redact_secrets(context_text[:8000], active_secrets)
        user_prompt = f"Task: {req.task_type}\n"
        if req.question:
            user_prompt += f"User Question: {redact_secrets(req.question, active_secrets)}\n"
        user_prompt += f"\nSanitized Assessment Data:\n{safe_context}"

        messages_payload: List[Dict[str, str]] = [{"role": "system", "content": system_prompt}]
        if history:
            remaining_chars = 1200
            recent_turns: List[Dict[str, str]] = []
            for item in reversed(history[-4:]):
                role = str(item.get("role") or "")
                if role not in ("user", "assistant"):
                    continue
                content = redact_secrets(str(item.get("content") or "").strip(), active_secrets)
                if not content or remaining_chars <= 0:
                    continue
                snippet = content[: min(400, remaining_chars)]
                remaining_chars -= len(snippet)
                recent_turns.append({"role": role, "content": snippet})
            messages_payload.extend(reversed(recent_turns))
        messages_payload.append({"role": "user", "content": user_prompt})

        if provider in ("ollama", "builtin_qwen"):
            pref_url = (cfg["builtin_qwen_endpoint"] if provider == "builtin_qwen" else cfg["ollama_url"]).rstrip("/")
            if cfg["local_ai_only"] and not is_local_ai_endpoint(pref_url):
                raise ValueError(f"Local AI Only mode blocks non-local endpoint: {pref_url}")
            # Resolve live local endpoint if default 127.0.0.1/ollama was set
            probe = await self.test_ollama(None if pref_url in ("http://127.0.0.1:11434", "http://ollama:11434", "") else pref_url)
            base_url = probe["url"] if probe["connected"] else pref_url
            model_id = cfg["builtin_qwen_model"] if provider == "builtin_qwen" else cfg["ollama_model"]
            num_predict = 256 if req.task_type == "chat" else 512
            payload: Dict[str, Any] = {
                "model": model_id,
                "stream": False,
                "options": {
                    "num_ctx": 2048,
                    "num_predict": num_predict,
                },
                "messages": messages_payload,
            }
            if "qwen3" in model_id.lower():
                payload["think"] = False
            try:
                async with httpx.AsyncClient(timeout=240.0) as client:
                    resp = await client.post(f"{base_url}/api/chat", json=payload)
                    resp.raise_for_status()
                    message_obj = resp.json().get("message") or {}
                    msg = (message_obj.get("content") or "").strip() or (message_obj.get("thinking") or "").strip()
                    if not msg:
                        raise RuntimeError(f"Model '{model_id}' returned an empty response.")
                    return {"provider": provider, "model": model_id, "privacy_mode": "local_only", "response": msg}
            except httpx.ReadTimeout as exc:
                raise RuntimeError(
                    f"Local AI ({provider} / {model_id}) timed out after 240s generating a response on {base_url}. "
                    "On CPU-only or RAM-constrained hosts, model loading and generation can be slow (check host RAM/swap, close heavy apps, or switch to a smaller model)."
                ) from exc
            except Exception as exc:
                detail = redact_secrets(str(exc)) or type(exc).__name__
                raise RuntimeError(f"Local AI ({provider}) connection failed: {type(exc).__name__}: {detail}") from exc

        if provider == "openrouter":
            if not cfg["openrouter_disclosure_accepted"] and not req.confirm_external_transmission:
                raise ValueError(
                    "OpenRouter external data transmission disclosure has not been acknowledged. "
                    "Confirm external transmission before sending target context."
                )
            key = self.vault.get_secret("openrouter_api_key")
            if not key:
                raise ValueError("OpenRouter API key is missing.")
            model = cfg["openrouter_custom_model"].strip() or cfg["openrouter_model"]
            try:
                async with httpx.AsyncClient(timeout=45.0) as client:
                    resp = await client.post(
                        "https://openrouter.ai/api/v1/chat/completions",
                        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                        json={
                            "model": model,
                            "messages": messages_payload,
                        },
                    )
                    resp.raise_for_status()
                    choices = resp.json().get("choices") or []
                    content = choices[0]["message"]["content"] if choices else ""
                    usage = resp.json().get("usage") or {}
                    return {"provider": "openrouter", "model": model, "response": content, "usage": usage}
            except Exception as exc:
                raise RuntimeError(f"OpenRouter request failed: {redact_secrets(str(exc), [key])}") from exc

        raise ValueError(f"Unsupported AI provider: {provider}")
