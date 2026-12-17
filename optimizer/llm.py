"""LLM-agnostic provider layer with zero third-party SDK dependencies.

Built-in backends (all pure Python 3.11 stdlib):
- ``openai-compat``: OpenAI, OpenRouter, Together, Groq, DeepSeek, vLLM,
  LM Studio, LiteLLM proxy, Ollama ``/v1/chat/completions``, etc.
- ``anthropic``: Anthropic Messages API (``/v1/messages``).
- ``gemini``: Google Generative Language API (``generateContent``).
- ``ollama``: Native Ollama ``/api/chat`` endpoint for local models.
- ``command``: Any CLI wrapper executable (argv list, no shell; JSON stdin/stdout).
- ``callable``: Dynamic ``module.path:function_name`` Python adapter.
- ``deterministic``: Zero-API offline backend used for reproducible tests and
  domain-native autonomous optimization cycles.

Includes:
- Secret redaction so API keys/bearer tokens are never written to SIM or logs.
- Bounded retries with exponential backoff on transient HTTP errors.
- Resilient JSON parsing & malformed-quote repair (inspired by Appendix F.1.2
  of arXiv:2611.18856v2), recording repair notes when recovery fires.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?)([A-Za-z0-9._~+/=-]{16,})"),
)


def redact_secrets(text: str) -> str:
    """Strip likely API keys and bearer tokens from diagnostic text."""
    out = text or ""
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(r"\1<REDACTED>", out)
        elif pat.groups == 1:
            out = pat.sub(r"\1<REDACTED>", out)
        else:
            out = pat.sub("<REDACTED>", out)
    return out


class LLMRequestError(RuntimeError):
    """Raised when an LLM backend call fails after retries."""


@dataclass(frozen=True)
class LLMMessage:
    role: str  # "system" | "user" | "assistant"
    content: str


@dataclass
class LLMResponse:
    text: str
    model: str
    provider: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


def _parse_json_fences_removed(text: str) -> str:
    stripped = text.strip()
    fence_match = re.search(r"```(?:json)?\s*\n(.*?)```", stripped, re.DOTALL | re.IGNORECASE)
    if fence_match:
        return fence_match.group(1).strip()
    return stripped


def _extract_balanced_json(text: str) -> str | None:
    """Extract the first balanced ``{...}`` or ``[...]`` span respecting strings."""
    start = -1
    opener = ""
    closer = ""
    for idx, ch in enumerate(text):
        if ch in "{[":
            start = idx
            opener = ch
            closer = "}" if ch == "{" else "]"
            break
    if start < 0:
        return None
    depth = 0
    in_str = False
    escape = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return text[start:]


def _repair_common_json_issues(raw: str) -> tuple[str, list[str]]:
    """Apply conservative deterministic repairs before retrying json.loads."""
    notes: list[str] = []
    repaired = raw
    # 1. Remove trailing commas before closing } or ].
    no_trailing = re.sub(r",\s*([}\]])", r"\1", repaired)
    if no_trailing != repaired:
        repaired = no_trailing
        notes.append("removed-trailing-comma")
    # 2. Close unbalanced brackets/braces if output truncated at the tail.
    in_str = False
    escape = False
    stack: list[str] = []
    for ch in repaired:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "{[":
                stack.append("}" if ch == "{" else "]")
            elif ch in "}]" and stack and stack[-1] == ch:
                stack.pop()
    if in_str:
        repaired += '"'
        notes.append("closed-unterminated-string")
    if stack:
        repaired += "".join(reversed(stack))
        notes.append("closed-truncated-delimiters")
    return repaired, notes


def _escape_unescaped_inner_quotes(raw: str) -> tuple[str, bool]:
    """Repair unescaped quotes inside known string values (Appendix F.1.2 pattern).

    Only triggered after strict ``json.loads`` fails. Identifies a string value's
    real closing quote as the quote followed by whitespace and ``,``/``}``/``]``
    (or EOF), and escapes interior bare quotes.
    """
    out: list[str] = []
    i = 0
    n = len(raw)
    changed = False
    in_value_string = False
    saw_colon = False
    while i < n:
        ch = raw[i]
        if not in_value_string:
            out.append(ch)
            if ch == ":":
                saw_colon = True
            elif ch in ",{[}]":
                saw_colon = False
            elif ch == '"' and saw_colon:
                in_value_string = True
                saw_colon = False
            elif ch == '"' and not saw_colon:
                # Copy JSON object key verbatim.
                i += 1
                while i < n:
                    kc = raw[i]
                    out.append(kc)
                    if kc == "\\" and i + 1 < n:
                        i += 1
                        out.append(raw[i])
                    elif kc == '"':
                        break
                    i += 1
            i += 1
            continue

        # Inside a string value.
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(raw[i + 1])
            i += 2
            continue
        if ch == '"':
            j = i + 1
            while j < n and raw[j] in " \t\r\n":
                j += 1
            if j >= n or raw[j] in ",}]":
                out.append(ch)
                in_value_string = False
            else:
                out.append('\\"')
                changed = True
            i += 1
            continue
        if ch == "\n":
            out.append("\\n")
            changed = True
            i += 1
            continue
        if ch == "\r":
            out.append("\\r")
            changed = True
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), changed


def parse_json_response(text: str) -> tuple[Any, list[str]]:
    """Parse JSON from LLM output with bounded, recorded repair fallbacks."""
    notes: list[str] = []
    try:
        return json.loads(text), notes
    except json.JSONDecodeError:
        pass

    unfenced = _parse_json_fences_removed(text)
    if unfenced != text.strip():
        notes.append("stripped-markdown-fence")
        try:
            return json.loads(unfenced), notes
        except json.JSONDecodeError:
            pass

    extracted = _extract_balanced_json(unfenced)
    if extracted is not None and extracted != unfenced:
        notes.append("extracted-balanced-json")
        try:
            return json.loads(extracted), notes
        except json.JSONDecodeError:
            pass
    candidate = extracted if extracted is not None else unfenced

    repaired, repair_notes = _repair_common_json_issues(candidate)
    if repair_notes:
        notes.extend(repair_notes)
        try:
            return json.loads(repaired), notes
        except json.JSONDecodeError:
            pass

    quote_fixed, changed = _escape_unescaped_inner_quotes(candidate)
    if changed:
        notes.append("escaped-inner-quotes")
        quote_fixed, extra_notes = _repair_common_json_issues(quote_fixed)
        notes.extend(extra_notes)
        try:
            return json.loads(quote_fixed), notes
        except json.JSONDecodeError:
            pass

    raise ValueError(f"Could not parse JSON from model output (repairs tried: {notes})")


def _post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    *,
    timeout: float = 90.0,
    max_retries: int = 2,
    allow_network: bool = True,
) -> dict[str, Any]:
    """HTTP JSON POST via stdlib urllib with secret-safe errors and retry."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    is_local = host in ("127.0.0.1", "localhost", "::1")
    if not allow_network and not is_local:
        raise LLMRequestError(
            f"Outbound network disabled (allow_network=False); refusing request to {host!r}"
        )
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **headers}
    last_err: Exception | None = None
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:500]
            except Exception:
                pass
            last_err = LLMRequestError(
                f"HTTP {exc.code} from {host}: {redact_secrets(err_body)}"
            )
            if exc.code not in (429, 500, 502, 503, 504) or attempt >= max_retries:
                raise last_err from None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_err = LLMRequestError(
                f"Request failed for {host}: {redact_secrets(str(exc))}"
            )
            if attempt >= max_retries:
                raise last_err from None
        time.sleep(min(8.0, 0.5 * (2**attempt)))
    raise last_err or LLMRequestError("HTTP request failed")


class LLMBackend(ABC):
    """Provider-agnostic interface for policy, proposer, and selector roles."""

    provider: str
    model: str

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.model}"

    @abstractmethod
    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Execute a single completion request and return text + usage metadata."""


class OpenAICompatBackend(LLMBackend):
    """Works with OpenAI, OpenRouter, Together, Groq, DeepSeek, vLLM, LM Studio, LiteLLM."""

    provider = "openai-compat"

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        api_key: str = "",
        api_key_env: str = "OPENAI_API_KEY",
        extra_headers: dict[str, str] | None = None,
        timeout: float = 90.0,
        max_retries: int = 2,
        allow_network: bool = True,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key or os.environ.get(api_key_env, "")
        self._extra_headers = dict(extra_headers or {})
        self.timeout = timeout
        self.max_retries = max_retries
        self.allow_network = allow_network

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        t0 = time.monotonic()
        chat_msgs: list[dict[str, str]] = []
        if system:
            chat_msgs.append({"role": "system", "content": system})
        for m in messages:
            chat_msgs.append({"role": m.role, "content": m.content})
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": chat_msgs,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = dict(self._extra_headers)
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        data = _post_json(
            f"{self.base_url}/chat/completions",
            payload,
            headers,
            timeout=self.timeout,
            max_retries=self.max_retries,
            allow_network=self.allow_network,
        )
        choices = data.get("choices") or []
        if not choices:
            raise LLMRequestError("openai-compat response contained no choices")
        text = str((choices[0].get("message") or {}).get("content", ""))
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            model=str(data.get("model") or self.model),
            provider=self.provider,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class AnthropicBackend(LLMBackend):
    """Native Anthropic Messages API backend."""

    provider = "anthropic"

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "https://api.anthropic.com",
        api_key: str = "",
        api_key_env: str = "ANTHROPIC_API_KEY",
        api_version: str = "2023-06-01",
        timeout: float = 90.0,
        max_retries: int = 2,
        allow_network: bool = True,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key or os.environ.get(api_key_env, "")
        self.api_version = api_version
        self.timeout = timeout
        self.max_retries = max_retries
        self.allow_network = allow_network

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        if not self._api_key:
            raise LLMRequestError("ANTHROPIC_API_KEY (or configured api_key_env) is not set")
        t0 = time.monotonic()
        converted = [
            {"role": m.role if m.role in ("user", "assistant") else "user", "content": m.content}
            for m in messages
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": converted,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        if system:
            payload["system"] = system
        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": self.api_version,
        }
        data = _post_json(
            f"{self.base_url}/v1/messages",
            payload,
            headers,
            timeout=self.timeout,
            max_retries=self.max_retries,
            allow_network=self.allow_network,
        )
        blocks = data.get("content") or []
        text = "".join(
            str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text"
        )
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            model=str(data.get("model") or self.model),
            provider=self.provider,
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class GeminiBackend(LLMBackend):
    """Native Google Generative Language API backend."""

    provider = "gemini"

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        api_key: str = "",
        api_key_env: str = "GEMINI_API_KEY",
        timeout: float = 90.0,
        max_retries: int = 2,
        allow_network: bool = True,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._api_key = api_key or os.environ.get(api_key_env, "") or os.environ.get("GOOGLE_API_KEY", "")
        self.timeout = timeout
        self.max_retries = max_retries
        self.allow_network = allow_network

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        if not self._api_key:
            raise LLMRequestError("GEMINI_API_KEY / GOOGLE_API_KEY is not set")
        t0 = time.monotonic()
        contents = [
            {
                "role": "model" if m.role == "assistant" else "user",
                "parts": [{"text": m.content}],
            }
            for m in messages
        ]
        gen_cfg: dict[str, Any] = {
            "temperature": temperature,
            "maxOutputTokens": max_tokens,
        }
        if json_mode:
            gen_cfg["responseMimeType"] = "application/json"
        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": gen_cfg,
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        encoded_model = urllib.parse.quote(self.model, safe="")
        headers = {"x-goog-api-key": self._api_key}
        data = _post_json(
            f"{self.base_url}/models/{encoded_model}:generateContent",
            payload,
            headers,
            timeout=self.timeout,
            max_retries=self.max_retries,
            allow_network=self.allow_network,
        )
        candidates = data.get("candidates") or []
        if not candidates:
            raise LLMRequestError("gemini response contained no candidates")
        parts = (candidates[0].get("content") or {}).get("parts") or []
        text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        usage = data.get("usageMetadata") or {}
        return LLMResponse(
            text=text,
            model=self.model,
            provider=self.provider,
            input_tokens=int(usage.get("promptTokenCount", 0)),
            output_tokens=int(usage.get("candidatesTokenCount", 0)),
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class OllamaBackend(LLMBackend):
    """Native Ollama ``/api/chat`` backend for air-gapped/local model serving."""

    provider = "ollama"

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "http://127.0.0.1:11434",
        timeout: float = 120.0,
        max_retries: int = 1,
        allow_network: bool = False,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.allow_network = allow_network

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        t0 = time.monotonic()
        chat_msgs: list[dict[str, str]] = []
        if system:
            chat_msgs.append({"role": "system", "content": system})
        chat_msgs.extend({"role": m.role, "content": m.content} for m in messages)
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": chat_msgs,
            "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        if json_mode:
            payload["format"] = "json"
        data = _post_json(
            f"{self.base_url}/api/chat",
            payload,
            {},
            timeout=self.timeout,
            max_retries=self.max_retries,
            allow_network=self.allow_network,
        )
        text = str((data.get("message") or {}).get("content", ""))
        return LLMResponse(
            text=text,
            model=str(data.get("model") or self.model),
            provider=self.provider,
            input_tokens=int(data.get("prompt_eval_count", 0)),
            output_tokens=int(data.get("eval_count", 0)),
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class CommandBackend(LLMBackend):
    """Invoke any external CLI model wrapper via argv (no shell interpolation).

    Receives a JSON object on stdin:
    ``{"model", "system", "messages", "temperature", "max_tokens", "json_mode"}``.
    Reads stdout as plain response text, or JSON containing ``{"text": "..."}``
    and optional token counts.
    """

    provider = "command"

    def __init__(
        self,
        *,
        command: list[str],
        model: str = "cli",
        timeout: float = 120.0,
    ) -> None:
        if not command:
            raise ValueError("command backend requires a non-empty argv list")
        self.command = list(command)
        self.model = model
        self.timeout = timeout

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        t0 = time.monotonic()
        req = {
            "model": self.model,
            "system": system,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
            "json_mode": json_mode,
        }
        try:
            proc = subprocess.run(
                self.command,
                input=json.dumps(req),
                text=True,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LLMRequestError(f"command backend failed: {redact_secrets(str(exc))}") from None
        if proc.returncode != 0:
            raise LLMRequestError(
                f"command backend exited {proc.returncode}: {redact_secrets(proc.stderr[:400])}"
            )
        raw = proc.stdout.strip()
        in_tok = 0
        out_tok = 0
        text = raw
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and "text" in parsed:
                text = str(parsed["text"])
                in_tok = int(parsed.get("input_tokens", 0))
                out_tok = int(parsed.get("output_tokens", 0))
        except json.JSONDecodeError:
            pass
        return LLMResponse(
            text=text,
            model=self.model,
            provider=self.provider,
            input_tokens=in_tok,
            output_tokens=out_tok,
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class CallableBackend(LLMBackend):
    """Wrap any Python callable ``fn(messages, system=..., ...) -> str | LLMResponse``."""

    provider = "callable"

    def __init__(
        self,
        fn: Callable[..., str | LLMResponse],
        *,
        model: str = "custom",
    ) -> None:
        self._fn = fn
        self.model = model

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        t0 = time.monotonic()
        res = self._fn(
            messages,
            system=system,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=json_mode,
        )
        if isinstance(res, LLMResponse):
            return res
        return LLMResponse(
            text=str(res),
            model=self.model,
            provider=self.provider,
            latency_ms=(time.monotonic() - t0) * 1000.0,
        )


class DeterministicBackend(LLMBackend):
    """Offline zero-API sentinel backend invoking domain-native strategies."""

    provider = "deterministic"

    def __init__(self, *, model: str = "offline-rule-engine") -> None:
        self.model = model

    def generate(
        self,
        messages: list[LLMMessage],
        *,
        system: str = "",
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        return LLMResponse(
            text=json.dumps({"abstain": True, "reason": "deterministic-mode uses domain hooks"}),
            model=self.model,
            provider=self.provider,
        )


_BACKEND_NAMES = (
    "deterministic",
    "openai-compat",
    "anthropic",
    "gemini",
    "ollama",
    "command",
    "callable",
)


def list_backend_names() -> tuple[str, ...]:
    return _BACKEND_NAMES


def create_backend(spec: dict[str, Any] | str) -> LLMBackend:
    """Instantiate an ``LLMBackend`` from a dict config or ``provider:model`` string."""
    if isinstance(spec, str):
        if ":" in spec:
            provider, model = spec.split(":", 1)
        else:
            provider, model = spec, "default"
        cfg: dict[str, Any] = {"provider": provider.strip().lower(), "model": model.strip()}
    else:
        cfg = dict(spec)
    provider = str(cfg.get("provider", "deterministic")).strip().lower()
    model = str(cfg.get("model", "default")).strip()

    if provider == "deterministic":
        return DeterministicBackend(model=model if model != "default" else "offline-rule-engine")
    if provider == "openai-compat":
        return OpenAICompatBackend(
            model=model,
            base_url=str(cfg.get("base_url", "https://api.openai.com/v1")),
            api_key="",  # inline api_key config values are ignored (review P2-10); the key comes from api_key_env
            api_key_env=str(cfg.get("api_key_env", "OPENAI_API_KEY")),
            extra_headers=cfg.get("extra_headers"),
            timeout=float(cfg.get("timeout", 90.0)),
            max_retries=int(cfg.get("max_retries", 2)),
            allow_network=bool(cfg.get("allow_network", True)),
        )
    if provider == "anthropic":
        return AnthropicBackend(
            model=model,
            base_url=str(cfg.get("base_url", "https://api.anthropic.com")),
            api_key="",  # inline api_key config values are ignored (review P2-10); the key comes from api_key_env
            api_key_env=str(cfg.get("api_key_env", "ANTHROPIC_API_KEY")),
            api_version=str(cfg.get("api_version", "2023-06-01")),
            timeout=float(cfg.get("timeout", 90.0)),
            max_retries=int(cfg.get("max_retries", 2)),
            allow_network=bool(cfg.get("allow_network", True)),
        )
    if provider == "gemini":
        return GeminiBackend(
            model=model,
            base_url=str(cfg.get("base_url", "https://generativelanguage.googleapis.com/v1beta")),
            api_key="",  # inline api_key config values are ignored (review P2-10); the key comes from api_key_env
            api_key_env=str(cfg.get("api_key_env", "GEMINI_API_KEY")),
            timeout=float(cfg.get("timeout", 90.0)),
            max_retries=int(cfg.get("max_retries", 2)),
            allow_network=bool(cfg.get("allow_network", True)),
        )
    if provider == "ollama":
        return OllamaBackend(
            model=model,
            base_url=str(cfg.get("base_url", "http://127.0.0.1:11434")),
            timeout=float(cfg.get("timeout", 120.0)),
            max_retries=int(cfg.get("max_retries", 1)),
            allow_network=bool(cfg.get("allow_network", False)),
        )
    if provider == "command":
        cmd = cfg.get("command")
        if isinstance(cmd, str):
            cmd = [cmd]
        if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
            raise ValueError("command backend requires 'command' as a list of argv strings")
        return CommandBackend(
            command=cmd,
            model=model,
            timeout=float(cfg.get("timeout", 120.0)),
        )
    if provider == "callable":
        target = str(cfg.get("target", ""))
        if ":" not in target:
            raise ValueError("callable backend requires 'target' as 'module.path:function_name'")
        mod_name, fn_name = target.split(":", 1)
        mod = importlib.import_module(mod_name)
        fn = getattr(mod, fn_name)
        if not callable(fn):
            raise ValueError(f"{target!r} is not callable")
        return CallableBackend(fn, model=model)
    raise ValueError(f"Unknown LLM provider {provider!r}; valid providers: {_BACKEND_NAMES}")
