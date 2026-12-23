"""OpenRouter OpenAI-compatible client with disk caching and retry/backoff.

Defaults to the free development model ``deepseek/deepseek-v4.1-flash-1214:free``.
Identical requests are cached as JSON under ``.llm_cache/`` keyed by the SHA-256 of
the canonical request payload. HTTP 429/503 responses and transport errors are retried
with exponential backoff.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx

DEFAULT_MODEL = "deepseek/deepseek-v4.1-flash-1214:free"
DEFAULT_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_CACHE_DIR = Path(".llm_cache")
RETRYABLE_STATUS_CODES = frozenset({429, 503})


class LLMClientError(RuntimeError):
    """Raised when an OpenRouter request fails or returns a malformed response."""


def _default_model_from_env() -> str:
    value = os.environ.get("DEFAULT_DEV_MODEL", "").strip()
    return value or DEFAULT_MODEL


def default_model() -> str:
    """Return ``DEFAULT_DEV_MODEL`` from the environment, falling back to the default."""
    return _default_model_from_env()


def _env_cache_enabled() -> bool:
    return os.environ.get("PRAMANA_ENABLE_CACHE", "true").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


class OpenRouterClient:
    """Minimal OpenRouter chat-completions client.

    Parameters are keyword-only. Inject a preconfigured ``httpx.Client`` (for example
    with ``httpx.MockTransport``) for tests or custom networking.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        default_model: str | None = None,
        cache_dir: str | Path | None = None,
        enable_cache: bool | None = None,
        timeout: float = 60.0,
        max_retries: int = 4,
        backoff_base_s: float = 0.5,
        backoff_max_s: float = 8.0,
        client: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.api_key = api_key if api_key is not None else os.environ.get("OPENROUTER_API_KEY", "")
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model or _default_model_from_env()
        self.cache_dir = Path(cache_dir) if cache_dir is not None else DEFAULT_CACHE_DIR
        self.enable_cache = _env_cache_enabled() if enable_cache is None else enable_cache
        self.max_retries = max_retries
        self.backoff_base_s = backoff_base_s
        self.backoff_max_s = backoff_max_s
        self._sleep = sleep
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout)

    def __enter__(self) -> OpenRouterClient:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP client if this instance created it."""
        if self._owns_client:
            self._client.close()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "X-Title": "Pramana-Break"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    @staticmethod
    def _build_payload(
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str,
        temperature: float | None,
        max_tokens: int | None,
        seed: int | None,
        response_format: Mapping[str, Any] | None,
        extra_body: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": model,
            "messages": [dict(message) for message in messages],
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if seed is not None:
            payload["seed"] = seed
        if response_format is not None:
            payload["response_format"] = dict(response_format)
        if extra_body is not None:
            for key, value in extra_body.items():
                payload.setdefault(key, value)
        return payload

    def _cache_path(self, payload: Mapping[str, Any]) -> Path:
        canonical = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return self.cache_dir / f"{hashlib.sha256(canonical).hexdigest()}.json"

    def _read_cache(self, path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            cached = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return cached if isinstance(cached, dict) else None

    def _write_cache(self, path: Path, response: Mapping[str, Any]) -> None:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(response, ensure_ascii=False, sort_keys=True), encoding="utf-8"
            )
        except OSError:
            # Caching is best-effort and must never fail a successful completion.
            return

    def _backoff_delay(self, attempt: int, retry_after: str | None) -> float:
        delay = min(self.backoff_base_s * (2**attempt), self.backoff_max_s)
        if retry_after:
            try:
                delay = min(max(float(retry_after), 0.0), self.backoff_max_s)
            except ValueError:
                pass
        return delay

    def _request_with_retries(self, payload: Mapping[str, Any]) -> httpx.Response:
        url = f"{self.base_url}/chat/completions"
        last_error: str = "unknown error"
        for attempt in range(self.max_retries + 1):
            try:
                response = self._client.post(url, json=payload, headers=self._headers())
            except httpx.TransportError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt >= self.max_retries:
                    break
                self._sleep(self._backoff_delay(attempt, None))
                continue

            if response.status_code in RETRYABLE_STATUS_CODES:
                last_error = f"HTTP {response.status_code}: {response.text[:300]}"
                if attempt >= self.max_retries:
                    break
                self._sleep(
                    self._backoff_delay(attempt, response.headers.get("Retry-After"))
                )
                continue

            if response.status_code >= 400:
                raise LLMClientError(
                    f"OpenRouter request failed with HTTP {response.status_code}: "
                    f"{response.text[:500]}"
                )
            return response

        raise LLMClientError(
            f"OpenRouter request failed after {self.max_retries + 1} attempts: {last_error}"
        )

    def chat_completion(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        temperature: float | None = 0.0,
        max_tokens: int | None = None,
        seed: int | None = None,
        response_format: Mapping[str, Any] | None = None,
        extra_body: Mapping[str, Any] | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Request a chat completion and return the raw JSON response dict.

        Cache hits return without requiring an API key or network access.
        """
        if not messages:
            raise ValueError("messages must contain at least one message")
        payload = self._build_payload(
            messages,
            model=model or self.default_model,
            temperature=temperature,
            max_tokens=max_tokens,
            seed=seed,
            response_format=response_format,
            extra_body=extra_body,
        )
        cache_path = (
            self._cache_path(payload) if (self.enable_cache and use_cache) else None
        )
        if cache_path is not None:
            cached = self._read_cache(cache_path)
            if cached is not None:
                return cached
        if not self.api_key:
            raise LLMClientError(
                "OPENROUTER_API_KEY is not set; cannot make a live OpenRouter request"
            )

        response = self._request_with_retries(payload)
        try:
            data = response.json()
        except ValueError as exc:
            raise LLMClientError("OpenRouter returned non-JSON response") from exc
        if not isinstance(data, dict):
            raise LLMClientError("OpenRouter returned an unexpected response shape")
        if cache_path is not None:
            self._write_cache(cache_path, data)
        return data

    def complete(
        self,
        prompt: str,
        *,
        system: str | None = None,
        **kwargs: Any,
    ) -> str:
        """Convenience wrapper returning ``choices[0].message.content`` as text."""
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        data = self.chat_completion(messages, **kwargs)
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMClientError(
                "Malformed OpenRouter response: missing choices[0].message.content"
            ) from exc
        if not isinstance(content, str):
            raise LLMClientError("Malformed OpenRouter response: content is not text")
        return content
