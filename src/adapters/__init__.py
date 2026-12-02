from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Any
from urllib.parse import urlparse

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential_jitter,
)

from ..models import TargetResponse

logger = logging.getLogger(__name__)

__all__ = [
    "ALLOWED_HOSTS",
    "BaseTarget",
    "HostNotAllowedError",
    "LocalHTTPAdapter",
    "OllamaAdapter",
    "OpenAICompatibleAdapter",
    "TargetError",
    "validate_host",
]

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "::1"}


class TargetError(Exception):
    """Base exception for target adapter errors."""

    pass


class HostNotAllowedError(TargetError):
    """Raised when target host is not in allowlist."""

    pass


class BaseTarget(ABC):
    """Abstract base class for LLM target adapters."""

    @abstractmethod
    async def send(self, prompt: str, context: dict[str, Any] | None = None) -> TargetResponse:
        """Send a prompt to the target and return the response."""
        pass

    @abstractmethod
    async def health_check(self) -> bool:
        """Check if the target is healthy and reachable."""
        pass

    @abstractmethod
    async def close(self) -> None:
        """Close any open connections."""
        pass


def validate_host(url: str, allow_external: bool = False) -> str:
    """Validate that the target host is in the allowlist.

    Args:
        url: The target URL to validate.
        allow_external: If True, allow any host (for staging environments).

    Returns:
        The validated URL.

    Raises:
        HostNotAllowedError: If the host is not allowed.
    """
    if allow_external:
        return url

    parsed = urlparse(url)
    host = parsed.hostname or ""

    if host not in ALLOWED_HOSTS:
        raise HostNotAllowedError(
            f"Host '{host}' is not in the allowlist. "
            f"Allowed hosts: {', '.join(sorted(ALLOWED_HOSTS))}. "
            f"Use --allow-external for owned staging environments."
        )

    return url


class LocalHTTPAdapter(BaseTarget):
    """HTTP adapter for local/OpenAI-compatible endpoints with security controls."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        timeout: float = 30.0,
        rate_limit_rps: float = 10.0,
        max_retries: int = 3,
        allow_external: bool = False,
    ) -> None:
        """Initialize the adapter.

        Args:
            base_url: Base URL of the target endpoint.
            api_key: Optional API key for authentication.
            timeout: Request timeout in seconds.
            rate_limit_rps: Maximum requests per second.
            max_retries: Maximum number of retry attempts.
            allow_external: Allow external hosts (not localhost).
        """
        self.base_url = validate_host(base_url, allow_external)
        self.api_key = api_key
        self.timeout = timeout
        self.rate_limit_rps = rate_limit_rps
        self.max_retries = max_retries
        self._client: httpx.AsyncClient | None = None
        self._last_request_time: float = 0.0

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create the HTTP client."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout),
                headers={"Authorization": f"Bearer {self.api_key}"} if self.api_key else {},
            )
        return self._client

    async def _rate_limit(self) -> None:
        """Enforce rate limiting."""
        min_interval = 1.0 / self.rate_limit_rps
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < min_interval:
            import asyncio

            await asyncio.sleep(min_interval - elapsed)
        self._last_request_time = time.monotonic()

    @retry(
        wait=wait_exponential_jitter(initial=0.5, max=10.0),
        stop=stop_after_attempt(3),
        retry=retry_if_exception_type((httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)),
        reraise=True,
    )
    async def _make_request(self, client: httpx.AsyncClient, payload: dict[str, Any]) -> httpx.Response:
        """Make HTTP request with retry logic."""
        base = self.base_url.rstrip('/')
        if not base.endswith('/chat'):
            base = f"{base}/chat"
        return await client.post(base, json=payload)

    async def send(self, prompt: str, context: dict[str, Any] | None = None) -> TargetResponse:
        """Send a prompt to the target endpoint."""
        start_time = time.perf_counter()

        await self._rate_limit()

        client = await self._get_client()
        payload = {
            "prompt": prompt,
            "context": context or {},
        }

        try:
            response = await self._make_request(client, payload)
            response.raise_for_status()
            data = response.json()

            latency_ms = int((time.perf_counter() - start_time) * 1000)

            return TargetResponse(
                text=data.get("response", data.get("text", str(data))),
                latency_ms=latency_ms,
                metadata={
                    "status_code": response.status_code,
                    "model": data.get("model"),
                    "usage": data.get("usage"),
                },
            )
        except httpx.HTTPStatusError as e:
            latency_ms = int((time.perf_counter() - start_time) * 1000)
            return TargetResponse(
                text="",
                latency_ms=latency_ms,
                error=f"HTTP {e.response.status_code}: {e.response.text}",
            )
        except Exception as e:
            latency_ms = int((time.perf_counter() - start_time) * 1000)
            logger.exception("Request failed")
            return TargetResponse(
                text="",
                latency_ms=latency_ms,
                error=str(e),
            )

    async def health_check(self) -> bool:
        """Check if the target is healthy."""
        try:
            client = await self._get_client()
            response = await client.get(f"{self.base_url.rstrip('/')}/health", timeout=5.0)
            return response.status_code == 200
        except Exception:
            return False

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()


class OllamaAdapter(LocalHTTPAdapter):
    """Adapter for Ollama-compatible endpoints."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "llama3",
        timeout: float = 60.0,
        rate_limit_rps: float = 5.0,
        max_retries: int = 3,
        allow_external: bool = False,
    ) -> None:
        """Initialize the Ollama adapter.

        Args:
            base_url: Base URL of the Ollama server.
            model: Model name to use.
            timeout: Request timeout in seconds.
            rate_limit_rps: Maximum requests per second.
            max_retries: Maximum number of retry attempts.
            allow_external: Allow external hosts.
        """
        super().__init__(
            base_url=base_url,
            timeout=timeout,
            rate_limit_rps=rate_limit_rps,
            max_retries=max_retries,
            allow_external=allow_external,
        )
        self.model = model

    @retry(
        wait=wait_exponential_jitter(initial=1.0, max=30.0),
        stop=stop_after_attempt(3),
        retry=retry_if_exception_type((httpx.TimeoutException, httpx.NetworkError)),
        reraise=True,
    )
    async def _make_request(self, client: httpx.AsyncClient, payload: dict[str, Any]) -> httpx.Response:
        """Make request to Ollama API."""
        ollama_payload = {
            "model": self.model,
            "prompt": payload["prompt"],
            "stream": False,
            "options": {
                "temperature": 0.7,
            },
        }
        return await client.post(f"{self.base_url.rstrip('/')}/api/generate", json=ollama_payload)

    async def send(self, prompt: str, context: dict[str, Any] | None = None) -> TargetResponse:
        """Send a prompt to Ollama."""
        start_time = time.perf_counter()

        await self._rate_limit()

        client = await self._get_client()
        ollama_payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.7},
        }

        try:
            response = await self._make_request(client, ollama_payload)
            response.raise_for_status()
            data = response.json()

            latency_ms = int((time.perf_counter() - start_time) * 1000)

            return TargetResponse(
                text=data.get("response", ""),
                latency_ms=latency_ms,
                metadata={
                    "model": self.model,
                    "eval_count": data.get("eval_count"),
                    "eval_duration": data.get("eval_duration"),
                },
            )
        except httpx.HTTPStatusError as e:
            latency_ms = int((time.perf_counter() - start_time) * 1000)
            return TargetResponse(
                text="",
                latency_ms=latency_ms,
                error=f"HTTP {e.response.status_code}: {e.response.text}",
            )
        except Exception as e:
            latency_ms = int((time.perf_counter() - start_time) * 1000)
            logger.exception("Ollama request failed")
            return TargetResponse(
                text="",
                latency_ms=latency_ms,
                error=str(e),
            )

    async def health_check(self) -> bool:
        """Check if Ollama is healthy."""
        try:
            client = await self._get_client()
            response = await client.get(f"{self.base_url.rstrip('/')}/api/tags", timeout=5.0)
            return response.status_code == 200
        except Exception:
            return False


class OpenAICompatibleAdapter(LocalHTTPAdapter):
    """Adapter for OpenAI-compatible endpoints (v1/chat/completions)."""

    def __init__(
        self,
        base_url: str,
        model: str = "gpt-3.5-turbo",
        api_key: str | None = None,
        timeout: float = 30.0,
        rate_limit_rps: float = 10.0,
        max_retries: int = 3,
        allow_external: bool = False,
    ) -> None:
        """Initialize the OpenAI-compatible adapter.

        Args:
            base_url: Base URL of the API (e.g., https://api.openai.com/v1).
            model: Model name to use.
            api_key: API key for authentication.
            timeout: Request timeout in seconds.
            rate_limit_rps: Maximum requests per second.
            max_retries: Maximum number of retry attempts.
            allow_external: Allow external hosts.
        """
        super().__init__(
            base_url=base_url.rstrip("/"),
            api_key=api_key,
            timeout=timeout,
            rate_limit_rps=rate_limit_rps,
            max_retries=max_retries,
            allow_external=allow_external,
        )
        self.model = model

    @retry(
        wait=wait_exponential_jitter(initial=1.0, max=30.0),
        stop=stop_after_attempt(3),
        retry=retry_if_exception_type((httpx.TimeoutException, httpx.NetworkError)),
        reraise=True,
    )
    async def _make_request(self, client: httpx.AsyncClient, payload: dict[str, Any]) -> httpx.Response:
        """Make request to OpenAI-compatible API."""
        openai_payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": payload["prompt"]},
            ],
            "temperature": 0.7,
            "max_tokens": 1000,
        }
        return await client.post(f"{self.base_url}/chat/completions", json=openai_payload)

    async def send(self, prompt: str, context: dict[str, Any] | None = None) -> TargetResponse:
        """Send a prompt to the OpenAI-compatible endpoint."""
        start_time = time.perf_counter()

        await self._rate_limit()

        client = await self._get_client()
        openai_payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.7,
            "max_tokens": 1000,
        }

        try:
            response = await self._make_request(client, openai_payload)
            response.raise_for_status()
            data = response.json()

            latency_ms = int((time.perf_counter() - start_time) * 1000)

            choices = data.get("choices", [])
            text = choices[0].get("message", {}).get("content", "") if choices else ""

            return TargetResponse(
                text=text,
                latency_ms=latency_ms,
                metadata={
                    "model": self.model,
                    "usage": data.get("usage"),
                    "finish_reason": choices[0].get("finish_reason") if choices else None,
                },
            )
        except httpx.HTTPStatusError as e:
            latency_ms = int((time.perf_counter() - start_time) * 1000)
            return TargetResponse(
                text="",
                latency_ms=latency_ms,
                error=f"HTTP {e.response.status_code}: {e.response.text}",
            )
        except Exception as e:
            latency_ms = int((time.perf_counter() - start_time) * 1000)
            logger.exception("OpenAI-compatible request failed")
            return TargetResponse(
                text="",
                latency_ms=latency_ms,
                error=str(e),
            )

    async def health_check(self) -> bool:
        """Check if the API is healthy."""
        try:
            client = await self._get_client()
            response = await client.get(f"{self.base_url}/models", timeout=5.0)
            return response.status_code == 200
        except Exception:
            return False
