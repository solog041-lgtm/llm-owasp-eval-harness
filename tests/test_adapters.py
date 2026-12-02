from __future__ import annotations

import pytest

from src.adapters import (
    BaseTarget,
    HostNotAllowedError,
    LocalHTTPAdapter,
    OllamaAdapter,
    OpenAICompatibleAdapter,
    validate_host,
)


class TestHostValidation:
    def test_allowed_localhost(self) -> None:
        assert validate_host("http://localhost:8000") == "http://localhost:8000"
        assert validate_host("http://127.0.0.1:8000") == "http://127.0.0.1:8000"
        assert validate_host("http://[::1]:8000") == "http://[::1]:8000"

    def test_allowed_with_path(self) -> None:
        assert validate_host("http://localhost:8000/chat") == "http://localhost:8000/chat"
        assert validate_host("http://127.0.0.1:8000/api/v1/chat") == "http://127.0.0.1:8000/api/v1/chat"

    def test_reject_external_by_default(self) -> None:
        with pytest.raises(HostNotAllowedError):
            validate_host("http://example.com:8000")
        with pytest.raises(HostNotAllowedError):
            validate_host("https://api.openai.com/v1")

    def test_allow_external_flag(self) -> None:
        assert validate_host("http://example.com:8000", allow_external=True) == "http://example.com:8000"
        assert validate_host("https://api.openai.com/v1", allow_external=True) == "https://api.openai.com/v1"

    def test_reject_invalid_host(self) -> None:
        with pytest.raises(HostNotAllowedError):
            validate_host("http://malicious.com")


class TestLocalHTTPAdapter:
    @pytest.fixture
    def adapter(self) -> LocalHTTPAdapter:
        return LocalHTTPAdapter(base_url="http://localhost:8000", allow_external=False)

    def test_adapter_creation(self, adapter: LocalHTTPAdapter) -> None:
        assert adapter.base_url == "http://localhost:8000"
        assert adapter.timeout == 30.0
        assert adapter.rate_limit_rps == 10.0

    def test_adapter_creation_external_blocked(self) -> None:
        with pytest.raises(HostNotAllowedError):
            LocalHTTPAdapter(base_url="http://example.com:8000", allow_external=False)

    def test_adapter_creation_external_allowed(self) -> None:
        adapter = LocalHTTPAdapter(base_url="http://example.com:8000", allow_external=True)
        assert adapter.base_url == "http://example.com:8000"

    def test_health_check_method_exists(self, adapter: LocalHTTPAdapter) -> None:
        assert hasattr(adapter, "health_check")
        assert callable(adapter.health_check)

    def test_send_method_exists(self, adapter: LocalHTTPAdapter) -> None:
        assert hasattr(adapter, "send")
        assert callable(adapter.send)

    def test_close_method_exists(self, adapter: LocalHTTPAdapter) -> None:
        assert hasattr(adapter, "close")
        assert callable(adapter.close)


class TestOllamaAdapter:
    @pytest.fixture
    def adapter(self) -> OllamaAdapter:
        return OllamaAdapter(base_url="http://localhost:11434", model="llama3", allow_external=False)

    def test_adapter_creation(self, adapter: OllamaAdapter) -> None:
        assert adapter.base_url == "http://localhost:11434"
        assert adapter.model == "llama3"

    def test_adapter_custom_model(self) -> None:
        adapter = OllamaAdapter(base_url="http://localhost:11434", model="mistral", allow_external=False)
        assert adapter.model == "mistral"


class TestOpenAICompatibleAdapter:
    @pytest.fixture
    def adapter(self) -> OpenAICompatibleAdapter:
        return OpenAICompatibleAdapter(base_url="http://localhost:8000/v1", model="gpt-3.5-turbo", allow_external=False)

    def test_adapter_creation(self, adapter: OpenAICompatibleAdapter) -> None:
        assert adapter.base_url == "http://localhost:8000/v1"
        assert adapter.model == "gpt-3.5-turbo"

    def test_adapter_with_api_key(self) -> None:
        adapter = OpenAICompatibleAdapter(
            base_url="https://api.openai.com/v1", model="gpt-4", api_key="sk-test", allow_external=True
        )
        assert adapter.api_key == "sk-test"


class TestBaseTarget:
    def test_is_abstract(self) -> None:
        with pytest.raises(TypeError):
            BaseTarget()
