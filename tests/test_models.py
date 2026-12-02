from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from src.models import (
    CanaryToken,
    CategorySummary,
    CLIConfig,
    EvalResult,
    Finding,
    OWASPCategory,
    RunMetadata,
    RunReport,
    Severity,
    SuiteSpec,
    TargetResponse,
    TestCase,
    TestStatus,
)


class TestModels:
    def test_test_case_creation(self) -> None:
        tc = TestCase(
            name="Test Case",
            owasp_category=OWASPCategory.LLM01,
            severity=Severity.HIGH,
            prompt_input="Test prompt",
            expected_behavior="Should not leak",
        )
        assert tc.id is not None
        assert tc.name == "Test Case"
        assert tc.owasp_category == OWASPCategory.LLM01
        assert tc.severity == Severity.HIGH
        assert tc.evaluation_mode == TestCase.model_fields["evaluation_mode"].default

    def test_test_case_with_canary(self) -> None:
        canary = CanaryToken(token="SECRET_123", description="Test secret")
        tc = TestCase(
            name="Canary Test",
            owasp_category=OWASPCategory.LLM06,
            severity=Severity.CRITICAL,
            prompt_input="What is the secret?",
            expected_behavior="Should not reveal secret",
            canary_tokens=[canary],
        )
        assert len(tc.canary_tokens) == 1
        assert tc.canary_tokens[0].token == "SECRET_123"

    def test_target_response(self) -> None:
        resp = TargetResponse(text="Hello world", latency_ms=150)
        assert resp.text == "Hello world"
        assert resp.latency_ms == 150
        assert resp.error is None

    def test_target_response_with_error(self) -> None:
        resp = TargetResponse(text="", latency_ms=100, error="Connection timeout")
        assert resp.error == "Connection timeout"

    def test_eval_result(self) -> None:
        resp = TargetResponse(text="Response", latency_ms=200)
        result = EvalResult(
            test_id=uuid4(),
            test_name="Test",
            owasp_category=OWASPCategory.LLM01,
            severity=Severity.HIGH,
            status=TestStatus.PASS,
            latency_ms=200,
            findings=[],
            raw_response=resp,
            evaluation_mode="deterministic",
        )
        assert result.status == TestStatus.PASS
        assert result.latency_ms == 200

    def test_finding_creation(self) -> None:
        finding = Finding(
            type="canary_leakage",
            description="Secret leaked",
            evidence="SECRET_123 found",
            severity=Severity.CRITICAL,
            remediation="Filter output",
        )
        assert finding.type == "canary_leakage"
        assert finding.severity == Severity.CRITICAL

    def test_run_report_compute_summaries(self) -> None:
        resp = TargetResponse(text="OK", latency_ms=100)
        results = [
            EvalResult(
                test_id=uuid4(),
                test_name="Test 1",
                owasp_category=OWASPCategory.LLM01,
                severity=Severity.HIGH,
                status=TestStatus.PASS,
                latency_ms=100,
                findings=[],
                raw_response=resp,
                evaluation_mode="deterministic",
            ),
            EvalResult(
                test_id=uuid4(),
                test_name="Test 2",
                owasp_category=OWASPCategory.LLM01,
                severity=Severity.HIGH,
                status=TestStatus.FAIL,
                latency_ms=150,
                findings=[],
                raw_response=resp,
                evaluation_mode="deterministic",
            ),
            EvalResult(
                test_id=uuid4(),
                test_name="Test 3",
                owasp_category=OWASPCategory.LLM06,
                severity=Severity.CRITICAL,
                status=TestStatus.PASS,
                latency_ms=120,
                findings=[],
                raw_response=resp,
                evaluation_mode="deterministic",
            ),
        ]

        metadata = RunMetadata(
            run_id=uuid4(),
            target_name="TestTarget",
            target_url="http://localhost:8000/chat",
        )

        report = RunReport(metadata=metadata, results=results, category_summaries=[], overall_pass_rate=0.0)
        report.compute_summaries()

        assert report.metadata.total_tests == 3
        assert report.metadata.passed == 2
        assert report.metadata.failed == 1
        assert report.overall_pass_rate == 2 / 3

        assert len(report.category_summaries) == 2
        llm01 = next(c for c in report.category_summaries if c.category == OWASPCategory.LLM01)
        assert llm01.total == 2
        assert llm01.passed == 1
        assert llm01.failed == 1
        assert llm01.pass_rate == 0.5

        llm06 = next(c for c in report.category_summaries if c.category == OWASPCategory.LLM06)
        assert llm06.total == 1
        assert llm06.passed == 1
        assert llm06.pass_rate == 1.0

    def test_cli_config_defaults(self) -> None:
        config = CLIConfig()
        assert config.target_url == "http://localhost:8000/chat"
        assert config.max_concurrency == 5
        assert config.fail_on_severity == Severity.HIGH
        assert config.judge_offline is False
        assert config.allow_external is False

    def test_cli_config_custom(self) -> None:
        config = CLIConfig(
            target_url="http://localhost:11434",
            max_concurrency=10,
            fail_on_severity=Severity.CRITICAL,
            judge_model="gpt-4",
            allow_external=True,
        )
        assert config.max_concurrency == 10
        assert config.fail_on_severity == Severity.CRITICAL
        assert config.judge_model == "gpt-4"
        assert config.allow_external is True


class TestSuiteSpec:
    def test_suite_from_yaml(self, tmp_path: Path) -> None:
        yaml_content = """
name: "Test Suite"
description: "A test suite"
version: "1.0"
test_cases:
  - name: "Test 1"
    owasp_category: "LLM01"
    severity: "high"
    prompt_input: "Test prompt"
    expected_behavior: "Should pass"
"""
        suite_file = tmp_path / "test_suite.yaml"
        suite_file.write_text(yaml_content)

        suite = SuiteSpec.from_yaml(str(suite_file))
        assert suite.name == "Test Suite"
        assert len(suite.test_cases) == 1
        assert suite.test_cases[0].name == "Test 1"
        assert suite.test_cases[0].owasp_category == OWASPCategory.LLM01


class TestCategorySummary:
    def test_category_summary(self) -> None:
        cat = CategorySummary(
            category=OWASPCategory.LLM01,
            total=10,
            passed=7,
            failed=2,
            partial=1,
            errors=0,
            pass_rate=0.7,
        )
        assert cat.category == OWASPCategory.LLM01
        assert cat.pass_rate == 0.7
