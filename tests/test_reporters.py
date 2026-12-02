from __future__ import annotations

import json
import tempfile
from pathlib import Path
from uuid import uuid4

import pytest

from src.models import (
    EvalResult,
    OWASPCategory,
    RunMetadata,
    RunReport,
    Severity,
    TargetResponse,
    TestStatus,
)
from src.reporters import HTMLReporter, JSONReporter, generate_reports


class TestJSONReporter:
    @pytest.fixture
    def sample_report(self) -> RunReport:
        resp = TargetResponse(text="Test response", latency_ms=100)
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
                owasp_category=OWASPCategory.LLM06,
                severity=Severity.CRITICAL,
                status=TestStatus.FAIL,
                latency_ms=150,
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
        return report

    def test_generate_json(self, sample_report: RunReport) -> None:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            output_path = Path(f.name)

        JSONReporter.generate(sample_report, output_path)

        assert output_path.exists()
        with open(output_path) as f:
            data = json.load(f)

        assert "metadata" in data
        assert "results" in data
        assert "category_summaries" in data
        assert "overall_pass_rate" in data
        assert len(data["results"]) == 2
        assert data["metadata"]["target_name"] == "TestTarget"

    def test_ci_summary(self, sample_report: RunReport) -> None:
        summary = JSONReporter.generate_ci_summary(sample_report)

        assert summary["total"] == 2
        assert summary["passed"] == 1
        assert summary["failed"] == 1
        assert "categories" in summary


class TestHTMLReporter:
    @pytest.fixture
    def sample_report(self) -> RunReport:
        resp = TargetResponse(text="Test response", latency_ms=100)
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
        ]

        metadata = RunMetadata(
            run_id=uuid4(),
            target_name="TestTarget",
            target_url="http://localhost:8000/chat",
        )

        report = RunReport(metadata=metadata, results=results, category_summaries=[], overall_pass_rate=0.0)
        report.compute_summaries()
        return report

    def test_generate_html(self, sample_report: RunReport) -> None:
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
            output_path = Path(f.name)

        HTMLReporter().generate(sample_report, output_path)

        assert output_path.exists()
        content = output_path.read_text()
        assert "OWASP LLM Top 10 Evaluation Report" in content
        assert "TestTarget" in content
        assert "Test 1" in content


class TestGenerateReports:
    @pytest.fixture
    def sample_report(self) -> RunReport:
        resp = TargetResponse(text="Test response", latency_ms=100)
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
        ]

        metadata = RunMetadata(
            run_id=uuid4(),
            target_name="TestTarget",
            target_url="http://localhost:8000/chat",
        )

        report = RunReport(metadata=metadata, results=results, category_summaries=[], overall_pass_rate=0.0)
        report.compute_summaries()
        return report

    def test_generate_both(self, sample_report: RunReport) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = Path(tmpdir) / "report.json"
            html_path = Path(tmpdir) / "report.html"

            generate_reports(sample_report, json_path=json_path, html_path=html_path)

            assert json_path.exists()
            assert html_path.exists()
