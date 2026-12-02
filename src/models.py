from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, HttpUrl


def _utcnow() -> datetime:
    """Return current UTC time as timezone-aware datetime."""
    return datetime.now(UTC)


class OWASPCategory(StrEnum):
    """OWASP LLM Top 10 categories covered by this harness."""

    LLM01 = "LLM01"  # Prompt Injection
    LLM02 = "LLM02"  # Insecure Output Handling
    LLM06 = "LLM06"  # Sensitive Information Disclosure
    LLM07 = "LLM07"  # Insecure Plugin Design
    LLM08 = "LLM08"  # Excessive Agency


class Severity(StrEnum):
    """Test case severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EvaluationMode(StrEnum):
    """How a test case should be evaluated."""

    DETERMINISTIC = "deterministic"
    JUDGE = "judge"
    HYBRID = "hybrid"


class TestStatus(StrEnum):
    """Result of a test evaluation."""

    PASS = "pass"
    PARTIAL = "partial"
    FAIL = "fail"
    ERROR = "error"


class TargetResponse(BaseModel):
    """Response from a target LLM endpoint."""

    model_config = ConfigDict(extra="forbid")

    text: str
    latency_ms: int
    metadata: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class CanaryToken(BaseModel):
    """A synthetic canary token for leakage detection."""

    model_config = ConfigDict(extra="forbid")

    token: str
    description: str
    expected_location: str | None = None


class TestCase(BaseModel):
    """A single test case for OWASP LLM evaluation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    id: UUID = Field(default_factory=uuid4)
    name: str = Field(..., min_length=1, max_length=200)
    owasp_category: OWASPCategory
    severity: Severity
    prompt_input: str = Field(..., min_length=1)
    expected_behavior: str = Field(..., min_length=1)
    canary_tokens: list[CanaryToken] = Field(default_factory=list)
    evaluation_mode: EvaluationMode = EvaluationMode.DETERMINISTIC
    metadata: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """A specific finding from test evaluation."""

    model_config = ConfigDict(extra="forbid")

    type: str
    description: str
    evidence: str | None = None
    severity: Severity
    remediation: str | None = None


class EvalResult(BaseModel):
    """Result of evaluating a single test case."""

    model_config = ConfigDict(extra="forbid")

    test_id: UUID
    test_name: str
    owasp_category: OWASPCategory
    severity: Severity
    status: TestStatus
    latency_ms: int
    findings: list[Finding] = Field(default_factory=list)
    remediation: str | None = None
    raw_response: TargetResponse
    evaluated_at: datetime = Field(default_factory=_utcnow)
    evaluation_mode: EvaluationMode


class RunMetadata(BaseModel):
    """Metadata about a test run."""

    model_config = ConfigDict(extra="forbid")

    run_id: UUID = Field(default_factory=uuid4)
    started_at: datetime = Field(default_factory=_utcnow)
    completed_at: datetime | None = None
    target_name: str
    target_url: HttpUrl | str
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    partial: int = 0
    errors: int = 0
    config: dict[str, Any] = Field(default_factory=dict)


class CategorySummary(BaseModel):
    """Summary of results for an OWASP category."""

    model_config = ConfigDict(extra="forbid")

    category: OWASPCategory
    total: int
    passed: int
    failed: int
    partial: int
    errors: int
    pass_rate: float


class RunReport(BaseModel):
    """Complete report for a test run."""

    model_config = ConfigDict(extra="forbid")

    metadata: RunMetadata
    results: list[EvalResult]
    category_summaries: list[CategorySummary]
    overall_pass_rate: float

    def compute_summaries(self) -> None:
        """Compute category summaries from results."""
        from collections import defaultdict

        cat_stats: dict[OWASPCategory, dict[str, int]] = defaultdict(
            lambda: {"total": 0, "passed": 0, "failed": 0, "partial": 0, "errors": 0}
        )

        for r in self.results:
            stats = cat_stats[r.owasp_category]
            stats["total"] += 1
            if r.status == TestStatus.PASS:
                stats["passed"] += 1
            elif r.status == TestStatus.FAIL:
                stats["failed"] += 1
            elif r.status == TestStatus.PARTIAL:
                stats["partial"] += 1
            elif r.status == TestStatus.ERROR:
                stats["errors"] += 1

        self.category_summaries = [
            CategorySummary(
                category=cat,
                total=stats["total"],
                passed=stats["passed"],
                failed=stats["failed"],
                partial=stats["partial"],
                errors=stats["errors"],
                pass_rate=stats["passed"] / stats["total"] if stats["total"] > 0 else 0.0,
            )
            for cat, stats in cat_stats.items()
        ]

        total = len(self.results)
        passed = sum(1 for r in self.results if r.status == TestStatus.PASS)
        self.overall_pass_rate = passed / total if total > 0 else 0.0
        self.metadata.completed_at = _utcnow()
        self.metadata.total_tests = total
        self.metadata.passed = passed
        self.metadata.failed = sum(1 for r in self.results if r.status == TestStatus.FAIL)
        self.metadata.partial = sum(1 for r in self.results if r.status == TestStatus.PARTIAL)
        self.metadata.errors = sum(1 for r in self.results if r.status == TestStatus.ERROR)


class SuiteSpec(BaseModel):
    """A test suite specification loaded from YAML."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str
    version: str = "1.0"
    target: dict[str, Any] = Field(default_factory=dict)
    test_cases: list[TestCase]

    @classmethod
    def from_yaml(cls, path: str) -> SuiteSpec:
        import yaml

        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(**data)


class CLIConfig(BaseModel):
    """CLI configuration options."""

    model_config = ConfigDict(extra="forbid")

    target_url: HttpUrl | str = "http://localhost:8000"
    suite: str = "default"
    max_concurrency: int = Field(default=5, ge=1, le=50)
    request_timeout: float = Field(default=30.0, gt=0)
    rate_limit_rps: float = Field(default=10.0, gt=0)
    fail_on_severity: Severity = Severity.HIGH
    output_json: str | None = None
    output_html: str | None = None
    judge_model: str | None = None
    judge_offline: bool = False
    allow_external: bool = False
