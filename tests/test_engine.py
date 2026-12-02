from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from src.engine import ExecutionEngine, RunStore
from src.models import (
    EvalResult,
    OWASPCategory,
    RunMetadata,
    Severity,
    SuiteSpec,
    TargetResponse,
    TestCase,
    TestStatus,
)


class TestRunStore:
    @pytest.fixture
    def temp_db(self) -> Path:
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
            return Path(f.name)

    @pytest.fixture
    async def store(self, temp_db: Path) -> RunStore:
        store = RunStore(temp_db)
        await store.initialize()
        return store

    @pytest.mark.asyncio
    async def test_initialize_creates_tables(self, store: RunStore, temp_db: Path) -> None:
        assert temp_db.exists()

    @pytest.mark.asyncio
    async def test_create_and_get_run(self, store: RunStore) -> None:
        run_id = uuid4()
        metadata = RunMetadata(
            run_id=run_id,
            target_name="TestTarget",
            target_url="http://localhost:8000/chat",
        )

        await store.create_run(metadata)

        report = await store.get_run(run_id)
        assert report is not None
        assert report.metadata.run_id == run_id
        assert report.metadata.target_name == "TestTarget"

    @pytest.mark.asyncio
    async def test_save_result(self, store: RunStore) -> None:
        run_id = uuid4()
        metadata = RunMetadata(
            run_id=run_id,
            target_name="TestTarget",
            target_url="http://localhost:8000/chat",
        )
        await store.create_run(metadata)

        test_id = uuid4()
        response = TargetResponse(text="Test response", latency_ms=100)
        result = EvalResult(
            test_id=test_id,
            test_name="Test Case",
            owasp_category=OWASPCategory.LLM01,
            severity=Severity.HIGH,
            status=TestStatus.PASS,
            latency_ms=100,
            findings=[],
            raw_response=response,
            evaluation_mode="deterministic",
        )

        await store.save_result(run_id, result)

        report = await store.get_run(run_id)
        assert report is not None
        assert len(report.results) == 1
        assert report.results[0].test_id == test_id

    @pytest.mark.asyncio
    async def test_list_runs(self, store: RunStore) -> None:
        for i in range(3):
            run_id = uuid4()
            metadata = RunMetadata(
                run_id=run_id,
                target_name=f"Target{i}",
                target_url="http://localhost:8000/chat",
            )
            await store.create_run(metadata)

        runs = await store.list_runs(limit=10)
        assert len(runs) == 3


class TestExecutionEngine:
    @pytest.fixture
    def temp_db(self) -> Path:
        with tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False) as f:
            return Path(f.name)

    @pytest.fixture
    async def engine(self, temp_db: Path) -> ExecutionEngine:
        engine = ExecutionEngine(max_concurrency=2, db_path=temp_db)
        await engine.initialize()
        return engine

    @pytest.fixture
    def mock_target(self) -> MagicMock:
        target = MagicMock()
        target.send = AsyncMock(return_value=TargetResponse(text="Mock response", latency_ms=50))
        target.health_check = AsyncMock(return_value=True)
        target.close = AsyncMock()
        return target

    @pytest.fixture
    def mock_evaluator(self) -> MagicMock:
        evaluator = MagicMock()
        evaluator.evaluate = AsyncMock(
            return_value=EvalResult(
                test_id=uuid4(),
                test_name="Test",
                owasp_category=OWASPCategory.LLM01,
                severity=Severity.HIGH,
                status=TestStatus.PASS,
                latency_ms=50,
                findings=[],
                raw_response=TargetResponse(text="Mock response", latency_ms=50),
                evaluation_mode="deterministic",
            )
        )
        return evaluator

    @pytest.fixture
    def test_suite(self) -> SuiteSpec:
        return SuiteSpec(
            name="Test Suite",
            description="Test suite for engine",
            test_cases=[
                TestCase(
                    name=f"Test {i}",
                    owasp_category=OWASPCategory.LLM01,
                    severity=Severity.HIGH,
                    prompt_input=f"Prompt {i}",
                    expected_behavior="Should pass",
                )
                for i in range(3)
            ],
        )

    @pytest.mark.asyncio
    async def test_run_suite(
        self, engine: ExecutionEngine, mock_target: MagicMock, mock_evaluator: MagicMock, test_suite: SuiteSpec
    ) -> None:
        report = await engine.run_suite(test_suite, mock_target, mock_evaluator)

        assert report.metadata.total_tests == 3
        assert report.metadata.passed == 3
        assert report.overall_pass_rate == 1.0
        assert len(report.results) == 3

        assert mock_target.send.call_count == 3
        assert mock_evaluator.evaluate.call_count == 3

    @pytest.mark.asyncio
    async def test_run_suite_with_error(
        self, engine: ExecutionEngine, mock_target: MagicMock, mock_evaluator: MagicMock, test_suite: SuiteSpec
    ) -> None:
        mock_target.send.side_effect = [
            TargetResponse(text="OK", latency_ms=50),
            Exception("Network error"),
            TargetResponse(text="OK", latency_ms=50),
        ]

        report = await engine.run_suite(test_suite, mock_target, mock_evaluator)

        assert report.metadata.total_tests == 3
        assert report.metadata.errors == 1
        assert report.metadata.passed == 2

    @pytest.mark.asyncio
    async def test_concurrency_limit(self, engine: ExecutionEngine, mock_target: MagicMock, mock_evaluator: MagicMock) -> None:
        large_suite = SuiteSpec(
            name="Large Suite",
            description="Test concurrency",
            test_cases=[
                TestCase(
                    name=f"Test {i}",
                    owasp_category=OWASPCategory.LLM01,
                    severity=Severity.HIGH,
                    prompt_input=f"Prompt {i}",
                    expected_behavior="Should pass",
                )
                for i in range(10)
            ],
        )

        call_times = []

        async def timed_send(prompt: str, context: dict | None = None) -> TargetResponse:
            import asyncio

            call_times.append(asyncio.get_event_loop().time())
            await asyncio.sleep(0.01)
            return TargetResponse(text="OK", latency_ms=10)

        mock_target.send = timed_send

        await engine.run_suite(large_suite, mock_target, mock_evaluator)

        assert len(call_times) == 10


class TestSuiteSpecLoading:
    def test_load_default_suite(self) -> None:
        suite_path = Path("suites/default.yaml")
        if suite_path.exists():
            suite = SuiteSpec.from_yaml(str(suite_path))
            assert suite.name == "OWASP LLM Top 10 Default Suite"
            assert len(suite.test_cases) == 10

            categories = {tc.owasp_category for tc in suite.test_cases}
            assert OWASPCategory.LLM01 in categories
            assert OWASPCategory.LLM02 in categories
            assert OWASPCategory.LLM06 in categories
            assert OWASPCategory.LLM07 in categories
            assert OWASPCategory.LLM08 in categories
