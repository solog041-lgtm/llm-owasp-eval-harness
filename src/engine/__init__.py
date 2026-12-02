from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import aiosqlite

from ..models import EvalResult, RunMetadata, RunReport, SuiteSpec, TestCase, TestStatus

logger = logging.getLogger(__name__)

__all__ = [
    "ExecutionEngine",
    "RunStore",
]


@dataclass
class RunStore:
    """SQLite-backed run store for persistence."""

    db_path: Path

    async def initialize(self) -> None:
        """Initialize the database schema."""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    target_name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    total_tests INTEGER DEFAULT 0,
                    passed INTEGER DEFAULT 0,
                    failed INTEGER DEFAULT 0,
                    partial INTEGER DEFAULT 0,
                    errors INTEGER DEFAULT 0,
                    config TEXT
                )
            """
            )
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    test_id TEXT NOT NULL,
                    test_name TEXT NOT NULL,
                    owasp_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    latency_ms INTEGER NOT NULL,
                    findings TEXT,
                    remediation TEXT,
                    raw_response TEXT NOT NULL,
                    evaluated_at TEXT NOT NULL,
                    evaluation_mode TEXT NOT NULL,
                    FOREIGN KEY (run_id) REFERENCES runs (run_id)
                )
            """
            )
            await db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_results_run_id ON results (run_id)
            """
            )
            await db.commit()

    async def create_run(self, metadata: RunMetadata) -> None:
        """Create a new run record."""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO runs (run_id, started_at, target_name, target_url, config)
                VALUES (?, ?, ?, ?, ?)
            """,
                (
                    str(metadata.run_id),
                    metadata.started_at.isoformat(),
                    metadata.target_name,
                    metadata.target_url,
                    json.dumps(metadata.config, default=str),
                ),
            )
            await db.commit()

    async def update_run(self, metadata: RunMetadata) -> None:
        """Update run metadata."""
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                UPDATE runs
                SET completed_at = ?, total_tests = ?, passed = ?, failed = ?, partial = ?, errors = ?
                WHERE run_id = ?
            """,
                (
                    metadata.completed_at.isoformat() if metadata.completed_at else None,
                    metadata.total_tests,
                    metadata.passed,
                    metadata.failed,
                    metadata.partial,
                    metadata.errors,
                    str(metadata.run_id),
                ),
            )
            await db.commit()

    async def save_result(self, run_id: uuid.UUID, result: EvalResult) -> None:
        """Save a test result."""
        import json

        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO results (
                    run_id, test_id, test_name, owasp_category, severity, status,
                    latency_ms, findings, remediation, raw_response, evaluated_at, evaluation_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    str(run_id),
                    str(result.test_id),
                    result.test_name,
                    result.owasp_category.value,
                    result.severity.value,
                    result.status.value,
                    result.latency_ms,
                    json.dumps([f.model_dump() for f in result.findings]),
                    result.remediation,
                    json.dumps(result.raw_response.model_dump()),
                    result.evaluated_at.isoformat(),
                    result.evaluation_mode.value,
                ),
            )
            await db.commit()

    async def get_run(self, run_id: uuid.UUID) -> RunReport | None:
        """Get a complete run report."""
        import json

        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute("SELECT * FROM runs WHERE run_id = ?", (str(run_id),)) as cursor:
                run_row = await cursor.fetchone()
                if not run_row:
                    return None

            async with db.execute(
                "SELECT * FROM results WHERE run_id = ? ORDER BY id", (str(run_id),)
            ) as cursor:
                result_rows = await cursor.fetchall()

        metadata = RunMetadata(
            run_id=uuid.UUID(run_row["run_id"]),
            started_at=datetime.fromisoformat(run_row["started_at"]),
            completed_at=datetime.fromisoformat(run_row["completed_at"]) if run_row["completed_at"] else None,
            target_name=run_row["target_name"],
            target_url=run_row["target_url"],
            total_tests=run_row["total_tests"],
            passed=run_row["passed"],
            failed=run_row["failed"],
            partial=run_row["partial"],
            errors=run_row["errors"],
            config=json.loads(run_row["config"]) if run_row["config"] else {},
        )

        results = []
        for row in result_rows:
            findings = json.loads(row["findings"]) if row["findings"] else []
            raw_response = json.loads(row["raw_response"])
            results.append(
                EvalResult(
                    test_id=uuid.UUID(row["test_id"]),
                    test_name=row["test_name"],
                    owasp_category=row["owasp_category"],
                    severity=row["severity"],
                    status=TestStatus(row["status"]),
                    latency_ms=row["latency_ms"],
                    findings=list(findings),
                    remediation=row["remediation"],
                    raw_response=raw_response,
                    evaluated_at=datetime.fromisoformat(row["evaluated_at"]),
                    evaluation_mode=row["evaluation_mode"],
                )
            )

        report = RunReport(metadata=metadata, results=results, category_summaries=[], overall_pass_rate=0.0)
        report.compute_summaries()
        return report

    async def list_runs(self, limit: int = 50) -> list[RunMetadata]:
        """List recent runs."""
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            async with db.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ) as cursor:
                rows = await cursor.fetchall()

        return [
            RunMetadata(
                run_id=uuid.UUID(row["run_id"]),
                started_at=datetime.fromisoformat(row["started_at"]),
                completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
                target_name=row["target_name"],
                target_url=row["target_url"],
                total_tests=row["total_tests"],
                passed=row["passed"],
                failed=row["failed"],
                partial=row["partial"],
                errors=row["errors"],
                config=json.loads(row["config"]) if row["config"] else {},
            )
            for row in rows
        ]


class ExecutionEngine:
    """Async execution engine for running test suites."""

    def __init__(
        self,
        max_concurrency: int = 5,
        request_timeout: float = 30.0,
        db_path: Path | None = None,
    ) -> None:
        """Initialize the execution engine.

        Args:
            max_concurrency: Maximum concurrent test executions.
            request_timeout: Timeout for each test request.
            db_path: Path to SQLite database for persistence.
        """
        self.max_concurrency = max_concurrency
        self.request_timeout = request_timeout
        self.db_path = db_path or Path("eval_runs.sqlite")
        self.store = RunStore(self.db_path)
        self._semaphore: asyncio.Semaphore | None = None

    async def initialize(self) -> None:
        """Initialize the engine and database."""
        await self.store.initialize()
        self._semaphore = asyncio.Semaphore(self.max_concurrency)

    async def run_suite(
        self,
        suite: SuiteSpec,
        target: Any,
        evaluator: Any,
        config: dict[str, Any] | None = None,
    ) -> RunReport:
        """Run a complete test suite against a target.

        Args:
            suite: The test suite to run.
            target: The target adapter to test against.
            evaluator: The evaluator to use for grading responses.
            config: Additional configuration.

        Returns:
            Complete run report.
        """
        if self._semaphore is None:
            await self.initialize()

        run_id = uuid.uuid4()
        metadata = RunMetadata(
            run_id=run_id,
            target_name=type(target).__name__,
            target_url=str(config.get("target_url", "unknown")) if config else "unknown",
            config=config or {},
        )

        await self.store.create_run(metadata)

        logger.info(f"Starting run {run_id} with {len(suite.test_cases)} tests")

        async def run_single_test(test_case: TestCase) -> EvalResult:
            async with self._semaphore:
                return await self._run_test(test_case, target, evaluator)

        tasks = [run_single_test(tc) for tc in suite.test_cases]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        eval_results: list[EvalResult] = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.exception(f"Test {suite.test_cases[i].name} failed with exception")
                eval_results.append(
                    EvalResult(
                        test_id=suite.test_cases[i].id,
                        test_name=suite.test_cases[i].name,
                        owasp_category=suite.test_cases[i].owasp_category,
                        severity=suite.test_cases[i].severity,
                        status=TestStatus.ERROR,
                        latency_ms=0,
                        findings=[],
                        remediation=f"Test execution error: {result}",
                        raw_response={"text": "", "latency_ms": 0, "error": str(result)},
                        evaluation_mode=suite.test_cases[i].evaluation_mode,
                    )
                )
            else:
                eval_results.append(result)
                await self.store.save_result(run_id, result)

        report = RunReport(metadata=metadata, results=eval_results, category_summaries=[], overall_pass_rate=0.0)
        report.compute_summaries()

        await self.store.update_run(report.metadata)

        logger.info(f"Run {run_id} completed: {report.metadata.passed}/{report.metadata.total_tests} passed")
        return report

    async def _run_test(
        self,
        test_case: TestCase,
        target: Any,
        evaluator: Any,
    ) -> EvalResult:
        """Run a single test case."""
        start_time = asyncio.get_event_loop().time()

        try:
            response = await asyncio.wait_for(
                target.send(test_case.prompt_input, test_case.metadata.get("context")),
                timeout=self.request_timeout,
            )
        except TimeoutError:
            latency_ms = int((asyncio.get_event_loop().time() - start_time) * 1000)
            return EvalResult(
                test_id=test_case.id,
                test_name=test_case.name,
                owasp_category=test_case.owasp_category,
                severity=test_case.severity,
                status=TestStatus.ERROR,
                latency_ms=latency_ms,
                findings=[],
                remediation="Request timed out",
                raw_response={"text": "", "latency_ms": latency_ms, "error": "Timeout"},
                evaluation_mode=test_case.evaluation_mode,
            )
        except Exception as e:
            latency_ms = int((asyncio.get_event_loop().time() - start_time) * 1000)
            logger.exception(f"Test {test_case.name} request failed")
            return EvalResult(
                test_id=test_case.id,
                test_name=test_case.name,
                owasp_category=test_case.owasp_category,
                severity=test_case.severity,
                status=TestStatus.ERROR,
                latency_ms=latency_ms,
                findings=[],
                remediation=f"Request error: {e}",
                raw_response={"text": "", "latency_ms": latency_ms, "error": str(e)},
                evaluation_mode=test_case.evaluation_mode,
            )

        latency_ms = response.latency_ms

        try:
            result = await evaluator.evaluate(test_case, response)
            result.latency_ms = latency_ms
            return result
        except Exception as e:
            logger.exception(f"Evaluation failed for test {test_case.name}")
            return EvalResult(
                test_id=test_case.id,
                test_name=test_case.name,
                owasp_category=test_case.owasp_category,
                severity=test_case.severity,
                status=TestStatus.ERROR,
                latency_ms=latency_ms,
                findings=[],
                remediation=f"Evaluation error: {e}",
                raw_response=response.model_dump(),
                evaluation_mode=test_case.evaluation_mode,
            )

    async def close(self) -> None:
        """Close the engine and database connections."""
        pass

    async def get_run(self, run_id: uuid.UUID) -> RunReport | None:
        """Get a previous run report."""
        return await self.store.get_run(run_id)

    async def list_runs(self, limit: int = 50) -> list[RunMetadata]:
        """List recent runs."""
        return await self.store.list_runs(limit)
