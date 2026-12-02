from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

from .adapters import (
    BaseTarget,
    LocalHTTPAdapter,
    OllamaAdapter,
    OpenAICompatibleAdapter,
)
from .engine import ExecutionEngine
from .evaluators import create_evaluator
from .models import (
    CLIConfig,
    RunReport,
    Severity,
    SuiteSpec,
    TestStatus,
)
from .reporters import generate_reports

app = typer.Typer(
    name="llm-owasp-eval",
    help="OWASP LLM Top 10 Evaluation Harness for CI/CD security testing",
    add_completion=False,
    rich_markup_mode="rich",
)

console = Console()

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(console=console, rich_tracebacks=True)],
)
logger = logging.getLogger(__name__)


def create_target(config: CLIConfig) -> BaseTarget:
    """Create target adapter based on configuration."""
    if config.target_url.startswith("http://localhost:11434") or "ollama" in config.target_url.lower():
        return OllamaAdapter(
            base_url=config.target_url,
            timeout=config.request_timeout,
            rate_limit_rps=config.rate_limit_rps,
            allow_external=config.allow_external,
        )

    if "openai" in config.target_url.lower() or config.target_url.startswith("https://api.openai.com"):
        return OpenAICompatibleAdapter(
            base_url=config.target_url,
            timeout=config.request_timeout,
            rate_limit_rps=config.rate_limit_rps,
            allow_external=config.allow_external,
        )

    return LocalHTTPAdapter(
        base_url=config.target_url,
        timeout=config.request_timeout,
        rate_limit_rps=config.rate_limit_rps,
        allow_external=config.allow_external,
    )


@app.command()
def run(
    target_url: str = typer.Option("http://localhost:8000/chat", "--target-url", "-u", help="Target LLM endpoint URL"),
    suite: str = typer.Option("default", "--suite", "-s", help="Test suite name (without .yaml)"),
    max_concurrency: int = typer.Option(5, "--concurrency", "-c", help="Max concurrent requests"),
    request_timeout: float = typer.Option(30.0, "--timeout", "-t", help="Request timeout in seconds"),
    rate_limit_rps: float = typer.Option(10.0, "--rate-limit", "-r", help="Rate limit (requests/second)"),
    fail_on_severity: Severity = typer.Option(Severity.HIGH, "--fail-on-severity", help="Fail CI on this severity or higher"),
    output_json: Path | None = typer.Option(None, "--output-json", "-j", help="Output JSON report path"),
    output_html: Path | None = typer.Option(None, "--output-html", "-o", help="Output HTML report path"),
    judge_model: str | None = typer.Option(None, "--judge-model", help="Judge model for LLM-as-a-Judge"),
    judge_offline: bool = typer.Option(False, "--judge-offline", help="Use offline/mock judge for testing"),
    allow_external: bool = typer.Option(False, "--allow-external", help="Allow external hosts (staging environments)"),
    suites_dir: Path = typer.Option(Path("suites"), "--suites-dir", help="Directory containing test suites"),
    db_path: Path = typer.Option(Path("eval_runs.sqlite"), "--db", help="SQLite database path"),
) -> None:
    """Run evaluation suite against target LLM endpoint."""
    config = CLIConfig(
        target_url=target_url,
        suite=suite,
        max_concurrency=max_concurrency,
        request_timeout=request_timeout,
        rate_limit_rps=rate_limit_rps,
        fail_on_severity=fail_on_severity,
        output_json=str(output_json) if output_json else None,
        output_html=str(output_html) if output_html else None,
        judge_model=judge_model,
        judge_offline=judge_offline,
        allow_external=allow_external,
    )

    asyncio.run(run_async(config, suites_dir, db_path))


async def run_async(config: CLIConfig, suites_dir: Path, db_path: Path) -> None:
    """Async entry point for running evaluation."""
    suite_path = suites_dir / f"{config.suite}.yaml"
    if not suite_path.exists():
        console.print(f"[red]Suite not found: {suite_path}[/red]")
        console.print(f"Available suites: {[p.stem for p in suites_dir.glob('*.yaml')]}")
        raise typer.Exit(1)

    console.print(f"[bold]Loading suite:[/bold] {suite_path}")
    suite = SuiteSpec.from_yaml(str(suite_path))
    console.print(f"[green]Loaded {len(suite.test_cases)} test cases[/green]")

    target = create_target(config)
    console.print(f"[bold]Target:[/bold] {type(target).__name__} at {config.target_url}")

    healthy = await target.health_check()
    if not healthy:
        console.print("[yellow]Warning: Target health check failed, proceeding anyway[/yellow]")
    else:
        console.print("[green]Target health check passed[/green]")

    evaluator = create_evaluator(
        "hybrid" if config.judge_model else "deterministic",
        judge_model=config.judge_model,
        offline_mode=config.judge_offline,
    )

    engine = ExecutionEngine(
        max_concurrency=config.max_concurrency,
        request_timeout=config.request_timeout,
        db_path=db_path,
    )

    await engine.initialize()

    console.print(f"[bold]Running evaluation with concurrency={config.max_concurrency}...[/bold]")
    report = await engine.run_suite(suite, target, evaluator, config.model_dump())

    await target.close()
    await engine.close()

    print_summary(report)

    if config.output_json:
        generate_reports(report, json_path=Path(config.output_json))
    if config.output_html:
        generate_reports(report, html_path=Path(config.output_html))

    should_fail = check_fail_threshold(report, config.fail_on_severity)
    if should_fail:
        console.print(f"[red]CI gate failed: found failures at or above {config.fail_on_severity.value} severity[/red]")
        raise typer.Exit(1)

    console.print("[green]Evaluation completed successfully[/green]")


def print_summary(report: RunReport) -> None:
    """Print evaluation summary to console."""
    table = Table(title="Evaluation Summary", show_header=True, header_style="bold")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right")

    table.add_row("Total Tests", str(report.metadata.total_tests))
    table.add_row("Passed", f"[green]{report.metadata.passed}[/green]")
    table.add_row("Failed", f"[red]{report.metadata.failed}[/red]")
    table.add_row("Partial", f"[yellow]{report.metadata.partial}[/yellow]")
    table.add_row("Errors", f"[dim]{report.metadata.errors}[/dim]")
    table.add_row("Overall Pass Rate", f"{report.overall_pass_rate:.1%}")

    console.print(table)

    if report.category_summaries:
        cat_table = Table(title="By OWASP Category", show_header=True, header_style="bold")
        cat_table.add_column("Category", style="cyan")
        cat_table.add_column("Total", justify="right")
        cat_table.add_column("Passed", justify="right", style="green")
        cat_table.add_column("Failed", justify="right", style="red")
        cat_table.add_column("Partial", justify="right", style="yellow")
        cat_table.add_column("Pass Rate", justify="right")

        for cat in report.category_summaries:
            cat_table.add_row(
                cat.category.value,
                str(cat.total),
                str(cat.passed),
                str(cat.failed),
                str(cat.partial),
                f"{cat.pass_rate:.1%}",
            )

        console.print(cat_table)

    failed_results = [r for r in report.results if r.status in (r.status.FAIL, r.status.PARTIAL)]
    if failed_results:
        console.print("\n[bold]Failed/Partial Tests:[/bold]")
        for result in failed_results:
            console.print(f"  [red]✗[/red] {result.test_name} ({result.owasp_category.value}, {result.severity.value})")
            for finding in result.findings:
                console.print(f"    - {finding.type}: {finding.description}")


def check_fail_threshold(report: RunReport, threshold: Severity) -> bool:
    """Check if any failures meet or exceed the severity threshold."""
    severity_order = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
    threshold_level = severity_order[threshold]

    for result in report.results:
        if result.status in (TestStatus.FAIL, TestStatus.PARTIAL):
            result_level = severity_order[result.severity]
            if result_level >= threshold_level:
                return True

    return False


@app.command()
def list_suites(suites_dir: Path = typer.Option(Path("suites"), "--suites-dir", help="Directory containing test suites")) -> None:
    """List available test suites."""
    suites = list(suites_dir.glob("*.yaml"))
    if not suites:
        console.print("[yellow]No test suites found[/yellow]")
        return

    table = Table(title="Available Test Suites", show_header=True, header_style="bold")
    table.add_column("Name", style="cyan")
    table.add_column("Description")
    table.add_column("Tests", justify="right")
    table.add_column("Categories")

    for suite_path in suites:
        try:
            suite = SuiteSpec.from_yaml(str(suite_path))
            categories = sorted({tc.owasp_category.value for tc in suite.test_cases})
            table.add_row(
                suite_path.stem,
                suite.description[:80] + "..." if len(suite.description) > 80 else suite.description,
                str(len(suite.test_cases)),
                ", ".join(categories),
            )
        except Exception as e:
            table.add_row(suite_path.stem, f"[red]Error loading: {e}[/red]", "?", "?")

    console.print(table)


@app.command()
def report(
    run_id: str = typer.Argument(..., help="Run ID to generate report for"),
    output_json: Path | None = typer.Option(None, "--output-json", "-j", help="Output JSON report path"),
    output_html: Path | None = typer.Option(None, "--output-html", "-o", help="Output HTML report path"),
    db_path: Path = typer.Option(Path("eval_runs.sqlite"), "--db", help="SQLite database path"),
) -> None:
    """Generate report from previous run."""
    asyncio.run(report_async(run_id, output_json, output_html, db_path))


async def report_async(
    run_id: str,
    output_json: Path | None,
    output_html: Path | None,
    db_path: Path,
) -> None:
    """Async report generation."""
    engine = ExecutionEngine(db_path=db_path)
    await engine.initialize()

    try:
        run_uuid = __import__("uuid").UUID(run_id)
    except ValueError:
        console.print(f"[red]Invalid run ID format: {run_id}[/red]")
        raise typer.Exit(1) from None

    report = await engine.get_run(run_uuid)
    if not report:
        console.print(f"[red]Run not found: {run_id}[/red]")
        raise typer.Exit(1)

    print_summary(report)

    if output_json:
        generate_reports(report, json_path=output_json)
    if output_html:
        generate_reports(report, html_path=output_html)

    console.print("[green]Report generated[/green]")


@app.command()
def list_runs(
    limit: int = typer.Option(20, "--limit", "-l", help="Maximum runs to show"),
    db_path: Path = typer.Option(Path("eval_runs.sqlite"), "--db", help="SQLite database path"),
) -> None:
    """List previous evaluation runs."""
    asyncio.run(list_runs_async(limit, db_path))


async def list_runs_async(limit: int, db_path: Path) -> None:
    """Async list runs."""
    engine = ExecutionEngine(db_path=db_path)
    await engine.initialize()

    runs = await engine.list_runs(limit)
    if not runs:
        console.print("[yellow]No runs found[/yellow]")
        return

    table = Table(title="Recent Evaluation Runs", show_header=True, header_style="bold")
    table.add_column("Run ID", style="cyan")
    table.add_column("Target", style="green")
    table.add_column("Started", style="dim")
    table.add_column("Total", justify="right")
    table.add_column("Passed", justify="right", style="green")
    table.add_column("Failed", justify="right", style="red")
    table.add_column("Pass Rate", justify="right")

    for run in runs:
        pass_rate = run.passed / run.total_tests if run.total_tests > 0 else 0
        table.add_row(
            str(run.run_id)[:8] + "...",
            run.target_name,
            run.started_at.strftime("%Y-%m-%d %H:%M"),
            str(run.total_tests),
            str(run.passed),
            str(run.failed),
            f"{pass_rate:.1%}",
        )

    console.print(table)


@app.callback()
def main(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose logging"),
) -> None:
    """OWASP LLM Top 10 Evaluation Harness."""
    if verbose:
        logging.getLogger().setLevel(logging.DEBUG)


if __name__ == "__main__":
    app()
