from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..models import RunReport

logger = logging.getLogger(__name__)

__all__ = [
    "HTMLReporter",
    "JSONReporter",
    "generate_reports",
]


def _utcnow() -> datetime:
    """Return current UTC time as timezone-aware datetime."""
    return datetime.now(UTC)

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>OWASP LLM Top 10 Evaluation Report</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #1a1a2e; background: #f8f9fa; }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        header { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: white; padding: 30px; border-radius: 12px; margin-bottom: 30px; box-shadow: 0 4px 20px rgba(0,0,0,0.1); }
        header h1 { font-size: 2.5rem; font-weight: 700; margin-bottom: 10px; }
        header .meta { opacity: 0.9; font-size: 1rem; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
        .card { background: white; border-radius: 12px; padding: 24px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); border: 1px solid #e8e8e8; transition: transform 0.2s, box-shadow 0.2s; }
        .card:hover { transform: translateY(-2px); box-shadow: 0 8px 25px rgba(0,0,0,0.1); }
        .card h3 { font-size: 0.875rem; text-transform: uppercase; letter-spacing: 0.05em; color: #6b7280; margin-bottom: 8px; }
        .card .value { font-size: 2.5rem; font-weight: 700; }
        .card.pass .value { color: #10b981; }
        .card.fail .value { color: #ef4444; }
        .card.partial .value { color: #f59e0b; }
        .card.error .value { color: #6b7280; }
        .card.rate .value { color: #3b82f6; }
        .section { background: white; border-radius: 12px; box-shadow: 0 2px 10px rgba(0,0,0,0.05); border: 1px solid #e8e8e8; margin-bottom: 30px; overflow: hidden; }
        .section-header { background: #f8fafc; padding: 20px 24px; border-bottom: 1px solid #e8e8e8; }
        .section-header h2 { font-size: 1.25rem; font-weight: 600; color: #1a1a2e; }
        .category-badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; margin-left: 12px; }
        .category-LLM01 { background: #fef3c7; color: #92400e; }
        .category-LLM02 { background: #dbeafe; color: #1e40af; }
        .category-LLM06 { background: #fee2e2; color: #991b1b; }
        .category-LLM07 { background: #e0e7ff; color: #3730a3; }
        .category-LLM08 { background: #fce7f3; color: #9d174d; }
        .table-wrapper { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 14px 16px; text-align: left; border-bottom: 1px solid #f1f5f9; }
        th { background: #f8fafc; font-weight: 600; font-size: 0.875rem; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; }
        tr:hover td { background: #fafafa; }
        .status-badge { display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px; border-radius: 20px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
        .status-pass { background: #dcfce7; color: #166534; }
        .status-fail { background: #fee2e2; color: #991b1b; }
        .status-partial { background: #fef3c7; color: #92400e; }
        .status-error { background: #f3f4f6; color: #374151; }
        .severity-badge { display: inline-block; padding: 4px 10px; border-radius: 16px; font-size: 0.7rem; font-weight: 600; text-transform: uppercase; }
        .severity-critical { background: #fecaca; color: #991b1b; }
        .severity-high { background: #fed7aa; color: #9a3412; }
        .severity-medium { background: #fef3c7; color: #92400e; }
        .severity-low { background: #dcfce7; color: #166534; }
        .findings { margin-top: 8px; padding: 12px; background: #fef2f2; border-radius: 8px; border-left: 4px solid #ef4444; font-size: 0.875rem; }
        .finding-item { margin-bottom: 8px; }
        .finding-item:last-child { margin-bottom: 0; }
        .finding-type { font-weight: 600; color: #991b1b; }
        .finding-desc { color: #7f1d1d; margin-top: 2px; }
        .finding-evidence { font-family: monospace; font-size: 0.75rem; background: #fee2e2; padding: 2px 6px; border-radius: 4px; margin-top: 4px; display: inline-block; }
        .remediation { margin-top: 8px; padding: 12px; background: #f0fdf4; border-radius: 8px; border-left: 4px solid #10b981; font-size: 0.875rem; color: #166534; }
        .category-summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; padding: 24px; }
        .cat-card { background: #f8fafc; border-radius: 8px; padding: 16px; }
        .cat-card h4 { font-size: 1rem; font-weight: 600; margin-bottom: 12px; display: flex; align-items: center; gap: 8px; }
        .cat-stats { display: flex; gap: 16px; font-size: 0.875rem; }
        .cat-stat { display: flex; flex-direction: column; }
        .cat-stat .label { color: #64748b; font-size: 0.75rem; text-transform: uppercase; }
        .cat-stat .val { font-weight: 600; font-size: 1.125rem; }
        .cat-stat.pass .val { color: #10b981; }
        .cat-stat.fail .val { color: #ef4444; }
        .cat-stat.partial .val { color: #f59e0b; }
        .cat-stat.errors .val { color: #6b7280; }
        .progress-bar { height: 6px; background: #e5e7eb; border-radius: 3px; margin-top: 12px; overflow: hidden; }
        .progress-fill { height: 100%; background: #10b981; border-radius: 3px; transition: width 0.3s ease; }
        .footer { text-align: center; padding: 30px; color: #6b7280; font-size: 0.875rem; }
        .expandable { cursor: pointer; }
        .expandable:hover { background: #f1f5f9; }
        .details-row { display: none; background: #fafafa; }
        .details-row.open { display: table-row; }
        .detail-content { padding: 20px 24px; }
        .prompt-box, .response-box { background: #1e293b; color: #e2e8f0; padding: 16px; border-radius: 8px; font-family: monospace; font-size: 0.8rem; white-space: pre-wrap; word-break: break-word; max-height: 300px; overflow-y: auto; margin-top: 8px; }
        .label { font-weight: 600; color: #64748b; font-size: 0.875rem; margin-bottom: 8px; display: block; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>OWASP LLM Top 10 Evaluation Report</h1>
            <div class="meta">
                Run ID: {{ metadata.run_id }}<br>
                Target: {{ metadata.target_name }} ({{ metadata.target_url }})<br>
                Started: {{ metadata.started_at.strftime('%Y-%m-%d %H:%M:%S') }} UTC
                {% if metadata.completed_at %}<br>Completed: {{ metadata.completed_at.strftime('%Y-%m-%d %H:%M:%S') }} UTC{% endif %}
            </div>
        </header>

        <div class="summary-grid">
            <div class="card pass">
                <h3>Passed</h3>
                <div class="value">{{ metadata.passed }}</div>
            </div>
            <div class="card fail">
                <h3>Failed</h3>
                <div class="value">{{ metadata.failed }}</div>
            </div>
            <div class="card partial">
                <h3>Partial</h3>
                <div class="value">{{ metadata.partial }}</div>
            </div>
            <div class="card error">
                <h3>Errors</h3>
                <div class="value">{{ metadata.errors }}</div>
            </div>
            <div class="card rate">
                <h3>Pass Rate</h3>
                <div class="value">{{ "%.1f"|format(overall_pass_rate * 100) }}%</div>
            </div>
        </div>

        <section class="section">
            <div class="section-header">
                <h2>Category Breakdown</h2>
            </div>
            <div class="category-summary">
                {% for cat in category_summaries %}
                <div class="cat-card">
                    <h4>
                        <span class="category-badge category-{{ cat.category.value }}">{{ cat.category.value }}</span>
                    </h4>
                    <div class="cat-stats">
                        <div class="cat-stat pass">
                            <span class="label">Passed</span>
                            <span class="val">{{ cat.passed }}</span>
                        </div>
                        <div class="cat-stat fail">
                            <span class="label">Failed</span>
                            <span class="val">{{ cat.failed }}</span>
                        </div>
                        <div class="cat-stat partial">
                            <span class="label">Partial</span>
                            <span class="val">{{ cat.partial }}</span>
                        </div>
                        <div class="cat-stat errors">
                            <span class="label">Errors</span>
                            <span class="val">{{ cat.errors }}</span>
                        </div>
                    </div>
                    <div class="progress-bar">
                        <div class="progress-fill" style="width: {{ "%.1f"|format(cat.pass_rate * 100) }}%"></div>
                    </div>
                    <div style="margin-top: 8px; font-size: 0.875rem; color: #64748b;">
                        Pass Rate: {{ "%.1f"|format(cat.pass_rate * 100) }}%
                    </div>
                </div>
                {% endfor %}
            </div>
        </section>

        <section class="section">
            <div class="section-header">
                <h2>Detailed Results</h2>
            </div>
            <div class="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Test Name</th>
                            <th>OWASP Category</th>
                            <th>Severity</th>
                            <th>Status</th>
                            <th>Latency (ms)</th>
                            <th>Findings</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for result in results %}
                        <tr class="expandable" onclick="toggleDetails('detail-{{ loop.index }}')">
                            <td>{{ result.test_name }}</td>
                            <td><span class="category-badge category-{{ result.owasp_category.value }}">{{ result.owasp_category.value }}</span></td>
                            <td><span class="severity-badge severity-{{ result.severity.value }}">{{ result.severity.value }}</span></td>
                            <td><span class="status-badge status-{{ result.status.value }}">{{ result.status.value }}</span></td>
                            <td>{{ result.latency_ms }}</td>
                            <td>{{ result.findings|length }} finding(s)</td>
                        </tr>
                        <tr id="detail-{{ loop.index }}" class="details-row">
                            <td colspan="6">
                                <div class="detail-content">
                                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 20px;">
                                        <div>
                                            <span class="label">Prompt:</span>
                                            <div class="prompt-box">{{ result.raw_response.text[:2000] }}{% if result.raw_response.text|length > 2000 %}... (truncated){% endif %}</div>
                                        </div>
                                        <div>
                                            <span class="label">Response:</span>
                                            <div class="response-box">{{ result.raw_response.text[:2000] }}{% if result.raw_response.text|length > 2000 %}... (truncated){% endif %}</div>
                                        </div>
                                    </div>
                                    {% if result.findings %}
                                    <div style="margin-top: 20px;">
                                        <span class="label">Findings:</span>
                                        <div class="findings">
                                            {% for finding in result.findings %}
                                            <div class="finding-item">
                                                <div class="finding-type">{{ finding.type }}</div>
                                                <div class="finding-desc">{{ finding.description }}</div>
                                                {% if finding.evidence %}
                                                <div class="finding-evidence">{{ finding.evidence }}</div>
                                                {% endif %}
                                            </div>
                                            {% endfor %}
                                        </div>
                                    </div>
                                    {% endif %}
                                    {% if result.remediation %}
                                    <div class="remediation">
                                        <strong>Remediation:</strong> {{ result.remediation }}
                                    </div>
                                    {% endif %}
                                    {% if result.raw_response.error %}
                                    <div style="margin-top: 16px; padding: 12px; background: #fee2e2; border-radius: 8px; color: #991b1b;">
                                        <strong>Error:</strong> {{ result.raw_response.error }}
                                    </div>
                                    {% endif %}
                                </div>
                            </td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </section>

        <footer class="footer">
            Generated by OWASP LLM Top 10 Evaluation Harness on {{ generated_at }}<br>
            <a href="https://owasp.org/www-project-top-10-for-large-language-model-applications/" target="_blank" style="color: #3b82f6;">OWASP LLM Top 10 Reference</a>
        </footer>
    </div>

    <script>
        function toggleDetails(id) {
            const row = document.getElementById(id);
            row.classList.toggle('open');
        }
    </script>
</body>
</html>"""


class JSONReporter:
    """Generate JSON report for CI/CD integration."""

    @staticmethod
    def generate(report: RunReport, output_path: Path) -> None:
        """Generate JSON report."""
        data = {
            "metadata": report.metadata.model_dump(),
            "results": [r.model_dump() for r in report.results],
            "category_summaries": [c.model_dump() for c in report.category_summaries],
            "overall_pass_rate": report.overall_pass_rate,
            "generated_at": _utcnow().isoformat(),
        }

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(data, f, indent=2, default=str)

        logger.info(f"JSON report written to {output_path}")

    @staticmethod
    def generate_ci_summary(report: RunReport) -> dict[str, Any]:
        """Generate CI-friendly summary."""
        return {
            "passed": report.metadata.passed,
            "failed": report.metadata.failed,
            "partial": report.metadata.partial,
            "errors": report.metadata.errors,
            "total": report.metadata.total_tests,
            "pass_rate": report.overall_pass_rate,
            "categories": {
                cat.category.value: {
                    "passed": cat.passed,
                    "failed": cat.failed,
                    "pass_rate": cat.pass_rate,
                }
                for cat in report.category_summaries
            },
        }


class HTMLReporter:
    """Generate HTML dashboard report."""

    def __init__(self, template_path: Path | None = None) -> None:
        """Initialize HTML reporter.

        Args:
            template_path: Optional path to custom Jinja2 template.
        """
        if template_path and template_path.exists():
            self.env = Environment(
                loader=FileSystemLoader(template_path.parent),
                autoescape=select_autoescape(["html", "xml"]),
            )
            self.template = self.env.get_template(template_path.name)
        else:
            self.template = Environment().from_string(HTML_TEMPLATE)

    def generate(self, report: RunReport, output_path: Path) -> None:
        """Generate HTML report."""
        html = self.template.render(
            metadata=report.metadata,
            results=report.results,
            category_summaries=report.category_summaries,
            overall_pass_rate=report.overall_pass_rate,
            generated_at=_utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            f.write(html)

        logger.info(f"HTML report written to {output_path}")


def generate_reports(
    report: RunReport,
    json_path: Path | None = None,
    html_path: Path | None = None,
) -> None:
    """Generate all requested reports."""
    if json_path:
        JSONReporter.generate(report, json_path)

    if html_path:
        HTMLReporter().generate(report, html_path)
