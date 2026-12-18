import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
"""HTML report generation and export service for NetDoctor analysis results.

Owner: Wahid
"""

import html
import pathlib
import time
from typing import Union

import config
from engine.exceptions import ReportExportError
from engine.models import AnalysisResult
from service.training_service import load_summary

logger = config.get_logger(__name__)


def export_html_report(
    result: AnalysisResult,
    out_path: Union[str, pathlib.Path],
) -> pathlib.Path:
    """Generate a self-contained, professional HTML report from an AnalysisResult.

    Renders executive metrics, detected anomalies, security threats, explanations,
    and mitigation ACL rules into a styled offline document.

    Args:
        result: AnalysisResult instance containing processed telemetry.
        out_path: Filesystem path or filename for the exported HTML document.

    Returns:
        pathlib.Path pointing to the written HTML file.

    Raises:
        ReportExportError: If the report file cannot be created or written.
    """
    dest = pathlib.Path(out_path).resolve()
    logger.info("Exporting HTML report to: %s", dest)

    try:
        dest.parent.mkdir(parents=True, exist_ok=True)

        # Build findings rows
        finding_rows = []
        for f in result.findings:
            badge_color = {
                "HIGH": "#ef4444",
                "MEDIUM": "#f59e0b",
                "LOW": "#3b82f6",
            }.get(f.severity, "#6b7280")
            finding_rows.append(
                f"""
                <tr>
                    <td><code>{html.escape(f.finding_id)}</code></td>
                    <td><strong>{html.escape(f.category)}</strong></td>
                    <td><span style="background-color: {badge_color}; color: #fff; padding: 2px 8px; border-radius: 4px; font-weight: bold;">{html.escape(f.severity)}</span></td>
                    <td>{f.confidence * 100:.1f}%</td>
                    <td><code>{html.escape(f.source_ip or 'N/A')}</code></td>
                    <td>{html.escape(f.explanation)}</td>
                </tr>
                """
            )

        # Build ACL rows
        acl_blocks = []
        for acl in result.acl_recommendations:
            rule_text = "\n".join(html.escape(r) for r in acl.rules)
            acl_blocks.append(
                f"""
                <div class="card">
                    <h4>Mitigation for {html.escape(acl.finding_id)}</h4>
                    <p><em>{html.escape(acl.note)}</em></p>
                    <pre><code>{rule_text}</code></pre>
                    <p style="color: #f59e0b; font-size: 0.9em;"><strong>Warning:</strong> {html.escape(acl.warning)}</p>
                </div>
                """
            )

        ml_meta = result.summary.get("ml") or {}
        ml_status = str(ml_meta.get("status", result.summary.get("ml_status", "not_trained")))
        ml_thr = ml_meta.get("threshold")
        ml_thr_str = f"{float(ml_thr):.4f}" if ml_thr is not None else "N/A"
        ml_anom_win = ml_meta.get("anomalous_windows", sum(1 for w in result.windows if w.is_anomaly))
        ml_rule_dedup = ml_meta.get("explained_by_rules", 0)
        ml_ver = str(ml_meta.get("model_version") or "N/A")

        anom_rows = []
        for f in result.findings:
            if f.category != "ANOMALY":
                continue
            anom_rows.append(
                f"""
                <tr>
                    <td><code>{html.escape(f.finding_id)}</code></td>
                    <td><strong>{html.escape(f.severity)}</strong></td>
                    <td>{f.confidence * 100:.1f}%</td>
                    <td>{f.start_ts:.1f}s – {f.end_ts:.1f}s</td>
                    <td>{html.escape(f.explanation)}</td>
                </tr>
                """
            )

        eval_section_html = ""
        eval_summary = load_summary()
        if eval_summary is not None:
            fs = eval_summary.get("five_seed_summary", {})
            if_s = fs.get("isolation_forest", {})
            bl_s = fs.get("threshold_baseline", {})
            hyb_s = fs.get("hybrid", {})
            lim_items = "".join(
                f"<li>{html.escape(str(item))}</li>" for item in eval_summary.get("limitations", [])
            )
            hybrid_row_html = ""
            if hyb_s:
                hybrid_row_html = f"""
            <tr>
                <td><strong>Hybrid (Rules OR Isolation Forest)</strong></td>
                <td>{hyb_s.get('precision', {}).get('mean', 0):.3f} ± {hyb_s.get('precision', {}).get('std', 0):.3f}</td>
                <td>{hyb_s.get('recall', {}).get('mean', 0):.3f} ± {hyb_s.get('recall', {}).get('std', 0):.3f}</td>
                <td>{hyb_s.get('f1', {}).get('mean', 0):.3f} ± {hyb_s.get('f1', {}).get('std', 0):.3f}</td>
                <td>{hyb_s.get('fpr', {}).get('mean', 0):.3f} ± {hyb_s.get('fpr', {}).get('std', 0):.3f}</td>
            </tr>
                """

            ev_section_html = ""
            ev = eval_summary.get("event_level")
            if isinstance(ev, dict) and ev:
                ev_rows = []
                for sc, er in sorted(ev.get("per_scenario", {}).items()):
                    ev_rows.append(
                        f"""
                <tr>
                    <td><code>{html.escape(str(sc))}</code></td>
                    <td>{int(er.get('events_total', 0))}</td>
                    <td>{int(er.get('events_detected', 0))}</td>
                    <td>{float(er.get('event_recall', 0.0)):.3f}</td>
                    <td>{int(er.get('events_category_correct', 0))}</td>
                    <td>{float(er.get('category_correct_rate', 0.0)):.3f}</td>
                </tr>
                        """
                    )
                fa = ev.get("false_alarms", {})
                ev_rows_str = "\n".join(ev_rows) or "<tr><td colspan='6'>No test events recorded.</td></tr>"
                ev_section_html = f"""
    <h2>End-to-End Event-Level Evaluation (Seed-42 Test Sessions)</h2>
    <p style="color: #94a3b8; font-size: 0.9rem;">
        Overlap Window: <strong>±{float(ev.get('tolerance_s', 5.0)):.0f}s</strong> |
        Overall Event Recall: <strong>{float(ev.get('event_recall', 0.0)):.3f}</strong> ({int(ev.get('events_detected', 0))}/{int(ev.get('events_total', 0))}) |
        Category-Correct Rate: <strong>{float(ev.get('category_correct_rate', 0.0)):.3f}</strong> |
        Normal Test False Alarms: <strong>{float(fa.get('findings_per_session', 0.0)):.3f}/session</strong> ({float(fa.get('findings_per_hour', 0.0)):.3f}/hr across {int(fa.get('normal_test_sessions', 0))} sessions)
    </p>
    <table>
        <thead>
            <tr>
                <th>Scenario</th>
                <th>Events</th>
                <th>Detected</th>
                <th>Event Recall</th>
                <th>Cat-Correct</th>
                <th>Category Rate</th>
            </tr>
        </thead>
        <tbody>
            {ev_rows_str}
        </tbody>
    </table>
                """

            eval_section_html = f"""
    <h2>Model Evaluation Benchmark (5-Seed Mean ± Std)</h2>
    <p style="color: #94a3b8; font-size: 0.9rem;">
        Trained Windows: <strong>{eval_summary.get('dataset', {}).get('clean_windows', 0):,}</strong> |
        Calibrated Threshold (2% Target FPR): <code>{float(eval_summary.get('threshold', 0.0)):.4f}</code> |
        Trained At: <code>{html.escape(str(eval_summary.get('trained_at', 'N/A')))}</code>
    </p>
    <table>
        <thead>
            <tr>
                <th>Model</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1-Score</th>
                <th>False Positive Rate</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td><strong>Isolation Forest</strong></td>
                <td>{if_s.get('precision', {}).get('mean', 0):.3f} ± {if_s.get('precision', {}).get('std', 0):.3f}</td>
                <td>{if_s.get('recall', {}).get('mean', 0):.3f} ± {if_s.get('recall', {}).get('std', 0):.3f}</td>
                <td>{if_s.get('f1', {}).get('mean', 0):.3f} ± {if_s.get('f1', {}).get('std', 0):.3f}</td>
                <td>{if_s.get('fpr', {}).get('mean', 0):.3f} ± {if_s.get('fpr', {}).get('std', 0):.3f}</td>
            </tr>
            <tr>
                <td><strong>Threshold Baseline</strong></td>
                <td>{bl_s.get('precision', {}).get('mean', 0):.3f} ± {bl_s.get('precision', {}).get('std', 0):.3f}</td>
                <td>{bl_s.get('recall', {}).get('mean', 0):.3f} ± {bl_s.get('recall', {}).get('std', 0):.3f}</td>
                <td>{bl_s.get('f1', {}).get('mean', 0):.3f} ± {bl_s.get('f1', {}).get('std', 0):.3f}</td>
                <td>{bl_s.get('fpr', {}).get('mean', 0):.3f} ± {bl_s.get('fpr', {}).get('std', 0):.3f}</td>
            </tr>
            {hybrid_row_html}
        </tbody>
    </table>
    {ev_section_html}
    <div class="card">
        <div class="title">Model Limitations</div>
        <ul>{lim_items}</ul>
    </div>
            """

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetDoctor Analysis Report - {html.escape(result.source_file)}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: #0f172a;
            color: #f8fafc;
            line-height: 1.6;
            margin: 0;
            padding: 30px;
        }}
        .container {{
            max-width: 1100px;
            margin: 0 auto;
        }}
        header {{
            border-bottom: 2px solid #1e293b;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        h1 {{ color: #38bdf8; margin: 0; font-size: 2.2rem; }}
        h2 {{ color: #94a3b8; border-bottom: 1px solid #334155; padding-bottom: 8px; margin-top: 40px; }}
        .grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-bottom: 30px;
        }}
        .card {{
            background: #1e293b;
            padding: 16px 20px;
            border-radius: 8px;
            border: 1px solid #334155;
        }}
        .card .title {{ font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
        .card .val {{ font-size: 1.8rem; font-weight: bold; color: #f8fafc; margin-top: 4px; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: #1e293b;
            border-radius: 8px;
            overflow: hidden;
            margin-bottom: 30px;
        }}
        th, td {{
            padding: 12px 16px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }}
        th {{
            background: #334155;
            color: #e2e8f0;
            font-size: 0.85rem;
            text-transform: uppercase;
        }}
        tr:hover {{ background: #243248; }}
        pre {{
            background: #090d16;
            padding: 12px;
            border-radius: 6px;
            overflow-x: auto;
            color: #38bdf8;
            font-family: Consolas, monospace;
        }}
        code {{ font-family: Consolas, monospace; }}
        footer {{
            margin-top: 50px;
            text-align: center;
            color: #64748b;
            font-size: 0.85rem;
            border-top: 1px solid #1e293b;
            padding-top: 20px;
        }}
        @media print {{
            body {{
                background-color: #ffffff !important;
                color: #0f172a !important;
                padding: 16px;
            }}
            header {{ border-bottom-color: #cbd5e1 !important; }}
            h1 {{ color: #0284c7 !important; }}
            h2 {{ color: #1e293b !important; border-bottom-color: #cbd5e1 !important; }}
            .card {{
                background: #f8fafc !important;
                border-color: #cbd5e1 !important;
                break-inside: avoid;
            }}
            .card .title {{ color: #475569 !important; }}
            .card .val {{ color: #0f172a !important; }}
            table {{
                background: #ffffff !important;
                border: 1px solid #cbd5e1 !important;
            }}
            th {{
                background: #e2e8f0 !important;
                color: #0f172a !important;
            }}
            td {{ border-bottom-color: #cbd5e1 !important; color: #0f172a !important; }}
            pre {{
                background: #f1f5f9 !important;
                color: #0f172a !important;
                border: 1px solid #cbd5e1;
            }}
        }}
    </style>
</head>
<body>
<div class="container">
    <header>
        <h1>NetDoctor Traffic Analysis Report</h1>
        <p style="color: #94a3b8; margin: 5px 0 0 0;">
            Source Capture: <strong>{html.escape(result.source_file)}</strong> |
            Generated: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(result.generated_at))}
        </p>
    </header>

    <h2>Executive Telemetry</h2>
    <div class="grid">
        <div class="card">
            <div class="title">Total Packets</div>
            <div class="val">{result.packets_total:,}</div>
        </div>
        <div class="card">
            <div class="title">Reconstructed Flows</div>
            <div class="val">{len(result.flows)}</div>
        </div>
        <div class="card">
            <div class="title">Time Windows</div>
            <div class="val">{len(result.windows)}</div>
        </div>
        <div class="card">
            <div class="title">Security / Fault Findings</div>
            <div class="val">{len(result.findings)}</div>
        </div>
    </div>

    <h2>ML Status</h2>
    <div class="grid">
        <div class="card">
            <div class="title">ML Detector Status</div>
            <div class="val" style="font-size: 1.3rem;">{html.escape(ml_status.upper())}</div>
        </div>
        <div class="card">
            <div class="title">Decision Threshold</div>
            <div class="val" style="font-size: 1.3rem;">{html.escape(ml_thr_str)}</div>
        </div>
        <div class="card">
            <div class="title">Anomalous Windows</div>
            <div class="val" style="font-size: 1.3rem;">{int(ml_anom_win)}</div>
        </div>
        <div class="card">
            <div class="title">Rule-Covered / Version</div>
            <div class="val" style="font-size: 1.3rem;">{int(ml_rule_dedup)} / v{html.escape(ml_ver)}</div>
        </div>
    </div>

    <h2>Anomaly Findings (ML)</h2>
    <table>
        <thead>
            <tr>
                <th>ID</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Time Span</th>
                <th>Top Deviations &amp; Explanation</th>
            </tr>
        </thead>
        <tbody>
            {"".join(anom_rows) if anom_rows else '<tr><td colspan="5">No standalone ML anomaly findings outside deterministic rules.</td></tr>'}
        </tbody>
    </table>

    {eval_section_html}

    <h2>Detected Findings & Diagnostics</h2>
    <table>
        <thead>
            <tr>
                <th>ID</th>
                <th>Category</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Source IP</th>
                <th>Root-Cause Diagnostic</th>
            </tr>
        </thead>
        <tbody>
            {"".join(finding_rows) if finding_rows else '<tr><td colspan="6">No operational faults or security threats detected in this capture.</td></tr>'}
        </tbody>
    </table>

    <h2>Recommended ACL Mitigations</h2>
    {"".join(acl_blocks) if acl_blocks else "<p>No active ACL recommendations required for this capture.</p>"}

    <footer>
        Generated by NetDoctor v{config.APP_VERSION} &bull; Explainable AI-Assisted Network Traffic Analyzer
    </footer>
</div>
</body>
</html>
"""
        dest.write_text(html_content, encoding="utf-8")
        logger.info("Report written successfully to: %s", dest)
        return dest
    except Exception as exc:
        raise ReportExportError(f"Failed to export report to {dest}: {exc}") from exc
