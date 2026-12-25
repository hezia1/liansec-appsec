"""Generate professional SRC verification reports for download (HTML format)."""

import json
from datetime import datetime

_STATUS_LABEL = {
    "已复现": "Verified", "reproduced": "Verified",
    "验证失败": "Not Reproduced", "failed": "Not Reproduced",
    "已阻断": "Blocked", "blocked": "Blocked",
    "不确定": "Uncertain", "uncertain": "Uncertain",
    "待验证": "Pending", "pending": "Pending",
    "验证中": "Verifying", "running": "Verifying",
    "任务异常": "Task Error", "task_error": "Task Error",
}


def generate_download_report(report: object, findings: list, user_name: str = "", vuln_findings_map: dict | None = None) -> str:
    """Generate an HTML-format SRC vulnerability verification report."""
    now = datetime.utcnow()
    total = len(findings)

    reproduced = sum(1 for f in findings if getattr(f, "verify_result", "") in ("已复现", "reproduced"))
    failed = sum(1 for f in findings if getattr(f, "verify_result", "") in ("验证失败", "failed"))
    blocked = sum(1 for f in findings if getattr(f, "verify_result", "") in ("已阻断", "blocked"))
    pending_count = sum(
        1 for f in findings
        if getattr(f, "verify_result", "") in ("待验证", "验证中", "不确定", "pending", "running", "uncertain", "")
    )

    rows_html = ""
    for idx, f in enumerate(findings, 1):
        severity = (getattr(f, "severity", "") or "MEDIUM").upper()
        title = getattr(f, "title", "") or f"Finding #{idx}"
        status = getattr(f, "verify_result", "pending") or "pending"
        status_label = _STATUS_LABEL.get(status, "Pending")
        description = getattr(f, "description", "") or ""
        target_url = getattr(f, "target_url", "") or ""
        vuln_type = getattr(f, "vuln_type", "") or ""

        # Test case
        tc = {}
        test_case_raw = getattr(f, "test_case", None)
        if isinstance(test_case_raw, str):
            try:
                tc = json.loads(test_case_raw)
            except (json.JSONDecodeError, ValueError):
                pass
        elif isinstance(test_case_raw, dict):
            tc = test_case_raw

        steps_html = ""
        steps = tc.get("steps", [])
        if steps and isinstance(steps, list):
            steps_items = "".join(f"<li>{s}</li>" for s in steps)
            steps_html = f"<div class='test-steps'><h4>Test Steps</h4><ol>{steps_items}</ol></div>"

        expected_html = ""
        expected = tc.get("expected_result", "")
        if expected:
            expected_html = f"<div class='expected'><h4>Expected Result</h4><p>{expected}</p></div>"

        tools = tc.get("tools_hint", "")
        tools_html = f"<p class='tools'><strong>Tools:</strong> {tools}</p>" if tools else ""

        auth_html = ""
        auth_type = getattr(f, "test_auth_type", None)
        if auth_type:
            auth_html = f"<p class='auth'><strong>Auth:</strong> {auth_type}</p>"

        # Evidence / PoC from VulnTest findings
        evidence_html = ""
        vf_list = (vuln_findings_map or {}).get(f.id, [])
        if vf_list:
            evidence_items = ""
            for vf_idx, vf in enumerate(vf_list, 1):
                vf_title = vf.get("title", "")
                vf_severity = (vf.get("severity", "") or "").upper()
                vf_desc = vf.get("description", "") or ""
                vf_evidence = vf.get("evidence", "") or ""
                vf_recommendation = vf.get("recommendation", "") or ""
                vf_verified = vf.get("verified", False)
                evidence_files = vf.get("evidence_files", "")
                verified_badge = '<span class="verified-badge">Verified</span>' if vf_verified else ''

                evidence_items += f"""
                <div class="evidence-item">
                    <div class="evidence-header">
                        <span class="severity severity-{vf_severity.lower()}">{vf_severity}</span>
                        <strong>{vf_title}</strong>
                        {verified_badge}
                    </div>"""
                if vf_desc:
                    evidence_items += f'<div class="evidence-desc"><h4>Finding Details</h4><pre>{vf_desc}</pre></div>'
                if vf_evidence:
                    evidence_items += f'<div class="evidence-poc"><h4>Evidence / PoC</h4><pre>{vf_evidence}</pre></div>'
                if evidence_files:
                    try:
                        ef_list = json.loads(evidence_files) if isinstance(evidence_files, str) else evidence_files
                        if ef_list:
                            evidence_items += '<div class="evidence-files"><h4>Evidence Files</h4><ul>' + ''.join(f'<li>{ef}</li>' for ef in ef_list) + '</ul></div>'
                    except (json.JSONDecodeError, ValueError):
                        pass
                if vf_recommendation:
                    evidence_items += f'<div class="evidence-recommendation"><h4>Recommendation</h4><p>{vf_recommendation}</p></div>'
                evidence_items += "</div>"

            evidence_html = f"""
                <div class="verification-section">
                    <h3>Verification Results</h3>
                    {evidence_items}
                </div>"""

        rows_html += f"""
        <div class="finding">
            <div class="finding-header">
                <span class="finding-index">#{idx}</span>
                <span class="severity severity-{severity.lower()}">{severity}</span>
                <span class="finding-title">{title}</span>
                <span class="status status-{status}">{status_label}</span>
            </div>
            <div class="finding-body">
                <div class="meta">
                    {f'<p><strong>Type:</strong> {vuln_type}</p>' if vuln_type else ''}
                    {f'<p><strong>Target:</strong> <code>{target_url}</code></p>' if target_url else ''}
                    {auth_html}
                </div>
                <div class="description">
                    <h4>Description (from Original Report)</h4>
                    <p>{description or 'No description provided.'}</p>
                </div>
                {evidence_html}
                {steps_html}
                {tools_html}
                {expected_html}
            </div>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SRC Verification Report</title>
<style>
  :root {{
    --bg: #f5f5f5;
    --card-bg: #ffffff;
    --text: #262626;
    --text-secondary: #8c8c8c;
    --border: #f0f0f0;
    --primary: #1677ff;
    --success: #52c41a;
    --error: #ff4d4f;
    --warning: #faad14;
    --processing: #1677ff;
    --critical: #ff4d4f;
    --high: #ff7a45;
    --medium: #faad14;
    --low: #52c41a;
    --info: #1677ff;
    --radius: 8px;
  }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    padding: 24px;
  }}
  .container {{ max-width: 960px; margin: 0 auto; }}
  .header {{
    background: var(--card-bg);
    border-radius: var(--radius);
    padding: 32px;
    margin-bottom: 16px;
    border: 1px solid var(--border);
  }}
  .header h1 {{ font-size: 24px; font-weight: 600; margin-bottom: 16px; color: var(--text); }}
  .header .meta {{ display: flex; flex-wrap: wrap; gap: 24px; color: var(--text-secondary); font-size: 14px; }}
  .header .meta span {{ display: flex; align-items: center; gap: 6px; }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .stat-card {{
    background: var(--card-bg);
    border-radius: var(--radius);
    padding: 20px;
    text-align: center;
    border: 1px solid var(--border);
  }}
  .stat-card .num {{ font-size: 32px; font-weight: 700; }}
  .stat-card .label {{ font-size: 13px; color: var(--text-secondary); margin-top: 4px; }}
  .stat-total .num {{ color: var(--text); }}
  .stat-reproduced .num {{ color: var(--success); }}
  .stat-failed .num {{ color: var(--error); }}
  .stat-blocked .num {{ color: var(--warning); }}
  .stat-pending .num {{ color: var(--text-secondary); }}
  .finding {{
    background: var(--card-bg);
    border-radius: var(--radius);
    margin-bottom: 12px;
    border: 1px solid var(--border);
    overflow: hidden;
  }}
  .finding-header {{
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
  }}
  .finding-index {{ font-size: 12px; color: var(--text-secondary); min-width: 28px; }}
  .severity {{
    padding: 2px 10px;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 600;
    color: #fff;
    white-space: nowrap;
  }}
  .severity-critical {{ background: var(--critical); }}
  .severity-high {{ background: var(--high); }}
  .severity-medium {{ background: var(--medium); color: #262626; }}
  .severity-low {{ background: var(--low); }}
  .severity-info {{ background: var(--info); }}
  .finding-title {{ flex: 1; font-weight: 500; font-size: 15px; }}
  .status {{
    padding: 2px 10px;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
  }}
  .status-reproduced {{ color: var(--success); background: #f6ffed; border: 1px solid #b7eb8f; }}
  .status-failed {{ color: var(--error); background: #fff2f0; border: 1px solid #ffccc7; }}
  .status-blocked {{ color: #d48806; background: #fffbe6; border: 1px solid #ffe58f; }}
  .status-pending {{ color: var(--text-secondary); background: #fafafa; border: 1px solid #d9d9d9; }}
  .status-running {{ color: var(--processing); background: #e6f4ff; border: 1px solid #91caff; }}
  .finding-body {{ padding: 20px; }}
  .finding-body h4 {{ font-size: 14px; font-weight: 600; margin-bottom: 8px; color: var(--text); }}
  .finding-body .meta {{ margin-bottom: 16px; font-size: 13px; color: var(--text-secondary); }}
  .finding-body .meta p {{ margin-bottom: 4px; }}
  .finding-body .meta code {{
    background: #f5f5f5;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 12px;
    word-break: break-all;
  }}
  .finding-body .description {{ margin-bottom: 16px; }}
  .finding-body .description p {{ font-size: 14px; color: var(--text); }}
  .test-steps {{ margin-bottom: 16px; }}
  .test-steps ol {{ padding-left: 20px; margin-top: 8px; }}
  .test-steps li {{ margin-bottom: 6px; font-size: 14px; }}
  .expected {{ margin-bottom: 16px; background: #f6ffed; padding: 12px 16px; border-radius: var(--radius); border: 1px solid #b7eb8f; }}
  .tools, .auth {{ font-size: 13px; color: var(--text-secondary); margin-top: 8px; }}
  .verification-section {{ margin: 16px 0; padding: 16px; background: #f6ffed; border-radius: var(--radius); border: 1px solid #b7eb8f; }}
  .verification-section h3 {{ font-size: 15px; color: var(--success); margin-bottom: 12px; }}
  .evidence-item {{ padding: 12px; margin-bottom: 10px; background: #fff; border-radius: 6px; border: 1px solid #d9f7be; }}
  .evidence-item:last-child {{ margin-bottom: 0; }}
  .evidence-header {{ display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }}
  .verified-badge {{ font-size: 11px; padding: 1px 8px; border-radius: 3px; color: var(--success); background: #f6ffed; border: 1px solid #b7eb8f; font-weight: 600; }}
  .evidence-desc pre, .evidence-poc pre {{ white-space: pre-wrap; font-size: 13px; background: #fafafa; padding: 10px; border-radius: 4px; border: 1px solid #f0f0f0; line-height: 1.7; margin-top: 4px; }}
  .evidence-desc h4, .evidence-poc h4, .evidence-files h4, .evidence-recommendation h4 {{ font-size: 12px; color: var(--text-secondary); margin-bottom: 4px; margin-top: 8px; }}
  .evidence-files ul {{ margin: 4px 0 0 18px; font-size: 13px; }}
  .evidence-recommendation p {{ font-size: 13px; margin-top: 4px; }}
  .footer {{
    text-align: center;
    padding: 24px;
    color: var(--text-secondary);
    font-size: 13px;
  }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .finding {{ break-inside: avoid; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>SRC Vulnerability Verification Report</h1>
    <div class="meta">
      <span>Report: {getattr(report, 'filename', 'N/A')}</span>
      <span>Verifier: {user_name or 'N/A'}</span>
      <span>Date: {now.strftime('%Y-%m-%d %H:%M')} UTC</span>
    </div>
  </div>

  <div class="stats">
    <div class="stat-card stat-total"><div class="num">{total}</div><div class="label">Total</div></div>
    <div class="stat-card stat-reproduced"><div class="num">{reproduced}</div><div class="label">Verified</div></div>
    <div class="stat-card stat-failed"><div class="num">{failed}</div><div class="label">Not Reproduced</div></div>
    <div class="stat-card stat-blocked"><div class="num">{blocked}</div><div class="label">Blocked</div></div>
    <div class="stat-card stat-pending"><div class="num">{pending_count}</div><div class="label">Pending</div></div>
  </div>

  {rows_html}

  <div class="footer">
    <p>Generated by LianSec SRC Verification System &mdash; {now.strftime('%Y-%m-%d %H:%M:%S')} UTC</p>
  </div>
</div>
</body>
</html>"""
