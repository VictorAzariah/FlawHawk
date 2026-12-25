"""
Professional HTML, DOCX, and PDF Report Generator for FlawHawk.
Supports project-level and scan/run-level reporting, embeds evidence, exact commands,
and safe screenshots inside SCREENSHOTS_DIR while strictly redacting all secrets.
"""

from __future__ import annotations

import base64
import html
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Image as RLImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import APP_NAME, APP_SUBTITLE, APP_TAGLINE, APP_VERSION, REPORTS_DIR, SCREENSHOTS_DIR, ensure_data_directories
from app.core.database import Database, row_to_dict, rows_to_dicts, utcnow_iso
from app.core.scope_engine import ScopeEngine
from app.core.security import SecretVault, redact_secrets
from app.core.severity_engine import SEVERITY_ORDER
from app.reports._logo_data import FLAWHAWK_LOGO_B64


class ReportGenerator:
    """Builds project-level or scan-level assessment bundles and exports HTML, DOCX, and PDF."""

    def __init__(self, db: Database, scope_engine: ScopeEngine, vault: SecretVault) -> None:
        self.db = db
        self.scope_engine = scope_engine
        self.vault = vault

    def _active_secrets_list(self) -> List[str]:
        out: List[str] = []
        for k in ("openrouter_api_key", "wpscan_api_key", "burp_rest_api_key"):
            val = self.vault.get_secret(k)
            if val:
                out.append(val)
        return out

    def _scrub(self, text: Any) -> str:
        return redact_secrets(str(text or ""), self._active_secrets_list())

    @staticmethod
    def _safe_screenshot_path(raw_path: str) -> Optional[Path]:
        if not raw_path:
            return None
        try:
            cand = Path(raw_path).resolve()
            if SCREENSHOTS_DIR.resolve() in cand.parents and cand.is_file() and cand.suffix.lower() in (".png", ".jpg", ".jpeg"):
                return cand
        except Exception:
            pass
        return None

    @staticmethod
    def _matches_module(f: Dict[str, Any], module: Optional[str]) -> bool:
        mod = (module or "").strip().lower()
        if not mod or mod in ("combined", "all"):
            return True
        cat = str(f.get("finding_category") or "").strip().lower()
        svc = str(f.get("service") or "").lower()
        tool = str(f.get("detection_tool") or "").lower()
        if mod == "web":
            return cat in ("web", "web_js", "web_sqli") or (not cat and svc == "http/https")
        if mod == "api":
            return cat == "api" or (not cat and (svc == "api" or "offat" in tool or "api_assessor" in tool or "kiterunner" in tool))
        if mod == "network":
            return cat == "network" or (not cat and ("network_assessor" in tool or "version_intel" in tool or "nmap" in tool))
        if mod == "cloud":
            return cat == "cloud" or (not cat and ("trivy" in tool or "cloud" in tool))
        if mod == "redteam":
            return cat in ("redteam", "redteam_ad") or (not cat and ("bloodhound" in tool or "dns_audit" in tool or "endpoint" in tool))
        return cat == mod

    async def capture_authorized_screenshot(
        self,
        project_id: str,
        url: str,
        *,
        finding_id: str = "",
    ) -> Dict[str, Any]:
        ensure_data_directories()
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return {"captured": False, "screenshot_path": "", "reason": "Playwright not installed in this environment; screenshot skipped."}

        out_path = (SCREENSHOTS_DIR / f"evidence_{project_id}_{uuid.uuid4().hex[:8]}.png").resolve()
        try:
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    page = await browser.new_page(viewport={"width": 1280, "height": 800}, ignore_https_errors=False)
                    await page.goto(url, wait_until="domcontentloaded", timeout=12000)
                    await page.screenshot(path=str(out_path), full_page=False)
                finally:
                    await browser.close()
        except Exception as exc:
            return {"captured": False, "screenshot_path": "", "reason": f"Screenshot capture skipped ({self._scrub(str(exc))})."}

        if finding_id:
            with self.db.connection() as conn:
                conn.execute("UPDATE findings SET screenshot_path = ?, updated_at = ? WHERE id = ? AND project_id = ?", (str(out_path), utcnow_iso(), finding_id, project_id))
        return {"captured": True, "screenshot_path": str(out_path), "reason": ""}

    def gather_project_bundle(self, project_id: str, run_id: Optional[str] = None, module: Optional[str] = None) -> Dict[str, Any]:
        with self.db.connection() as conn:
            project = row_to_dict(conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone())
            if not project:
                raise ValueError(f"Project not found: {project_id}")
            assets = rows_to_dicts(conn.execute("SELECT * FROM assets WHERE project_id = ? ORDER BY asset_type, value", (project_id,)).fetchall())
            if run_id:
                findings = rows_to_dicts(conn.execute("SELECT * FROM findings WHERE project_id = ? AND assessment_run_id = ?", (project_id, run_id)).fetchall())
                runs = rows_to_dicts(conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? AND id = ?", (project_id, run_id)).fetchall())
            else:
                findings = rows_to_dicts(conn.execute("SELECT * FROM findings WHERE project_id = ?", (project_id,)).fetchall())
                runs = rows_to_dicts(conn.execute("SELECT * FROM assessment_runs WHERE project_id = ? ORDER BY started_at DESC", (project_id,)).fetchall())
            tasks = rows_to_dicts(conn.execute("SELECT * FROM tasks WHERE project_id = ? ORDER BY created_at DESC LIMIT 100", (project_id,)).fetchall())
            evidence_rows = rows_to_dicts(conn.execute("SELECT * FROM evidence_artifacts WHERE project_id = ? ORDER BY created_at DESC LIMIT 50", (project_id,)).fetchall())

        findings = [f for f in findings if self._matches_module(f, module)]
        scope = self.scope_engine.get_scope(project_id)
        settings = self.db.get_setting("global_settings", {}) or {}
        org_name = self._scrub(settings.get("report_organization", "FlawHawk Security Assessment"))

        findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 0), reverse=True)
        sev_counts = {k: 0 for k in ("critical", "high", "medium", "low", "informational")}
        for f in findings:
            sev = f["severity"].lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        clean_findings = []
        for f in findings:
            refs = json.loads(f.get("references_json") or "[]")
            sc_path = self._safe_screenshot_path(f.get("screenshot_path", ""))
            clean_findings.append({
                "id": f["id"],
                "title": self._scrub(f["title"]),
                "severity": f["severity"],
                "confidence": f["confidence"],
                "likelihood": f.get("likelihood") or "medium",
                "verification_status": f["verification_status"],
                "asset": self._scrub(f["asset"]),
                "ip_address": self._scrub(f["ip_address"]),
                "domain": self._scrub(f["domain"]),
                "port": f["port"],
                "service": self._scrub(f["service"]),
                "cve": self._scrub(f["cve"]),
                "cwe": self._scrub(f["cwe"]),
                "cvss": f.get("cvss"),
                "owasp_category": self._scrub(f.get("owasp_category", "")),
                "evidence": self._scrub(f["evidence"]),
                "raw_output": self._scrub(f.get("raw_output", "")),
                "screenshot_path": str(sc_path) if sc_path else "",
                "affected_endpoint": self._scrub(f["affected_endpoint"]),
                "description": self._scrub(f["description"]),
                "technical_impact": self._scrub(f.get("technical_impact", "")),
                "reproduction_summary": self._scrub(f.get("reproduction_summary", "")),
                "evidence_source_type": self._scrub(f.get("evidence_source_type") or "scanner_detected"),
                "http_request_excerpt": self._scrub(f.get("http_request_excerpt", "")),
                "http_response_excerpt": self._scrub(f.get("http_response_excerpt", "")),
                "finding_category": self._scrub(f.get("finding_category", "")),
                "recommended_fix": self._scrub(f["recommended_fix"]),
                "detection_tool": self._scrub(f["detection_tool"]),
                "tool_version": self._scrub(f.get("tool_version", "")),
                "detection_timestamp": f["detection_timestamp"],
                "assessment_method": self._scrub(f["assessment_method"]),
                "references": [self._scrub(r) for r in refs],
            })

        clean_tasks = [
            {
                "id": t["id"],
                "mode": t["mode"],
                "target": self._scrub(t["target"]),
                "tool": self._scrub(t["tool"]),
                "tool_version": self._scrub(t["tool_version"]),
                "status": t["status"],
                "executed_command": self._scrub(t["executed_command"]),
                "started_at": t["started_at"] or "",
                "finished_at": t["finished_at"] or "",
                "stdout_tail": self._scrub(t["stdout_tail"]),
            }
            for t in tasks
        ]

        return {
            "generated_at": utcnow_iso(),
            "generator": f"{APP_NAME} v{APP_VERSION}",
            "organization": org_name,
            "run_filter": run_id or "All Runs",
            "module_filter": module or "combined",
            "project": {
                "id": project["id"],
                "name": self._scrub(project["name"]),
                "description": self._scrub(project["description"]),
                "notes": self._scrub(project["notes"]),
                "created_at": project["created_at"],
            },
            "scope": {
                "authorized_ips": scope.authorized_ips,
                "authorized_cidrs": scope.authorized_cidrs,
                "authorized_domains": scope.authorized_domains,
                "excluded_ips": scope.excluded_ips,
                "excluded_domains": scope.excluded_domains,
                "rate_limit_rps": scope.rate_limit_rps,
                "max_concurrent_targets": scope.max_concurrent_targets,
                "authorization_notes": self._scrub(scope.authorization_notes),
            },
            "summary": {
                "total_assets": len(assets),
                "total_findings": len(clean_findings),
                "severity_distribution": sev_counts,
                "runs_count": len(runs),
                "assessment_dates": [r["started_at"] for r in runs[:10]],
            },
            "assets": [
                {
                    "asset_type": a["asset_type"],
                    "value": self._scrub(a["value"]),
                    "ip_address": self._scrub(a["ip_address"]),
                    "domain": self._scrub(a["domain"]),
                    "port": a["port"],
                    "protocol": a["protocol"],
                    "service_name": self._scrub(a["service_name"]),
                    "service_version": self._scrub(a["service_version"]),
                    "url": self._scrub(a["url"]),
                    "verification_status": a["verification_status"],
                }
                for a in assets
            ],
            "findings": clean_findings,
            "tasks": clean_tasks,
            "evidence_artifacts": evidence_rows,
        }

    def generate_html(self, project_id: str, output_path: Optional[Path] = None, run_id: Optional[str] = None, module: Optional[str] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id, run_id=run_id, module=module)
        mod_sfx = f"_{module}" if module and module != "combined" else ""
        suffix = f"_{run_id}" if run_id else ""
        out = output_path or (REPORTS_DIR / f"flawhawk_report_{project_id}{mod_sfx}{suffix}.html")

        sev = data["summary"]["severity_distribution"]
        findings_html = ""
        for f in data["findings"]:
            refs_html = "".join(f"<li>{html.escape(r)}</li>" for r in f["references"])
            img_html = ""
            if f["screenshot_path"] and Path(f["screenshot_path"]).is_file():
                b64 = base64.b64encode(Path(f["screenshot_path"]).read_bytes()).decode("ascii")
                img_html = f'<div class="screenshot"><img src="data:image/png;base64,{b64}" alt="Finding Evidence"/></div>'
            http_ex = ""
            if f["http_request_excerpt"] or f["http_response_excerpt"]:
                http_ex = f"""<pre class="evidence">REQUEST EXCERPT:\n{html.escape(f['http_request_excerpt'] or '-')}\n\nRESPONSE EXCERPT:\n{html.escape(f['http_response_excerpt'] or '-')}</pre>"""
            repro_html = f"<p><strong>Safe Reproduction / Validation:</strong> {html.escape(f['reproduction_summary'])}</p>" if f.get("reproduction_summary") else ""
            cvss_str = str(f["cvss"]) if f.get("cvss") is not None else "N/A"
            findings_html += f"""
            <div class="finding-card sev-{html.escape(f['severity'])}">
              <div class="finding-header">
                <span class="badge badge-{html.escape(f['severity'])}">{html.escape(f['severity'].upper())}</span>
                <h3>{html.escape(f['title'])}</h3>
              </div>
              <p><strong>Asset:</strong> {html.escape(f['asset'])} | <strong>Endpoint:</strong> {html.escape(f['affected_endpoint'] or 'N/A')} | <strong>Port/Service:</strong> {html.escape(str(f['port'] or '-'))} / {html.escape(f['service'] or '-')}</p>
              <p><strong>Tool:</strong> {html.escape(f['detection_tool'])} {html.escape(f['tool_version'])} | <strong>Source Class:</strong> {html.escape(f['evidence_source_type'])} | <strong>Confidence:</strong> {html.escape(f['confidence'])} | <strong>Likelihood:</strong> {html.escape(f['likelihood'])} | <strong>CVSS:</strong> {html.escape(cvss_str)} | <strong>Status:</strong> {html.escape(f['verification_status'])}</p>
              <p><strong>Identifiers:</strong> OWASP={html.escape(f['owasp_category'] or '-')} | CWE={html.escape(f['cwe'] or '-')} | CVE={html.escape(f['cve'] or '-')}</p>
              <p><strong>Command / Method:</strong> <code>{html.escape(f['assessment_method'] or '-')}</code></p>
              <p><strong>Summary & Technical Impact:</strong> {html.escape(f['technical_impact'] or f['description'])}</p>
              <pre class="evidence">{html.escape(f['evidence'] or 'No raw evidence recorded.')}</pre>
              {http_ex}
              {repro_html}
              {img_html}
              <p><strong>Recommended Remediation:</strong> {html.escape(f['recommended_fix'] or 'Review and harden affected configuration.')}</p>
              {f'<ul>{refs_html}</ul>' if refs_html else ''}
            </div>
            """

        assets_rows = "".join(
            f"<tr><td>{html.escape(a['asset_type'])}</td><td>{html.escape(a['value'])}</td><td>{html.escape(str(a['port'] or '-'))}</td><td>{html.escape(a['service_name'] or '-')}</td><td>{html.escape(a['service_version'] or '-')}</td><td>{html.escape(a['verification_status'])}</td></tr>"
            for a in data["assets"]
        )
        tasks_rows = "".join(
            f"<tr><td>{html.escape(t['id'])}</td><td>{html.escape(t['mode'])}</td><td>{html.escape(t['tool'])}</td><td>{html.escape(t['tool_version'] or '-')}</td><td>{html.escape(t['status'])}</td><td><code>{html.escape(t['executed_command'] or '-')}</code></td></tr>"
            for t in data["tasks"]
        )
        appendices_html = "".join(
            f"<div class='appendix-block'><strong>{html.escape(t['id'])} ({html.escape(t['target'])})</strong> [{html.escape(t['started_at'])}]<pre>{html.escape((t['stdout_tail'] or '')[-1500:])}</pre></div>"
            for t in data["tasks"][:15] if t["stdout_tail"]
        )

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>FlawHawk Security Assessment Report — {html.escape(data['project']['name'])}</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #070c18; color: #e2e8f0; margin: 0; padding: 36px; line-height: 1.55; }}
  .container {{ max-width: 1100px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 36px; }}
  h1, h2, h3 {{ color: #f8fafc; }}
  .subtitle {{ color: #94a3b8; margin-top: -10px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 12px; margin: 20px 0; }}
  .kpi {{ background: #070c18; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; text-align: center; }}
  .kpi .num {{ font-size: 24px; font-weight: 700; color: #38bdf8; }}
  .kpi .lbl {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0 28px; font-size: 13px; }}
  th, td {{ border: 1px solid #1e293b; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #070c18; color: #cbd5e1; }}
  .finding-card {{ background: #070c18; border: 1px solid #1e293b; border-left: 4px solid #64748b; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
  .sev-critical {{ border-left-color: #ef4444; }}
  .sev-high {{ border-left-color: #f97316; }}
  .sev-medium {{ border-left-color: #eab308; }}
  .sev-low {{ border-left-color: #38bdf8; }}
  .sev-informational {{ border-left-color: #64748b; }}
  .finding-header {{ display: flex; align-items: center; gap: 10px; }}
  .badge {{ padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #713f12; color: #fef08a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .badge-informational {{ background: #334155; color: #e2e8f0; }}
  pre {{ background: #04070f; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; color: #cbd5e1; white-space: pre-wrap; }}
  .screenshot img {{ max-width: 100%; border-radius: 6px; margin: 8px 0; border: 1px solid #1e293b; }}
  .appendix-block {{ margin-bottom: 16px; }}
</style>
</head>
<body>
<div class="container">
  <div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">
    <img width="44" height="44" src="data:image/png;base64,{FLAWHAWK_LOGO_B64}" alt="FlawHawk" aria-label="FlawHawk" style="border-radius:10px;display:block"/>
    <h1 style="margin:0">{html.escape(APP_NAME)} Security Assessment Report</h1>
  </div>
  <p class="subtitle">{html.escape(APP_SUBTITLE)} &bull; {html.escape(APP_TAGLINE)} &bull; {html.escape(data['organization'])} &bull; Scope Filter: {html.escape(data['run_filter'])} &bull; Generated {html.escape(data['generated_at'])}</p>

  <h2>1. Executive Summary & Scope</h2>
  <p><strong>Project:</strong> {html.escape(data['project']['name'])}<br/>
  <strong>Description:</strong> {html.escape(data['project']['description'] or 'Authorized VAPT & attack surface assessment.')}<br/>
  <strong>Authorized IPs:</strong> {html.escape(', '.join(data['scope']['authorized_ips']) or 'None')} | <strong>CIDRs:</strong> {html.escape(', '.join(data['scope']['authorized_cidrs']) or 'None')} | <strong>Domains:</strong> {html.escape(', '.join(data['scope']['authorized_domains']) or 'None')}<br/>
  <strong>Exclusions:</strong> {html.escape(', '.join(data['scope']['excluded_ips'] + data['scope']['excluded_domains']) or 'None')}<br/>
  <strong>Rate Controls:</strong> {data['scope']['rate_limit_rps']} req/s (max concurrent targets: {data['scope']['max_concurrent_targets']})</p>

  <div class="kpi-grid">
    <div class="kpi"><div class="num">{data['summary']['total_assets']}</div><div class="lbl">Assets</div></div>
    <div class="kpi"><div class="num">{data['summary']['total_findings']}</div><div class="lbl">Findings</div></div>
    <div class="kpi"><div class="num">{sev['critical']}</div><div class="lbl">Critical</div></div>
    <div class="kpi"><div class="num">{sev['high']}</div><div class="lbl">High</div></div>
    <div class="kpi"><div class="num">{sev['medium']}</div><div class="lbl">Medium</div></div>
    <div class="kpi"><div class="num">{sev['low'] + sev['informational']}</div><div class="lbl">Low / Info</div></div>
  </div>

  <h2>2. Detailed Technical Findings</h2>
  {findings_html or '<p>No security findings recorded for this selection.</p>'}

  <h2>3. Assets Assessed</h2>
  <table>
    <thead><tr><th>Type</th><th>Asset</th><th>Port</th><th>Service</th><th>Version</th><th>Scope Status</th></tr></thead>
    <tbody>{assets_rows or '<tr><td colspan="6">No assets recorded.</td></tr>'}</tbody>
  </table>

  <h2>4. Methodology, Tools Used & Limitations</h2>
  <p>Assessments followed FlawHawk deterministic scope validation, conservative rate limits, non-destructive service posture checks, and rule-based severity evaluation. Automated password brute-forcing and exploitation payloads are excluded by policy; secrets are redacted prior to export.</p>
  <table>
    <thead><tr><th>Task ID</th><th>Mode</th><th>Tool</th><th>Version</th><th>Status</th><th>Command Executed</th></tr></thead>
    <tbody>{tasks_rows or '<tr><td colspan="6">No tasks executed yet.</td></tr>'}</tbody>
  </table>

  <h2>5. Appendix — Raw Output Excerpts</h2>
  {appendices_html or '<p>No raw scan excerpts recorded.</p>'}
</div>
</body>
</html>"""
        out.write_text(html_doc, encoding="utf-8")
        return out

    def generate_docx(self, project_id: str, output_path: Optional[Path] = None, run_id: Optional[str] = None, module: Optional[str] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id, run_id=run_id, module=module)
        mod_sfx = f"_{module}" if module and module != "combined" else ""
        suffix = f"_{run_id}" if run_id else ""
        out = output_path or (REPORTS_DIR / f"flawhawk_report_{project_id}{mod_sfx}{suffix}.docx")

        doc = Document()
        doc.add_heading(f"{APP_NAME} Security Assessment Report ({data['module_filter'].upper()})", level=0)
        p_sub = doc.add_paragraph(f"{APP_TAGLINE} | {data['organization']} | Generated: {data['generated_at']}")
        p_sub.runs[0].font.color.rgb = RGBColor(100, 116, 139)

        doc.add_heading("1. Executive Summary & Scope", level=1)
        doc.add_paragraph(f"Project: {data['project']['name']} (Module: {data['module_filter']} | Filter: {data['run_filter']})")
        doc.add_paragraph(f"Description: {data['project']['description'] or 'Authorized security assessment.'}")
        sev = data["summary"]["severity_distribution"]
        doc.add_paragraph(
            f"Assets: {data['summary']['total_assets']} | Findings: {data['summary']['total_findings']} "
            f"(Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']}, Info: {sev['informational']})"
        )
        doc.add_paragraph(
            f"Scope IPs: {', '.join(data['scope']['authorized_ips']) or 'None'} | "
            f"CIDRs: {', '.join(data['scope']['authorized_cidrs']) or 'None'} | "
            f"Domains: {', '.join(data['scope']['authorized_domains']) or 'None'}"
        )

        doc.add_heading("2. Detailed Technical Findings", level=1)
        if not data["findings"]:
            doc.add_paragraph("No security findings recorded.")
        for idx, f in enumerate(data["findings"], 1):
            doc.add_heading(f"{idx}. [{f['severity'].upper()}] {f['title']}", level=2)
            cvss_str = str(f["cvss"]) if f.get("cvss") is not None else "N/A"
            doc.add_paragraph(
                f"Asset: {f['asset']} | Endpoint: {f['affected_endpoint'] or 'N/A'} | "
                f"Port/Service: {f['port'] or '-'} / {f['service'] or '-'} | Tool: {f['detection_tool']} {f['tool_version']} | "
                f"Source Class: {f['evidence_source_type']} | Confidence: {f['confidence']} | Likelihood: {f['likelihood']} | CVSS: {cvss_str} | "
                f"OWASP: {f['owasp_category'] or '-'} | CWE: {f['cwe'] or '-'} | CVE: {f['cve'] or '-'}"
            )
            doc.add_paragraph(f"Command/Method: {f['assessment_method'] or '-'}")
            doc.add_paragraph(f"Summary & Impact: {f['technical_impact'] or f['description']}")
            doc.add_paragraph(f"Evidence: {f['evidence'] or 'N/A'}")
            if f["http_request_excerpt"] or f["http_response_excerpt"]:
                doc.add_paragraph(f"HTTP Request/Response Excerpt:\n{f['http_request_excerpt']}\n{f['http_response_excerpt']}")
            if f.get("reproduction_summary"):
                doc.add_paragraph(f"Safe Reproduction Summary: {f['reproduction_summary']}")
            if f["screenshot_path"] and Path(f["screenshot_path"]).is_file():
                doc.add_picture(f["screenshot_path"], width=Inches(5.5))
            doc.add_paragraph(f"Recommended Remediation: {f['recommended_fix'] or 'Review configuration.'}")
            if f["references"]:
                doc.add_paragraph("References: " + ", ".join(f["references"][:5]))

        doc.add_heading("3. Assets Assessed", level=1)
        table = doc.add_table(rows=1, cols=5)
        table.style = "Table Grid"
        hdr = table.rows[0].cells
        hdr[0].text, hdr[1].text, hdr[2].text, hdr[3].text, hdr[4].text = "Type", "Asset", "Port", "Service", "Status"
        for a in data["assets"]:
            row_cells = table.add_row().cells
            row_cells[0].text = str(a["asset_type"])
            row_cells[1].text = str(a["value"])
            row_cells[2].text = str(a["port"] or "-")
            row_cells[3].text = f"{a['service_name']} {a['service_version']}".strip() or "-"
            row_cells[4].text = str(a["verification_status"])

        doc.add_heading("4. Methodology & Limitations", level=1)
        doc.add_paragraph(
            f"Rate Limit: {data['scope']['rate_limit_rps']} req/s | Max Concurrent Targets: {data['scope']['max_concurrent_targets']} | "
            "Conservative non-destructive profiles enforced. Secrets automatically redacted."
        )
        for t in data["tasks"]:
            doc.add_paragraph(f"• {t['id']} [{t['mode']}] {t['tool']} ({t['status']}): {t['executed_command'] or 'internal'}", style="List Bullet")

        doc.add_heading("5. Appendix", level=1)
        for t in data["tasks"][:10]:
            if t["stdout_tail"]:
                p = doc.add_paragraph(f"Task {t['id']} ({t['target']}):\n{t['stdout_tail'][-800:]}")
                for r in p.runs:
                    r.font.size = Pt(8)

        doc.save(str(out))
        return out

    def generate_pdf(self, project_id: str, output_path: Optional[Path] = None, run_id: Optional[str] = None, module: Optional[str] = None) -> Path:
        ensure_data_directories()
        data = self.gather_project_bundle(project_id, run_id=run_id, module=module)
        mod_sfx = f"_{module}" if module and module != "combined" else ""
        suffix = f"_{run_id}" if run_id else ""
        out = output_path or (REPORTS_DIR / f"flawhawk_report_{project_id}{mod_sfx}{suffix}.pdf")

        doc = SimpleDocTemplate(str(out), pagesize=LETTER, title=f"FlawHawk Report - {data['project']['name']}")
        styles = getSampleStyleSheet()
        h1 = styles["Heading1"]
        h2 = styles["Heading2"]
        body = styles["BodyText"]
        mono = ParagraphStyle("MonoSmall", parent=styles["Code"], fontSize=7.5, leading=9.5)

        story: List[Any] = [
            Paragraph(f"{html.escape(APP_NAME)} Security Assessment Report ({html.escape(data['module_filter'].upper())})", styles["Title"]),
            Paragraph(html.escape(f"{APP_TAGLINE} | {data['organization']} | Generated {data['generated_at']}"), body),
            Spacer(1, 12),
            Paragraph("1. Executive Summary & Scope", h1),
            Paragraph(html.escape(f"Project: {data['project']['name']} ({data['module_filter']} | {data['run_filter']})"), body),
            Paragraph(html.escape(f"Description: {data['project']['description'] or 'Authorized assessment.'}"), body),
        ]

        sev = data["summary"]["severity_distribution"]
        story.append(
            Paragraph(
                html.escape(
                    f"Assets: {data['summary']['total_assets']} | Findings: {data['summary']['total_findings']} "
                    f"(Critical: {sev['critical']}, High: {sev['high']}, Medium: {sev['medium']}, Low: {sev['low']}, Info: {sev['informational']})"
                ),
                body,
            )
        )
        story.append(Spacer(1, 10))

        story.append(Paragraph("2. Detailed Technical Findings", h1))
        if not data["findings"]:
            story.append(Paragraph("No security findings recorded.", body))
        for idx, f in enumerate(data["findings"], 1):
            cvss_str = str(f["cvss"]) if f.get("cvss") is not None else "N/A"
            story.append(Paragraph(html.escape(f"{idx}. [{f['severity'].upper()}] {f['title']}"), h2))
            story.append(Paragraph(html.escape(
                f"Asset: {f['asset']} | Endpoint: {f['affected_endpoint'] or 'N/A'} | Port/Service: {f['port'] or '-'} / {f['service'] or '-'} | "
                f"Tool: {f['detection_tool']} {f['tool_version']} | Source: {f['evidence_source_type']} | "
                f"Confidence: {f['confidence']} | Likelihood: {f['likelihood']} | CVSS: {cvss_str} | "
                f"OWASP: {f['owasp_category'] or '-'} | CWE: {f['cwe'] or '-'} | CVE: {f['cve'] or '-'}"
            ), body))
            story.append(Paragraph(html.escape(f"Method/Command: {f['assessment_method'] or '-'}"), body))
            story.append(Paragraph(html.escape(f"Summary & Impact: {f['technical_impact'] or f['description']}"), body))
            story.append(Paragraph(html.escape(f"Evidence: {f['evidence'] or 'N/A'}"), mono))
            if f["http_request_excerpt"] or f["http_response_excerpt"]:
                story.append(Paragraph(html.escape(f"HTTP Excerpt: {f['http_request_excerpt']} -> {f['http_response_excerpt']}"), mono))
            if f.get("reproduction_summary"):
                story.append(Paragraph(html.escape(f"Safe Reproduction: {f['reproduction_summary']}"), body))
            if f["screenshot_path"] and Path(f["screenshot_path"]).is_file():
                story.append(RLImage(f["screenshot_path"], width=420, height=220, kind="proportional"))
            story.append(Paragraph(html.escape(f"Remediation: {f['recommended_fix'] or 'Review configuration.'}"), body))
            if f["references"]:
                story.append(Paragraph(html.escape(f"References: {', '.join(f['references'][:5])}"), body))
            story.append(Spacer(1, 6))

        story.append(Paragraph("3. Assets Assessed", h1))
        table_data = [["Type", "Asset", "Port", "Service", "Status"]]
        for a in data["assets"][:80]:
            table_data.append([
                a["asset_type"],
                a["value"][:42],
                str(a["port"] or "-"),
                (a["service_name"] or "-")[:22],
                a["verification_status"],
            ])
        t = Table(table_data, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 10))

        story.append(Paragraph("4. Methodology & Appendix", h1))
        story.append(
            Paragraph(
                html.escape(
                    f"Rate limit: {data['scope']['rate_limit_rps']} req/s | Max concurrent targets: {data['scope']['max_concurrent_targets']}. "
                    "All credentials, API keys, and tokens are redacted prior to export."
                ),
                body,
            )
        )
        for task in data["tasks"][:15]:
            story.append(Paragraph(html.escape(f"• {task['id']} [{task['mode']}] {task['tool']} ({task['status']}): {task['executed_command'] or 'internal'}"), mono))

        doc.build(story)
        return out
