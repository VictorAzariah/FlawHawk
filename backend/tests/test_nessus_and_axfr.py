"""Tests for Nessus evidence collection/reporting, DNS AXFR checks, and version invariance (2.3.0)."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import APP_VERSION
from app.services.import_parsers import parse_nessus_csv, parse_nessus_xml
from app.services.network_assessor import check_dns_zone_transfer


def test_version_unchanged() -> None:
    assert APP_VERSION == "2.3.0"


def test_parse_nessus_xml_and_csv_preserve_plugin_metadata() -> None:
    xml_doc = """<?xml version="1.0"?>
<NessusClientData_v2>
  <Report name="Test">
    <ReportHost name="10.0.0.10">
      <HostProperties>
        <tag name="host-ip">10.0.0.10</tag>
        <tag name="host-fqdn">web01.example.local</tag>
      </HostProperties>
      <ReportItem port="80" protocol="tcp" svc_name="www" pluginID="10107" pluginName="HTTP Server Type and Version" severity="2">
        <cve>CVE-2021-41773</cve>
        <cvss3_base_score>7.5</cvss3_base_score>
        <see_also>https://httpd.apache.org/security/</see_also>
        <description>Remote web server leaks version.</description>
        <solution>Hide Server header and patch Apache.</solution>
        <plugin_output>Server: Apache/2.4.49</plugin_output>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>"""
    parsed = parse_nessus_xml(xml_doc)
    assert len(parsed) == 1
    assert parsed[0]["hostname"] == "web01.example.local"
    f = parsed[0]["imported_findings"][0]
    assert f["plugin_id"] == "10107"
    assert f["cvss"] == 7.5
    assert f["service"] == "www"
    assert f["plugin_output"] == "Server: Apache/2.4.49"
    assert "https://httpd.apache.org/security/" in f["references"]

    csv_doc = (
        "Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Solution,See Also,Plugin Output\n"
        "12345,CVE-2021-41773,9.8,Critical,10.0.0.10,tcp,443,Apache Traversal,Path traversal,Upgrade Apache,https://example.com/adv,HTTP/1.1 200 OK\n"
    )
    csv_parsed = parse_nessus_csv(csv_doc)
    cf = csv_parsed[0]["imported_findings"][0]
    assert cf["plugin_id"] == "12345"
    assert cf["cvss"] == 9.8
    assert cf["plugin_output"] == "HTTP/1.1 200 OK"
    assert "https://example.com/adv" in cf["references"]


def test_dns_zone_transfer_returns_command_records_and_finding() -> None:
    fake_ns_rr = MagicMock()
    fake_ns_rr.target = MagicMock(__str__=lambda self: "ns1.example.local.")

    fake_rdata = MagicMock()
    fake_rdata.to_text.return_value = "10.0.0.5"
    fake_rdataset = MagicMock()
    fake_rdataset.ttl = 300
    fake_rdataset.rdtype = 1  # A
    fake_rdataset.__iter__.return_value = iter([fake_rdata])

    fake_name = MagicMock()
    fake_name.to_text.return_value = "intranet"
    fake_name.__lt__ = lambda self, other: self.to_text() < other.to_text()

    fake_node = MagicMock()
    fake_node.rdatasets = [fake_rdataset]

    fake_zone = MagicMock()
    fake_zone.nodes = {fake_name: fake_node}

    with patch("app.services.network_assessor.dns.resolver.Resolver") as mock_res, \
         patch("app.services.network_assessor.dns.query.xfr") as mock_xfr, \
         patch("app.services.network_assessor.dns.zone.from_xfr", return_value=fake_zone), \
         patch("app.services.network_assessor.dns.rdatatype.to_text", return_value="A"):
        mock_res.return_value.resolve.return_value = [fake_ns_rr]
        mock_xfr.return_value = iter([])
        res = check_dns_zone_transfer("example.local")

    assert res["axfr_allowed"] is True
    assert "dig @ns1.example.local example.local AXFR" in res["command_str"]
    assert "[VULNERABLE] AXFR ALLOWED" in res["raw_output"]
    assert "intranet.example.local\t300\tIN\tA\t10.0.0.5" in res["raw_output"]
    assert len(res["findings"]) == 1
    assert res["findings"][0]["cwe"] == "CWE-200"


def test_nessus_evidence_rendered_in_reports(tmp_path: Path) -> None:
    from app.core.database import Database
    from app.core.scope_engine import ScopeEngine
    from app.core.security import SecretVault
    from app.reports.generator import ReportGenerator

    db = Database(tmp_path / "test_nessus.db")
    db.init_schema()
    vault = SecretVault(tmp_path / "vault")
    scope = ScopeEngine(db)
    pid = "prj-nessus"
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO projects (id, name, description, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (pid, "NessusProj", "Verify Nessus evidence", "", "2026-12-26T00:00:00Z", "2026-12-26T00:00:00Z"),
        )
        conn.execute(
            "INSERT INTO scopes (project_id, authorized_ips, updated_at) VALUES (?, ?, ?)",
            (pid, '["10.0.0.10"]', "2026-12-26T00:00:00Z"),
        )
        conn.execute(
            """INSERT INTO findings (
                id, project_id, fingerprint, asset, port, service, title, description, severity, confidence,
                verification_status, cve, evidence, evidence_source_type, detection_tool, finding_category,
                detection_timestamp, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                "f-n1", pid, "fp-n1", "10.0.0.10", 80, "http",
                "HTTP Server Type and Version", "Leaks Apache version", "medium", "high",
                "confirmed", "CVE-2021-41773",
                "=== ORIGINAL NESSUS OUTPUT (Plugin 10107) ===\nServer: Apache/2.4.49\n\n=== LIVE VERIFICATION EVIDENCE ===\n[Nuclei VERIFIED] CVE-2021-41773 matched template=CVE-2021-41773",
                "nessus_verified", "nessus_xml", "web",
                "2026-12-26T00:00:00Z", "2026-12-26T00:00:00Z", "2026-12-26T00:00:00Z",
            ),
        )

    rg = ReportGenerator(db, scope, vault)
    hp = rg.generate_html(pid, output_path=tmp_path / "n.html", module="combined")
    dp = rg.generate_docx(pid, output_path=tmp_path / "n.docx", module="combined")
    pp = rg.generate_pdf(pid, output_path=tmp_path / "n.pdf", module="combined")
    ht = hp.read_text(encoding="utf-8")
    assert 'id="nessus-evidence"' in ht
    assert "ORIGINAL NESSUS OUTPUT" in ht
    assert "LIVE VERIFICATION EVIDENCE" in ht
    assert "Nuclei VERIFIED" in ht
    assert dp.stat().st_size > 5000 and pp.stat().st_size > 1000
