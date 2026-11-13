"""Generator Laporan Audit Keamanan Microsoft Word (.docx) Native tanpa Ketergantungan Eksternal."""

from __future__ import annotations
import getpass
import zipfile
import xml.sax.saxutils as saxutils
from datetime import datetime
from pathlib import Path
from typing import Any


def export_docx(
    target: str,
    findings: list[dict[str, Any]],
    ai_analysis: str = "",
    output_dir: str | Path | None = None,
) -> str:
    """Mencetak hasil pemindaian dan analisis Hermes AI menjadi file .docx profesional."""
    out_base = Path(output_dir) if output_dir else (Path.home() / "ratel-reports")
    out_base.mkdir(parents=True, exist_ok=True)

    safe_target = "".join(c if c.isalnum() or c in ".-_" else "_" for c in target)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_path = out_base / f"RATEL_Audit_Report_{safe_target}_{timestamp}.docx"

    operator = getpass.getuser()
    tgl = datetime.now().strftime("%d %B %Y %H:%M")

    def esc(val: Any) -> str:
        return saxutils.escape(str(val or ""))

    body: list[str] = []

    def add_title(text: str) -> None:
        body.append(
            f'<w:p><w:r><w:rPr><w:b/><w:color w:val="102542"/><w:sz w:val="32"/></w:rPr>'
            f'<w:t>{esc(text)}</w:t></w:r></w:p>'
        )

    def add_h1(text: str) -> None:
        body.append(
            f'<w:p><w:pPr><w:spacing w:before="240" w:after="80"/></w:pPr>'
            f'<w:r><w:rPr><w:b/><w:color w:val="1B4965"/><w:sz w:val="26"/></w:rPr>'
            f'<w:t>{esc(text)}</w:t></w:r></w:p>'
        )

    def add_field(label: str, value: str) -> None:
        body.append(
            f'<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{esc(label)} </w:t></w:r>'
            f'<w:r><w:t xml:space="preserve">{esc(value)}</w:t></w:r></w:p>'
        )

    def add_para(text: str) -> None:
        for line in str(text).splitlines() or [""]:
            body.append(f'<w:p><w:r><w:t xml:space="preserve">{esc(line)}</w:t></w:r></w:p>')

    add_title("R.A.T.E.L. 1.0.0 — SECURITY & THREAT HUNTING REPORT")
    add_para("Reconnaissance, Autonomous Threat Evaluation & Lethal-hunting (100% Agentless Audit)")
    add_para("========================================================================")
    add_field("Target Audit      :", target)
    add_field("Operator / Hunter :", operator)
    add_field("Waktu Eksekusi    :", tgl)
    add_field("Total Temuan      :", f"{len(findings)} temuan teridentifikasi")
    add_para("========================================================================")

    add_h1("1. ANALISIS INTELIJENSI & REKOMENDASI REMEDIASI (HERMES-3 AI)")
    add_para(ai_analysis.strip() if ai_analysis.strip() else "Analisis AI tidak dijalankan pada sesi ini.")

    add_h1("2. RINCIAN TEMUAN KERENTANAN & INDIKATOR KOMPROMI (IOC)")
    if not findings:
        add_para("Status Bersih: Tidak ditemukan kerentanan kritikal atau indikator backdoor pada cakupan pemindaian.")
    else:
        for idx, item in enumerate(findings, 1):
            lvl = item.get("level", "INFO")
            title = item.get("title", "Temuan")
            plugin = item.get("plugin", "core")
            res = item.get("resource", {})
            loc = res.get("url") or res.get("host") or target
            ev = item.get("evidence", "")
            desc = item.get("description", "")

            add_field(f"[{idx}] [{lvl}]", title)
            add_field("    Modul Hunter :", plugin)
            add_field("    Lokasi       :", loc)
            if ev:
                add_field("    Bukti (IOC)  :", ev)
            if desc:
                add_field("    Deskripsi    :", desc)
            mit = item.get("mitigation")
            if mit and mit.get("steps_id"):
                add_field("    Langkah Perbaikan :", "")
                for step in mit["steps_id"]:
                    add_para(f"      • {step}")
            add_para("")

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f'<w:body>{"".join(body)}</w:body>'
        '</w:document>'
    )

    with zipfile.ZipFile(file_path, "w", zipfile.ZIP_DEFLATED) as zw:
        zw.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            '</Types>',
        )
        zw.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>',
        )
        zw.writestr("word/document.xml", doc_xml)

    return str(file_path)
