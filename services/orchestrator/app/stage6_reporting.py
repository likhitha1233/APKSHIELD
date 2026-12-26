"""
Stage 6: Report & Alert Generation.
Generates CERT-In-aligned PDF reports and JSON IOC exports.
"""

import os
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors

from .config import report_storage_path


def generate_pdf_report(job_id: str, job: Any) -> str:
    """
    Generate a CERT-In-aligned PDF report for the analysis.
    
    Returns the file path to the generated PDF.
    """
    report_dir = report_storage_path()
    report_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = report_dir / f"{job_id}.pdf"
    
    # Create PDF document
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        rightMargin=72,
        leftMargin=72,
        topMargin=72,
        bottomMargin=18
    )
    
    styles = getSampleStyleSheet()
    story = []
    
    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=colors.darkblue,
        spaceAfter=30,
        alignment=1  # Center
    )
    
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.darkblue,
        spaceAfter=12
    )
    
    # Title
    story.append(Paragraph("APKShield Incident Report", title_style))
    story.append(Spacer(1, 0.2 * inch))
    
    # Report metadata
    metadata_data = [
        ["Report ID:", job_id],
        ["Generated:", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")],
        ["APK Filename:", job.apk_filename],
        ["APK SHA256:", job.apk_sha256 or "N/A"],
        ["Submitted Via:", job.source],
        ["Status:", job.status],
        ["Incident State:", job.incident_state]
    ]
    
    metadata_table = Table(metadata_data, colWidths=[1.5 * inch, 4 * inch])
    metadata_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
    ]))
    
    story.append(metadata_table)
    story.append(Spacer(1, 0.3 * inch))
    
    # Risk Score Section
    if job.risk_score:
        story.append(Paragraph("Risk Assessment", heading_style))
        
        risk_data = [
            ["Total Score:", f"{job.risk_score.get('total_score', 0):.1f}/100"],
            ["Severity:", job.risk_score.get('severity', 'N/A')],
            ["AI Score:", f"{job.risk_score.get('ai_score', 0):.1f}/75"],
            ["Sandbox Score:", f"{job.risk_score.get('sandbox_score', 0):.1f}/25"],
            ["Manual Review Required:", "Yes" if job.risk_score.get('requires_manual_review') else "No"]
        ]
        
        risk_table = Table(risk_data, colWidths=[1.5 * inch, 4 * inch])
        risk_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
        ]))
        
        story.append(risk_table)
        story.append(Spacer(1, 0.3 * inch))
        
        # Scoring rationale
        story.append(Paragraph("Scoring Rationale", styles['Heading3']))
        story.append(Paragraph(job.risk_score.get('scoring_rationale', 'N/A'), styles['Normal']))
        story.append(Spacer(1, 0.2 * inch))
    
    # AI Analysis Section
    if job.ai_result:
        story.append(Paragraph("AI Static Analysis", heading_style))
        
        ai_data = [
            ["Status:", job.ai_result.get('status', 'N/A')],
            ["Malware Family:", job.ai_result.get('malware_family_assessment') or "None identified"],
            ["Hash Known:", "Yes" if job.ai_result.get('hash_known') else "No"],
            ["Decompilation Status:", job.ai_result.get('decompilation_status', 'N/A')],
            ["Classes Analyzed:", f"{job.ai_result.get('classes_analyzed', 0)}/{job.ai_result.get('classes_total_prioritized', 0)}"],
            ["Obfuscation Detected:", "Yes" if job.ai_result.get('obfuscation_detected') else "No"],
            ["Analysis Duration:", f"{job.ai_result.get('analysis_duration_seconds', 0):.1f}s"]
        ]
        
        ai_table = Table(ai_data, colWidths=[1.5 * inch, 4 * inch])
        ai_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
        ]))
        
        story.append(ai_table)
        story.append(Spacer(1, 0.2 * inch))
        
        # Attack chain summary
        story.append(Paragraph("Attack Chain Summary", styles['Heading3']))
        story.append(Paragraph(job.ai_result.get('attack_chain_summary', 'N/A'), styles['Normal']))
        story.append(Spacer(1, 0.2 * inch))
        
        # Natural language summary
        story.append(Paragraph("Analysis Summary", styles['Heading3']))
        story.append(Paragraph(job.ai_result.get('natural_language_summary', 'N/A'), styles['Normal']))
        story.append(Spacer(1, 0.3 * inch))
    
    # Sandbox Analysis Section
    if job.sandbox_result:
        story.append(Paragraph("Sandbox Dynamic Analysis", heading_style))
        
        sandbox_data = [
            ["Status:", job.sandbox_result.get('sandbox_status', 'N/A')],
            ["Behaviors Predicted:", str(job.sandbox_result.get('behaviours_predicted', 0))],
            ["Behaviors Confirmed:", str(job.sandbox_result.get('behaviours_confirmed', 0))],
            ["Anti-Evasion Detected:", "Yes" if job.sandbox_result.get('anti_evasion_detected') else "No"],
            ["Dwell Time:", f"{job.sandbox_result.get('dwell_time_seconds', 0):.1f}s"]
        ]
        
        sandbox_table = Table(sandbox_data, colWidths=[1.5 * inch, 4 * inch])
        sandbox_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
        ]))
        
        story.append(sandbox_table)
        story.append(Spacer(1, 0.2 * inch))
        
        # Discrepancy notes
        if job.sandbox_result.get('discrepancy_notes'):
            story.append(Paragraph("Analysis Discrepancies", styles['Heading3']))
            for note in job.sandbox_result.get('discrepancy_notes', []):
                story.append(Paragraph(f"• {note}", styles['Normal']))
            story.append(Spacer(1, 0.2 * inch))
    
    # Recommended Actions
    story.append(Paragraph("Recommended Actions", heading_style))
    
    if job.risk_score and job.risk_score.get('severity') == 'CRITICAL':
        actions = [
            "IMMEDIATE ACTION REQUIRED",
            "Block the application across all customer channels",
            "Notify affected customers via secure channels",
            "Escalate to security leadership and CISO",
            "Consider CERT-In notification if customer impact is significant"
        ]
    elif job.risk_score and job.risk_score.get('severity') == 'HIGH':
        actions = [
            "Review application behavior with security team",
            "Consider blocking pending further investigation",
            "Monitor for related submissions"
        ]
    elif job.risk_score and job.risk_score.get('severity') == 'MEDIUM':
        actions = [
            "Manual review required (automated analysis inconclusive)",
            "Review full evidence package in analyst portal",
            "Consult with security team if uncertainty remains"
        ]
    else:
        actions = [
            "No immediate action required",
            "Continue standard monitoring",
            "Retain analysis records for audit"
        ]
    
    for action in actions:
        story.append(Paragraph(f"• {action}", styles['Normal']))
    
    # Build PDF
    doc.build(story)
    
    return str(pdf_path)


def generate_ioc_export(job_id: str, job: Any) -> str:
    """
    Generate JSON IOC export for SIEM ingestion.
    
    Returns the file path to the generated JSON.
    """
    report_dir = report_storage_path()
    report_dir.mkdir(parents=True, exist_ok=True)
    ioc_path = report_dir / f"{job_id}_ioc.json"
    
    iocs = {
        "job_id": job_id,
        "generated_at": datetime.utcnow().isoformat(),
        "apk_sha256": job.apk_sha256,
        "severity": job.risk_score.get('severity') if job.risk_score else "UNKNOWN",
        "network_iocs": [],
        "file_iocs": {
            "sha256": job.apk_sha256 if job.apk_sha256 else None
        },
        "process_iocs": [],
        "registry_iocs": [],  # Not applicable for Android
        "malware_family": job.ai_result.get('malware_family_assessment') if job.ai_result else None
    }
    
    # Extract network IOCs from sandbox result
    if job.sandbox_result and job.sandbox_result.get('network_iocs'):
        iocs["network_iocs"] = job.sandbox_result.get('network_iocs', [])
    
    # Extract process indicators from findings
    if job.ai_result and job.ai_result.get('findings'):
        for finding in job.ai_result.get('findings', []):
            if finding.get('class_name'):
                iocs["process_iocs"].append({
                    "class_name": finding.get('class_name'),
                    "method_signature": finding.get('method_signature'),
                    "severity": finding.get('severity'),
                    "description": finding.get('description')
                })
    
    # Write JSON
    with open(ioc_path, 'w') as f:
        json.dump(iocs, f, indent=2)
    
    return str(ioc_path)
