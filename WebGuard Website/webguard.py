from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.units import inch
import io
from flask import Flask, render_template, Response, request, jsonify, send_file, session
import subprocess
import json
import logging
import threading
import queue
import uuid
import os
import time
from datetime import datetime, timedelta
from collections import defaultdict
import atexit

app = Flask(__name__)
app.secret_key = os.urandom(24)
app.permanent_session_lifetime = timedelta(hours=24)
logging.basicConfig(level=logging.INFO)

active_scans = {}
scan_threads = defaultdict(dict)
scan_queues = defaultdict(dict)
REPORTS_DIR = 'reports'
os.makedirs(REPORTS_DIR, exist_ok=True)

def cleanup_old_reports():
    """Delete reports older than 24 hours"""
    now = time.time()
    for filename in os.listdir(REPORTS_DIR):
        if filename.endswith('.json'):
            filepath = os.path.join(REPORTS_DIR, filename)
            file_age = now - os.path.getctime(filepath)
            if file_age > 86400: 
                try:
                    os.remove(filepath)
                    pdf_path = os.path.join(REPORTS_DIR, filename[:-5] + '.pdf')
                    if os.path.exists(pdf_path):
                        os.remove(pdf_path)
                except Exception as e:
                    logging.error(f"Error deleting old report {filename}: {str(e)}")

@atexit.register
def shutdown_cleanup():
    logging.info("Server shutting down - cleaning up reports")
    cleanup_old_reports()

@app.before_request
def before_request():
    if 'session_id' not in session:
        session['session_id'] = str(uuid.uuid4())
        session['created_at'] = datetime.now().isoformat()
        session.permanent = True
    
    if not hasattr(app, 'last_cleanup'):
        app.last_cleanup = time.time()
        cleanup_old_reports()
    elif time.time() - app.last_cleanup > 3600: 
        app.last_cleanup = time.time()
        cleanup_old_reports()

@app.route("/")
@app.route("/home")
def home_page():
    return render_template('home.html')

@app.route("/attack_info")
def attack_info_page():
    return render_template('attack_info.html')

@app.route("/scanner")
def scanner_page():
    return render_template('scanner.html')

@app.route("/dashboard")
def dashboard_page():
    return render_template('dashboard.html')

@app.route("/learning")
def learning_page():
    return render_template('learning.html')

@app.route("/about")
def about_page():
    return render_template('about.html')

@app.route("/reports")
def list_reports():
    reports = []
    for filename in os.listdir(REPORTS_DIR):
        if filename.endswith('.json'):
            report_id = filename[:-5]
            try:
                with open(os.path.join(REPORTS_DIR, filename), 'r') as f:
                    data = json.load(f)
                    reports.append({
                        'id': report_id,
                        'date': data.get('timestamp', os.path.getctime(os.path.join(REPORTS_DIR, filename))),
                        'url': data.get('target_url', 'Unknown'),
                        'vulnerabilities': len(data.get('vulnerabilities', [])),
                        'scan_type': data.get('scan_type', 'Unknown')
                    })
            except Exception as e:
                logging.error(f"Error loading report {filename}: {str(e)}")
    
    reports.sort(key=lambda x: x['date'], reverse=True)
    return jsonify(reports)

@app.route("/report/<report_id>")
def get_report(report_id):
    filepath = os.path.join(REPORTS_DIR, f"{report_id}.json")
    if not os.path.exists(filepath):
        return jsonify({"error": "Report not found"}), 404
    
    with open(filepath, 'r') as f:
        data = json.load(f)
    return jsonify(data)

@app.route("/download_report/<report_id>")
def download_report(report_id):
    filepath = os.path.join(REPORTS_DIR, f"{report_id}.json")
    if not os.path.exists(filepath):
        return jsonify({"error": "Report not found"}), 404
    
    return send_file(
        filepath,
        as_attachment=True,
        download_name=f"webguard_report_{report_id}.json"
    )

def run_scan(scanner_name, command, output_queue, scan_id):
    """Run a scan command and put output in the queue"""
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            universal_newlines=True
        )
        
        while True:
            output = process.stdout.readline()
            if output == '' and process.poll() is not None:
                break
            if output:
                output = output.strip()
                if output.startswith("REPORT_GENERATED:"):
                    report_id = output.split(":")[1]
                    active_scans[scan_id]['report_id'] = report_id
                output_queue.put((scanner_name, output))
        
        remaining_output = process.communicate()[0]
        if remaining_output:
            output_queue.put((scanner_name, remaining_output.strip()))
        
        output_queue.put((scanner_name, "SCAN_COMPLETE"))
    except Exception as e:
        output_queue.put((scanner_name, f"SCAN_ERROR: {str(e)}"))

@app.route("/start_scan", methods=["POST"])
def start_scan():
    data = request.json
    url = data.get("url")
    scan_type = data.get("scan_type")

    if not url:
        return jsonify({"error": "URL parameter is required"}), 400

    scan_id = data.get("scan_id", str(uuid.uuid4()))
    
    if scan_id not in active_scans:
        active_scans[scan_id] = {
            'url': url,
            'scan_type': scan_type,
            'results': [],
            'completed': False,
            'scanners': [],
            'report_id': None
        }
        scan_queues[scan_id] = queue.Queue()

    scanners_to_start = []
    
    if scan_type == "all":
        scanners = [
            ("csrf", ["python", "csrf.py", url]),
            ("sql", ["python", "sqli.py", url]),
            ("xss", ["python", "xss.py", url]),
            ("dir_traversal", ["python", "directory_traversal.py", url]),
            ("ssrf", ["python", "ssrf.py", url]) 
        ]
        for scanner_name, command in scanners:
            if scanner_name not in scan_threads[scan_id]:
                scanners_to_start.append((scanner_name, command))
    elif scan_type == "csrf":
        if "csrf" not in scan_threads[scan_id]:
            scanners_to_start.append(("csrf", ["python", "csrf.py", url]))
    elif scan_type == "sql":
        if "sql" not in scan_threads[scan_id]:
            scanners_to_start.append(("sql", ["python", "sqli.py", url]))
    elif scan_type == "xss":
        if "xss" not in scan_threads[scan_id]:
            scanners_to_start.append(("xss", ["python", "xss.py", url]))
    elif scan_type == "dir_traversal":
        if "dir_traversal" not in scan_threads[scan_id]:
            scanners_to_start.append(("dir_traversal", ["python", "directory_traversal.py", url]))
    elif scan_type == "ssrf":
        if "ssrf" not in scan_threads[scan_id]:
            scanners_to_start.append(("ssrf", ["python", "ssrf.py", url]))

    for scanner_name, command in scanners_to_start:
        thread = threading.Thread(
            target=run_scan,
            args=(scanner_name, command, scan_queues[scan_id], scan_id),
            name=f"{scanner_name}-scanner-{scan_id}",
            daemon=True
        )
        thread.start()
        scan_threads[scan_id][scanner_name] = thread
        active_scans[scan_id]['scanners'].append(scanner_name)

    return jsonify({
        "scan_id": scan_id,
        "message": "Scan started successfully",
        "existing_results": active_scans[scan_id]['results']
    })

@app.route("/stream/<scan_id>")
def stream(scan_id):
    def generate():
        if scan_id not in active_scans or scan_id not in scan_queues:
            yield f"data: {json.dumps({'error': 'Invalid scan ID'})}\n\n"
            return

        for result in active_scans[scan_id]['results']:
            yield f"data: {json.dumps({'message': result})}\n\n"

        while True:
            try:
                scanner_name, message = scan_queues[scan_id].get(timeout=10)
                if message == "SCAN_COMPLETE":
                    active_scans[scan_id]['scanners'].remove(scanner_name)
                    if not active_scans[scan_id]['scanners']:
                        active_scans[scan_id]['completed'] = True
                        yield f"data: {json.dumps({'message': 'All scans completed', 'completed': True})}\n\n"
                        break
                else:
                    active_scans[scan_id]['results'].append(message)
                    yield f"data: {json.dumps({'message': message})}\n\n"
            except queue.Empty:
                if not scan_threads[scan_id] or all(not t.is_alive() for t in scan_threads[scan_id].values()):
                    active_scans[scan_id]['completed'] = True
                    yield f"data: {json.dumps({'message': 'Scan completed', 'completed': True})}\n\n"
                    break
                continue

    return Response(generate(), mimetype="text/event-stream")

@app.route("/get_scan/<scan_id>")
def get_scan(scan_id):
    scan_data = active_scans.get(scan_id, {})
    return jsonify({
        'url': scan_data.get('url'),
        'scan_type': scan_data.get('scan_type'),
        'results': scan_data.get('results', []),
        'completed': scan_data.get('completed', False),
        'report_id': scan_data.get('report_id')
    })

@app.route("/clear_scan/<scan_id>")
def clear_scan(scan_id):
    if scan_id in active_scans:
        for thread in scan_threads.get(scan_id, {}).values():
            if thread.is_alive():
                thread.join(timeout=1)
        
        del active_scans[scan_id]
        if scan_id in scan_threads:
            del scan_threads[scan_id]
        if scan_id in scan_queues:
            del scan_queues[scan_id]
    
    return jsonify({'status': 'success'})

@app.route("/generate_pdf/<report_id>")
def generate_pdf(report_id):
    filepath = os.path.join(REPORTS_DIR, f"{report_id}.json")
    if not os.path.exists(filepath):
        return jsonify({"error": "Report not found"}), 404
    
    with open(filepath, 'r') as f:
        data = json.load(f)
    
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    
    styles = getSampleStyleSheet()
    elements = []
    
    elements.append(Paragraph(f"WebGuard Security Report - {data.get('scan_type', 'Scan')}", styles['Title']))
    elements.append(Spacer(1, 0.25*inch))
    
    elements.append(Paragraph(f"<b>Target URL:</b> {data.get('target_url', 'Unknown')}", styles['Normal']))
    elements.append(Paragraph(f"<b>Scan Date:</b> {datetime.fromtimestamp(data.get('timestamp', time.time())).strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    elements.append(Spacer(1, 0.5*inch))
    
    elements.append(Paragraph("Scan Summary", styles['Heading2']))
    elements.append(Spacer(1, 0.25*inch))
    
    vuln_count = len(data.get('vulnerabilities', []))
    if vuln_count > 0:
        elements.append(Paragraph(f"<b><font color=red>{vuln_count} vulnerabilities found</font></b>", styles['Normal']))
    else:
        elements.append(Paragraph("<b><font color=green>No vulnerabilities found</font></b>", styles['Normal']))
    
    elements.append(Spacer(1, 0.5*inch))
    
    if vuln_count > 0:
        elements.append(Paragraph("Vulnerability Details", styles['Heading2']))
        elements.append(Spacer(1, 0.25*inch))
        
        for i, vuln in enumerate(data.get('vulnerabilities', [])):
            elements.append(Paragraph(f"<b>Vulnerability #{i+1}</b>", styles['Heading3']))
            elements.append(Spacer(1, 0.1*inch))
            
            vuln_data = [
                ["URL:", vuln.get('url', 'Unknown')],
                ["Method:", vuln.get('method', 'Unknown')],
                ["Description:", vuln.get('description', 'Vulnerability detected')]
            ]
            
            if 'parameter' in vuln:
                vuln_data.append(["Parameter:", vuln['parameter']])
            if 'payload' in vuln:
                vuln_data.append(["Payload:", vuln['payload']])
            if 'csrf_fields' in vuln:
                vuln_data.append(["CSRF Fields:", ", ".join(
                    f"{f.get('name')} ({f.get('type')})" for f in vuln['csrf_fields']
                )])
            
            if 'protections' in vuln:
                vuln_data.append(["Protections:", ", ".join(vuln['protections'])])
            
            t = Table(vuln_data, colWidths=[1.5*inch, 4.5*inch])
            t.setStyle(TableStyle([
                ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('ALIGN', (0, 0), (0, -1), 'RIGHT'),
                ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#555555')),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            
            elements.append(t)
            elements.append(Spacer(1, 0.3*inch))
    
    doc.build(elements)
    
    buffer.seek(0)
    
    return Response(
        buffer,
        mimetype='application/pdf',
        headers={
            'Content-Disposition': f'attachment; filename=webguard_report_{report_id}.pdf'
        }
    )

if __name__ == '__main__':
    app.run(debug=True)