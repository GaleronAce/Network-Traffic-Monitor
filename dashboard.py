import sqlite3

def generate_report():
    conn = sqlite3.connect('network_logs.db')
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT timestamp, source_ip, dest_ip, protocol, length, alert_type, details FROM alerts ORDER BY id DESC")
        logs = cursor.fetchall()
    except sqlite3.OperationalError:
        print("[!] No database logs found. Make sure sniffer.py is running and caught an alert first!")
        return
    finally:
        conn.close()

    critical_count = sum(1 for log in logs if "CRITICAL" in log[5])
    high_count = sum(1 for log in logs if "HIGH" in log[5])
    total_count = len(logs)
    unique_ips = len(set(log[1] for log in logs))

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Network Forensic Audit Ledger</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg: #08101e;
            --surface: #0d1a2d;
            --surface-2: #122236;
            --border: rgba(56, 189, 248, 0.08);
            --border-subtle: rgba(255,255,255,0.04);
            --accent: #38bdf8;
            --accent-dim: rgba(56,189,248,0.12);
            --text-primary: #e2eaf4;
            --text-secondary: rgba(226,234,244,0.5);
            --text-muted: rgba(226,234,244,0.28);
            --critical: #f87171;
            --critical-bg: rgba(248,113,113,0.08);
            --critical-border: rgba(248,113,113,0.22);
            --high: #fb923c;
            --high-bg: rgba(251,146,60,0.08);
            --high-border: rgba(251,146,60,0.22);
            --mono: 'JetBrains Mono', monospace;
            --sans: 'Inter', system-ui, sans-serif;
        }}

        * {{ box-sizing: border-box; margin: 0; padding: 0; }}

        body {{
            background: var(--bg);
            color: var(--text-primary);
            font-family: var(--sans);
            min-height: 100vh;
        }}

        .layout {{ max-width: 1200px; margin: 0 auto; padding: 40px 28px; }}

        /* HEADER */
        .header {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 36px;
            padding-bottom: 28px;
            border-bottom: 1px solid var(--border);
        }}
        .header-left {{ display: flex; flex-direction: column; }}
        
        /* Optimized larger text elements without icon constraints */
        .header-title {{ font-size: 24px; font-weight: 600; color: var(--text-primary); letter-spacing: -0.02em; }}
        .header-sub {{ font-size: 14px; color: var(--text-muted); font-family: var(--mono); margin-top: 6px; }}
        
        .header-right {{ display: flex; flex-direction: column; align-items: flex-end; gap: 8px; }}
        .timestamp {{ font-size: 11px; color: var(--text-muted); font-family: var(--mono); }}

        /* ACTION TRIGGER EXPORT BUTTON */
        .btn-pdf {{
            background: var(--accent-dim);
            color: var(--accent);
            border: 1px solid rgba(56, 189, 248, 0.25);
            padding: 6px 14px;
            border-radius: 6px;
            font-family: var(--sans);
            font-size: 12px;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s ease;
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }}
        .btn-pdf:hover {{
            background: var(--accent);
            color: var(--bg);
            border-color: var(--accent);
        }}

        /* 🔑 CRITICAL REMEDY FOR BROWSER PRINT ENGINE WASH-OUTS */
        @media print {{
            .btn-pdf {{ display: none !important; }}
            
            html, body {{ 
                background-color: #08101e !important; 
                color: #e2eaf4 !important;
                -webkit-print-color-adjust: exact !important; 
                print-color-adjust: exact !important; 
            }}
            .header-title {{ color: #e2eaf4 !important; }}
            .header-sub {{ color: rgba(226,234,244,0.28) !important; }}
            .timestamp {{ color: rgba(226,234,244,0.28) !important; }}

            .metric-card, .table-shell {{ 
                background-color: #0d1a2d !important; 
                -webkit-print-color-adjust: exact !important;
                print-color-adjust: exact !important;
            }}
        }}

        /* METRIC CARDS */
        .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 28px; }}

        .metric-card {{
            background: var(--surface);
            border: 1px solid var(--border-subtle);
            border-radius: 12px;
            padding: 18px 20px;
            position: relative;
            overflow: hidden;
            transition: border-color 0.2s;
        }}
        .metric-card::before {{
            content: '';
            position: absolute;
            top: 0; left: 0; right: 0;
            height: 2px;
            border-radius: 12px 12px 0 0;
        }}
        .metric-card.critical::before {{ background: var(--critical); }}
        .metric-card.high::before {{ background: var(--high); }}
        .metric-card.accent::before {{ background: var(--accent); }}
        .metric-card.neutral::before {{ background: rgba(226,234,244,0.2); }}
        .metric-card:hover {{ border-color: var(--border); }}

        .metric-label {{
            font-size: 10px; font-weight: 500; letter-spacing: 0.08em;
            text-transform: uppercase; color: var(--text-muted); margin-bottom: 10px;
        }}
        .metric-value {{
            font-size: 28px; font-weight: 600;
            font-family: var(--mono); letter-spacing: -0.03em; line-height: 1;
        }}
        .metric-value.critical {{ color: var(--critical); }}
        .metric-value.high {{ color: var(--high); }}
        .metric-value.accent {{ color: var(--accent); }}
        .metric-value.muted {{ color: var(--text-secondary); }}
        .metric-sub {{ font-size: 11px; color: var(--text-muted); margin-top: 6px; font-family: var(--mono); }}

        /* TABLE */
        .table-shell {{
            background: var(--surface);
            border: 1px solid var(--border-subtle);
            border-radius: 14px;
            overflow: hidden;
        }}
        .table-toolbar {{
            display: flex; align-items: center; justify-content: space-between;
            padding: 14px 20px;
            border-bottom: 1px solid var(--border-subtle);
        }}
        .table-toolbar-left {{ display: flex; align-items: center; gap: 10px; }}
        .toolbar-title {{ font-size: 12px; font-weight: 500; color: var(--text-secondary); letter-spacing: 0.04em; }}
        .count-badge {{
            font-size: 10px; font-family: var(--mono); color: var(--accent);
            background: var(--accent-dim); border: 1px solid rgba(56,189,248,0.15);
            padding: 2px 7px; border-radius: 4px; font-weight: 500;
        }}
        .toolbar-meta {{ font-size: 11px; color: var(--text-muted); font-family: var(--mono); }}

        table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
        th {{
            padding: 10px 16px;
            text-align: left;
            font-size: 10px; font-weight: 500; letter-spacing: 0.07em;
            text-transform: uppercase;
            color: var(--text-muted);
            border-bottom: 1px solid var(--border-subtle);
            white-space: nowrap;
            background: transparent;
        }}
        td {{
            padding: 11px 16px;
            border-bottom: 1px solid var(--border-subtle);
            vertical-align: middle;
            color: var(--text-secondary);
        }}
        tr:last-child td {{ border-bottom: none; }}
        tbody tr:hover td {{ background: var(--accent-dim); color: var(--text-primary); }}

        .mono {{ font-family: var(--mono); font-size: 11.5px; }}
        .ip-src {{ color: var(--accent); font-family: var(--mono); font-size: 11.5px; }}
        .ip-dst {{ color: var(--text-secondary); font-family: var(--mono); font-size: 11.5px; }}
        .proto {{ color: var(--text-primary); font-weight: 500; font-family: var(--mono); font-size: 11.5px; }}
        .size-cell {{ font-family: var(--mono); font-size: 11px; color: var(--text-muted); }}
        .details-cell {{
            max-width: 280px; font-size: 11.5px; color: var(--text-muted);
            white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
        }}

        /* BADGES */
        .badge {{
            display: inline-flex; align-items: center; gap: 5px;
            font-size: 10px; font-weight: 600; letter-spacing: 0.06em;
            padding: 3px 8px; border-radius: 4px;
            font-family: var(--mono); white-space: nowrap;
        }}
        .badge-dot {{ width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0; }}

        .badge.critical {{
            color: var(--critical); background: var(--critical-bg); border: 1px solid var(--critical-border);
        }}
        .badge.critical .badge-dot {{ background: var(--critical); box-shadow: 0 0 4px var(--critical); }}

        .badge.high {{
            color: var(--high); background: var(--high-bg); border: 1px solid var(--high-border);
        }}
        .badge.high .badge-dot {{ background: var(--high); box-shadow: 0 0 4px var(--high); }}

        .badge.info {{
            color: var(--accent); background: var(--accent-dim); border: 1px solid rgba(56,189,248,0.18);
        }}
        .badge.info .badge-dot {{ background: var(--accent); }}

        /* FOOTER */
        .footer {{
            margin-top: 20px;
            display: flex; justify-content: space-between; align-items: center;
            padding-top: 16px;
            border-top: 1px solid var(--border-subtle);
        }}
        .footer-text {{ font-size: 11px; color: var(--text-muted); font-family: var(--mono); }}
        .footer-brand {{ font-size: 10px; color: var(--text-muted); opacity: 0.5; font-family: var(--mono); }}
    </style>
</head>
<body>
<div class="layout">

    <div class="header">
        <div class="header-left">
            <div class="header-title">Network Forensic Audit Ledger</div>
            <div class="header-sub">TShark packet-stream ingestion &middot; SQLite alert log</div>
        </div>
        <div class="header-right">
            <button class="btn-pdf" onclick="window.print()">
                📁 Save as PDF
            </button>
            <div class="timestamp" id="ts"></div>
        </div>
    </div>

    <div class="metrics">
        <div class="metric-card critical">
            <div class="metric-label">Critical Breaches</div>
            <div class="metric-value critical">{critical_count}</div>
            <div class="metric-sub">CRITICAL alerts</div>
        </div>
        <div class="metric-card high">
            <div class="metric-label">Insecure Protocol Flags</div>
            <div class="metric-value high">{high_count}</div>
            <div class="metric-sub">HIGH severity</div>
        </div>
        <div class="metric-card accent">
            <div class="metric-label">Total Incidents</div>
            <div class="metric-value accent">{total_count}</div>
            <div class="metric-sub">all alerts</div>
        </div>
        <div class="metric-card neutral">
            <div class="metric-label">Unique Source IPs</div>
            <div class="metric-value muted">{unique_ips}</div>
            <div class="metric-sub">distinct origins</div>
        </div>
    </div>

    <div class="table-shell">
        <div class="table-toolbar">
            <div class="table-toolbar-left">
                <span class="toolbar-title">Alert log</span>
                <span class="count-badge">{total_count} rows</span>
            </div>
            <span class="toolbar-meta">ordered by id desc</span>
        </div>
        <table>
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Protocol</th>
                    <th>Size</th>
                    <th>Severity</th>
                    <th>Forensic scope</th>
                </tr>
            </thead>
            <tbody>
"""

    for log in logs:
        timestamp, src, dst, proto, length, alert_type, details = log
        label = alert_type.split(':')[0]
        if "CRITICAL" in alert_type:
            badge_class = "critical"
        elif "HIGH" in alert_type:
            badge_class = "high"
        else:
            badge_class = "info"

        html_content += f"""
                <tr>
                    <td class="mono">{timestamp}</td>
                    <td class="ip-src">{src}</td>
                    <td class="ip-dst">{dst}</td>
                    <td class="proto">{proto}</td>
                    <td class="size-cell">{length} B</td>
                    <td><span class="badge {badge_class}"><span class="badge-dot"></span>{label}</span></td>
                    <td class="details-cell" title="{details}">{details}</td>
                </tr>
"""

    html_content += f"""
            </tbody>
        </table>
    </div>

    <div class="footer">
        <span class="footer-text">network_report.html &middot; auto-generated</span>
        <span class="footer-brand">sniffer.py &rarr; network_logs.db &rarr; report</span>
    </div>

</div>
<script>
    const now = new Date();
    document.getElementById('ts').textContent =
        now.toISOString().replace('T',' ').slice(0,19) + ' UTC';
</script>
</body>
</html>
"""

    with open('network_report.html', 'w', encoding='utf-8') as f:
        f.write(html_content)
    print("\n[+] Report built successfully! Open 'network_report.html' in your browser.")


if __name__ == "__main__":
    generate_report()