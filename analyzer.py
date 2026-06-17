from scapy.all import sniff, IP, TCP, UDP, ICMP, wrpcap
from collections import defaultdict
from datetime import datetime
import signal
import sys

# ── Statistics Storage ──
stats = {
    "total": 0,
    "TCP": 0,
    "UDP": 0,
    "ICMP": 0,
    "other": 0
}
ip_counter = defaultdict(int)
start_time = datetime.now()
captured_packets = []

# ── Threat Detection Storage ──
port_scan_tracker = defaultdict(set)
icmp_flood_tracker = defaultdict(int)
alerts = []

# ── Suspicious Ports ──
SUSPICIOUS_PORTS = {
    22: "SSH", 23: "Telnet", 3389: "RDP",
    4444: "Metasploit", 1337: "Hacker Port",
    8080: "Alt HTTP", 6666: "IRC/Backdoor"
}

# ── Alert Printer ──
def raise_alert(level, message):
    timestamp = datetime.now().strftime("%H:%M:%S")
    alert = f"[{timestamp}] [{level}] {message}"
    alerts.append((level, alert))
    colors = {"CRITICAL": "\033[91m", "WARNING": "\033[93m", "INFO": "\033[94m"}
    reset = "\033[0m"
    color = colors.get(level, reset)
    print(f"\n{color}⚠️  ALERT: {alert}{reset}\n")

# ── Packet Handler ──
def packet_callback(packet):
    timestamp = datetime.now().strftime("%H:%M:%S")

    if IP in packet:
        stats["total"] += 1
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        ip_counter[src_ip] += 1
        captured_packets.append(packet)

        if TCP in packet:
            stats["TCP"] += 1
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            print(f"[{timestamp}] TCP  {src_ip}:{src_port} → {dst_ip}:{dst_port}")

            port_scan_tracker[src_ip].add(dst_port)
            if len(port_scan_tracker[src_ip]) > 10:
                raise_alert("CRITICAL",
                    f"PORT SCAN detected from {src_ip} "
                    f"— {len(port_scan_tracker[src_ip])} ports scanned!")

            if dst_port in SUSPICIOUS_PORTS:
                raise_alert("WARNING",
                    f"Suspicious port {dst_port} "
                    f"({SUSPICIOUS_PORTS[dst_port]}) "
                    f"accessed by {src_ip}")

        elif UDP in packet:
            stats["UDP"] += 1
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"[{timestamp}] UDP  {src_ip}:{src_port} → {dst_ip}:{dst_port}")

        elif ICMP in packet:
            stats["ICMP"] += 1
            print(f"[{timestamp}] ICMP {src_ip} → {dst_ip}")

            icmp_flood_tracker[src_ip] += 1
            if icmp_flood_tracker[src_ip] == 20:
                raise_alert("WARNING",
                    f"ICMP FLOOD suspected from {src_ip} "
                    f"— {icmp_flood_tracker[src_ip]} ICMP packets!")
        else:
            stats["other"] += 1

# ── HTML Report Generator ──
def generate_report(duration, pcap_file):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    top_ips = sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:5]

    # Protocol chart bars
    total = stats["total"] if stats["total"] > 0 else 1
    tcp_pct  = round(stats["TCP"]  / total * 100)
    udp_pct  = round(stats["UDP"]  / total * 100)
    icmp_pct = round(stats["ICMP"] / total * 100)
    other_pct= round(stats["other"]/ total * 100)

    # Alerts HTML
    alert_rows = ""
    if alerts:
        for level, msg in alerts:
            color = "#e74c3c" if level == "CRITICAL" else "#f39c12"
            alert_rows += f"""
            <tr>
                <td><span style="color:{color};font-weight:bold">{level}</span></td>
                <td>{msg}</td>
            </tr>"""
    else:
        alert_rows = "<tr><td colspan='2' style='color:#27ae60'>✅ No threats detected</td></tr>"

    # Top IPs HTML
    ip_rows = ""
    for ip, count in top_ips:
        bar_width = int(count / max(v for _, v in top_ips) * 200)
        ip_rows += f"""
        <tr>
            <td>{ip}</td>
            <td>{count}</td>
            <td><div style="background:#3498db;height:16px;width:{bar_width}px;border-radius:4px"></div></td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Network Traffic Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; background: #1a1a2e; color: #eee; margin: 0; padding: 20px; }}
        h1 {{ color: #3498db; text-align: center; }}
        h2 {{ color: #3498db; border-bottom: 1px solid #3498db; padding-bottom: 6px; }}
        .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin: 20px 0; }}
        .card {{ background: #16213e; border-radius: 10px; padding: 20px; }}
        .stat {{ font-size: 2em; font-weight: bold; color: #3498db; }}
        .label {{ color: #aaa; font-size: 0.9em; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th {{ background: #0f3460; padding: 10px; text-align: left; }}
        td {{ padding: 8px 10px; border-bottom: 1px solid #333; }}
        .bar-bg {{ background: #0f3460; border-radius: 6px; height: 24px; margin: 6px 0; position: relative; }}
        .bar-fill {{ height: 24px; border-radius: 6px; display: flex; align-items: center; padding-left: 8px; font-size: 0.85em; }}
        .footer {{ text-align: center; color: #555; margin-top: 30px; font-size: 0.85em; }}
    </style>
</head>
<body>
    <h1>🛡️ Network Traffic Analyzer Report</h1>
    <p style="text-align:center;color:#aaa">Generated: {timestamp} &nbsp;|&nbsp; Duration: {duration}s &nbsp;|&nbsp; Saved: {pcap_file}</p>

    <div class="grid">
        <div class="card">
            <div class="label">Total Packets</div>
            <div class="stat">{stats['total']}</div>
        </div>
        <div class="card">
            <div class="label">Alerts Triggered</div>
            <div class="stat" style="color:{'#e74c3c' if alerts else '#27ae60'}">{len(alerts)}</div>
        </div>
        <div class="card">
            <div class="label">Duration</div>
            <div class="stat">{duration}s</div>
        </div>
        <div class="card">
            <div class="label">Pcap File</div>
            <div style="color:#3498db;word-break:break-all">{pcap_file}</div>
        </div>
    </div>

    <div class="card" style="margin:20px 0">
        <h2>Protocol Breakdown</h2>
        <div class="label">TCP</div>
        <div class="bar-bg"><div class="bar-fill" style="background:#3498db;width:{tcp_pct}%">{stats['TCP']} ({tcp_pct}%)</div></div>
        <div class="label">ICMP</div>
        <div class="bar-bg"><div class="bar-fill" style="background:#e74c3c;width:{icmp_pct}%">{stats['ICMP']} ({icmp_pct}%)</div></div>
        <div class="label">UDP</div>
        <div class="bar-bg"><div class="bar-fill" style="background:#2ecc71;width:{udp_pct}%">{stats['UDP']} ({udp_pct}%)</div></div>
        <div class="label">Other</div>
        <div class="bar-bg"><div class="bar-fill" style="background:#95a5a6;width:{other_pct}%">{stats['other']} ({other_pct}%)</div></div>
    </div>

    <div class="grid">
        <div class="card">
            <h2>Top 5 Source IPs</h2>
            <table>
                <tr><th>IP Address</th><th>Packets</th><th>Volume</th></tr>
                {ip_rows}
            </table>
        </div>
        <div class="card">
            <h2>Security Alerts</h2>
            <table>
                <tr><th>Level</th><th>Alert</th></tr>
                {alert_rows}
            </table>
        </div>
    </div>

    <div class="footer">
        Network Traffic Analyzer — Built with Python & Scapy &nbsp;|&nbsp; Yuvan Reddy
    </div>
</body>
</html>"""

    report_file = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    with open(report_file, "w") as f:
        f.write(html)
    print(f"📄 HTML Report saved to: {report_file}")
    return report_file

# ── Summary + Save ──
def print_summary(sig=None, frame=None):
    end_time = datetime.now()
    duration = (end_time - start_time).seconds

    pcap_file = f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
    wrpcap(pcap_file, captured_packets)
    print(f"\n✅ Packets saved to: {pcap_file}")

    report_file = generate_report(duration, pcap_file)

    print("\n" + "="*55)
    print("        NETWORK TRAFFIC ANALYZER — SUMMARY")
    print("="*55)
    print(f"  Duration        : {duration} seconds")
    print(f"  Total Packets   : {stats['total']}")
    print(f"  TCP Packets     : {stats['TCP']}")
    print(f"  UDP Packets     : {stats['UDP']}")
    print(f"  ICMP Packets    : {stats['ICMP']}")
    print(f"  Other Packets   : {stats['other']}")
    print(f"  Pcap File       : {pcap_file}")
    print(f"  HTML Report     : {report_file}")

    print("\n  Top 5 Source IPs:")
    print("  " + "-"*35)
    top_ips = sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:5]
    for ip, count in top_ips:
        print(f"  {ip:<25} {count} packets")

    print("\n  Security Alerts:")
    print("  " + "-"*35)
    if alerts:
        for level, alert in alerts:
            print(f"  {alert}")
    else:
        print("  No alerts triggered.")

    print("="*55)
    sys.exit(0)

# ── Handle Ctrl+C ──
signal.signal(signal.SIGINT, print_summary)

# ── Start ──
print("="*55)
print("   Network Traffic Analyzer — RUNNING")
print("   Interface : eth0")
print("   Threat Detection : ENABLED")
print("   Pcap Saving      : ENABLED")
print("   HTML Report      : ENABLED")
print("   Press Ctrl+C to stop and see summary")
print("="*55 + "\n")

sniff(iface="eth0", prn=packet_callback, store=False)
