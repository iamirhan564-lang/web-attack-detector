import csv
import datetime
import html
import json
import os
import re
import urllib.parse
import urllib.request

# Безопасное подключение настроек Telegram (работает даже без config.py)
try:
    from config import TELEGRAM_CHAT_ID, TELEGRAM_TOKEN
except ImportError:
    TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
    TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")


def send_telegram_message(text):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        return False
    try:
        url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
        data = json.dumps({"chat_id": TELEGRAM_CHAT_ID, "text": text}).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
        return True
    except Exception as e:
        print(f"⚠️ Ошибка отправки в Telegram (возможно, нет доступа к API): {e}")
        return False


LOG_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>.+?)(?:\s+HTTP/[^"]+)?"\s+(?P<status>\d{3})'
)


def parse_log_metadata(line):
    match = LOG_LINE_RE.search(line)
    if match:
        return {
            "ip": match.group("ip"),
            "timestamp": match.group("time"),
            "method": match.group("method"),
            "path": match.group("path"),
            "status": int(match.group("status")),
        }
    parts = line.split(" ")
    return {
        "ip": parts[0] if parts else "unknown",
        "timestamp": "—",
        "method": "GET",
        "path": "—",
        "status": 0,
    }


def main():
    with open("signatures.json", "r", encoding="utf-8") as sig_file:
        attack_patterns = json.load(sig_file)

    severity_rank = {"High": 3, "Medium": 2, "Low": 1}
    sorted_rules = sorted(
        attack_patterns.items(),
        key=lambda item: severity_rank.get(item[1].get("severity", "Low"), 0),
        reverse=True,
    )

    attack_stats = {}
    type_stats = {}
    severity_stats = {"High": 0, "Medium": 0, "Low": 0}
    detailed_logs = []
    total_requests = 0

    print("🔍 Запуск системы анализа логов Web Attack Detector (Regex + URL Decode)...")
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        print("ℹ️ Telegram-уведомления пропущены (не задан config.py или переменные окружения).\n")

    with open("logs.txt", "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue

            total_requests += 1
            decoded_line = urllib.parse.unquote(line)

            for attack_name, data in sorted_rules:
                matched = False
                for pattern in data["patterns"]:
                    if re.search(pattern, decoded_line):
                        meta = parse_log_metadata(line)
                        ip = meta["ip"]
                        sev = data["severity"]

                        print(f"🚨 [РИСК: {sev}] {attack_name} | IP: {ip}")

                        attack_stats[ip] = attack_stats.get(ip, 0) + 1
                        type_stats[attack_name] = type_stats.get(attack_name, 0) + 1
                        severity_stats[sev] = severity_stats.get(sev, 0) + 1

                        detailed_logs.append(
                            {
                                "ip": ip,
                                "attack": attack_name,
                                "severity": sev,
                                "timestamp": meta["timestamp"],
                                "method": meta["method"],
                                "path": meta["path"],
                                "status": meta["status"],
                                "raw_log": line,
                            }
                        )

                        if sev == "High":
                            alert_text = (
                                f"🚨 ОБНАРУЖЕНА АТАКА!\n"
                                f"Тип: {attack_name}\n"
                                f"IP: {ip}\n"
                                f"Уровень: {sev}"
                            )
                            if send_telegram_message(alert_text):
                                print("📱 Уведомление отправлено в Telegram!")

                        matched = True
                        break
                if matched:
                    break

    # Сортируем статистику по убыванию числа атак
    sorted_attack_stats = dict(sorted(attack_stats.items(), key=lambda x: x[1], reverse=True))
    sorted_type_stats = dict(sorted(type_stats.items(), key=lambda x: x[1], reverse=True))
    total_attacks = sum(sorted_attack_stats.values())
    generated_at = datetime.datetime.now().strftime("%d.%m.%Y %H:%M")

    # 1. Сохраняем CSV-отчет
    with open("report.csv", "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile, delimiter=";")
        writer.writerow(["IP-адрес", "Количество атак", "Уровень риска"])
        for ip, count in sorted_attack_stats.items():
            risk = "Высокий" if count >= 5 else "Средний" if count >= 3 else "Низкий"
            writer.writerow([ip, count, risk])

    # 2. Сохраняем JSON-отчет для веб-дашборда
    report_data = {
        "date": generated_at,
        "total_requests": total_requests,
        "clean_requests": max(0, total_requests - total_attacks),
        "total_attacks": total_attacks,
        "attack_stats": sorted_attack_stats,
        "type_stats": sorted_type_stats,
        "severity_stats": severity_stats,
        "details": detailed_logs,
    }

    with open("report.json", "w", encoding="utf-8") as jsonfile:
        json.dump(report_data, jsonfile, ensure_ascii=False, indent=4)

    # 3. Сохраняем список команд для блокировки (Firewall)
    with open("blocklist.txt", "w", encoding="utf-8") as blockfile:
        blockfile.write("=== РЕКОМЕНДАЦИИ ПО БЛОКИРОВКЕ IP ===\n")
        blockfile.write(f"Сгенерировано: {generated_at}\n\n")
        blockfile.write("Для Windows (выполнить в cmd / PowerShell от администратора):\n")
        for ip in sorted_attack_stats.keys():
            blockfile.write(
                f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}\n'
            )

        blockfile.write("\nДля Linux (iptables):\n")
        for ip in sorted_attack_stats.keys():
            blockfile.write(f"sudo iptables -A INPUT -s {ip} -j DROP\n")

        blockfile.write("\nДля Linux (UFW):\n")
        for ip in sorted_attack_stats.keys():
            blockfile.write(f"sudo ufw deny from {ip} to any\n")

    # 4. Генерируем автономный HTML-снимок report.html
    rows_html = "".join(
        f"<tr><td><code>{html.escape(ip)}</code></td>"
        f"<td style='color:#ef4444; font-weight:700;'>{count}</td></tr>"
        for ip, count in sorted_attack_stats.items()
    )
    report_html = f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Web Attack Detector — Автономный отчёт</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b0f17; color: #e2e8f0; padding: 24px; margin: 0; }}
        .container {{ max-width: 1040px; margin: 0 auto; background: #111827; padding: 32px; border-radius: 16px; border: 1px solid rgba(255,255,255,0.08); }}
        h1 {{ color: #f8fafc; margin-top: 0; font-size: 24px; }}
        .sub {{ color: #94a3b8; font-size: 14px; margin-bottom: 24px; }}
        .stats-cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
        .card {{ background: #1e293b; padding: 20px; border-radius: 12px; border-left: 4px solid #ef4444; }}
        .card h3 {{ margin: 0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }}
        .card p {{ margin: 8px 0 0; font-size: 28px; font-weight: 700; color: #f8fafc; }}
        .charts-row {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; margin-bottom: 24px; }}
        .chart-box {{ background: #1e293b; padding: 20px; border-radius: 12px; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid rgba(255,255,255,0.08); }}
        th {{ color: #94a3b8; font-size: 12px; text-transform: uppercase; }}
        a {{ color: #38bdf8; text-decoration: none; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ Web Attack Detector — Сводный отчёт</h1>
        <div class="sub">Дата генерации: {generated_at} · Полная интерактивная версия: <a href="index.html">открыть главный дашборд →</a></div>
        <div class="stats-cards">
            <div class="card"><h3>Проверено запросов</h3><p>{total_requests}</p></div>
            <div class="card"><h3>Всего атак</h3><p>{total_attacks}</p></div>
            <div class="card"><h3>Критичных угроз (High)</h3><p>{severity_stats['High']}</p></div>
            <div class="card"><h3>Атакующих IP</h3><p>{len(sorted_attack_stats)}</p></div>
        </div>
        <div class="charts-row">
            <div class="chart-box"><h3 style="margin-top:0;text-align:center;">Топ атакующих IP</h3><canvas id="ipChart"></canvas></div>
            <div class="chart-box"><h3 style="margin-top:0;text-align:center;">Типы атак</h3><canvas id="typeChart"></canvas></div>
        </div>
        <table>
            <tr><th>IP-адрес нарушителя</th><th>Количество атак</th></tr>
            {rows_html}
        </table>
    </div>
    <script>
        new Chart(document.getElementById('ipChart'), {{
            type: 'bar',
            data: {{ labels: {json.dumps(list(sorted_attack_stats.keys()))}, datasets: [{{ label: 'Атак', data: {json.dumps(list(sorted_attack_stats.values()))}, backgroundColor: '#ef4444', borderRadius: 6 }}] }},
            options: {{ plugins: {{ legend: {{ display: false }} }}, scales: {{ y: {{ beginAtZero: true, ticks: {{ color: '#94a3b8' }} }}, x: {{ ticks: {{ color: '#94a3b8' }} }} }} }}
        }});
        new Chart(document.getElementById('typeChart'), {{
            type: 'doughnut',
            data: {{ labels: {json.dumps(list(sorted_type_stats.keys()), ensure_ascii=False)}, datasets: [{{ data: {json.dumps(list(sorted_type_stats.values()))}, backgroundColor: ['#ef4444', '#f59e0b', '#38bdf8', '#10b981', '#a855f7'], borderWidth: 0 }}] }},
            options: {{ plugins: {{ legend: {{ labels: {{ color: '#cbd5e1' }} }} }} }}
        }});
    </script>
</body>
</html>
"""
    with open("report.html", "w", encoding="utf-8") as htmlfile:
        htmlfile.write(report_html)

    print(f"\n📊 Проверено строк: {total_requests} | Найдено атак: {total_attacks} | Уникальных IP нарушителей: {len(sorted_attack_stats)}")
    print("💾 Сохранены файлы: report.json, report.csv, blocklist.txt, report.html")
    print("✅ Работа завершена успешно.")


if __name__ == "__main__":
    main()
