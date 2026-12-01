import datetime
import random

attacker_ips = [
    "45.55.12.99",
    "85.12.34.56",
    "203.0.113.42",
    "198.51.100.7",
    "192.241.221.5",
    "185.220.101.14",
]
normal_ips = ["194.32.12.45", "172.16.254.1", "66.249.66.1", "10.0.0.15", "192.168.1.24"]

normal_urls = [
    ("/index.html", 200),
    ("/about.html", 200),
    ("/contacts", 200),
    ("/images/logo.png", 200),
    ("/news", 200),
    ("/assets/style.css", 200),
    ("/schedule.html", 200),
]

attacks = [
    ("GET", "/login.php?id=1%20UNION%20SELECT%20password%20FROM%20users", 200, "Mozilla/5.0"),
    ("POST", "/index.php?user=admin'%20OR%201=1%20--", 200, "Mozilla/5.0"),
    ("GET", "/search?q=<script>alert(1)</script>", 200, "Mozilla/5.0"),
    ("GET", "/comments?msg=%3Cscript%3Edocument.cookie%3C/script%3E", 200, "Mozilla/5.0"),
    ("GET", "/../../etc/passwd", 403, "Mozilla/5.0"),
    ("GET", "/download?file=..%2F..%2Fetc%2Fpasswd", 403, "Mozilla/5.0"),
    ("GET", "/wp-login.php", 404, "Mozilla/5.0"),
    ("GET", "/.git/config", 403, "Mozilla/5.0"),
    ("GET", "/admin/panel", 403, "Mozilla/5.0"),
    ("GET", "/products.php?id=1", 200, "sqlmap/1.5"),
    ("GET", "/cgi-bin/status", 404, "Nikto/2.1.6"),
]

base_time = datetime.datetime(2026, 11, 28, 10, 0, 0)

with open("logs.txt", "w", encoding="utf-8") as file:
    for i in range(1000):
        ts = (base_time + datetime.timedelta(seconds=i * 3)).strftime("%d/%b/%Y:%H:%M:%S +0300")
        if random.random() < 0.06:
            ip = random.choice(attacker_ips)
            method, url, status, ua = random.choice(attacks)
            size = random.randint(120, 1950)
            line = f'{ip} - - [{ts}] "{method} {url} HTTP/1.1" {status} {size} (User-Agent: {ua})\n'
        else:
            ip = random.choice(normal_ips)
            url, status = random.choice(normal_urls)
            size = random.randint(400, 6200)
            line = f'{ip} - - [{ts}] "GET {url} HTTP/1.1" {status} {size}\n'
        file.write(line)

print("✅ Файл logs.txt успешно перезаписан! Сгенерировано 1000 строк.")
