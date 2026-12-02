#!/bin/bash
# Minimal "fintech" web app for the capstone (no packages to install -> boots in seconds).
mkdir -p /opt/app && cat > /opt/app/index.html <<'HTML'
<!doctype html><html><head><title>Capstone Fintech Portal</title></head>
<body style="font-family:sans-serif;max-width:640px;margin:40px auto">
<h1>Capstone Fintech Portal</h1>
<p>Served from EC2 behind an Application Load Balancer, protected by AWS WAF, TLS terminated with an ACM certificate.</p>
<form action="/" method="get"><input name="q" placeholder="Search transactions"><button>Search</button></form>
</body></html>
HTML
cat > /etc/systemd/system/capstone-app.service <<'UNIT'
[Unit]
Description=Capstone demo web app
After=network.target
[Service]
WorkingDirectory=/opt/app
ExecStart=/usr/bin/python3 -m http.server 80
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable --now capstone-app
