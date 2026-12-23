#!/bin/sh
# Install the small test service on the client or the server: endpoint.sh ADDRESS TCP_PORTS UDP_PORTS
set -e
mkdir -p /opt/firescribe
mv /tmp/service.py /tmp/probe.py /opt/firescribe/
cat > /etc/systemd/system/firescribe-service.service <<UNIT
[Unit]
Description=FireScribe lab test service
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 /opt/firescribe/service.py --address $1 --tcp "$2" --udp "$3"
Restart=always
RestartSec=1
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q firescribe-service
systemctl restart firescribe-service
