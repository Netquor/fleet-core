[Unit]
Description=fleetcore (Apple MDM server)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fleetcore
Group=fleetcore
EnvironmentFile=/etc/fleetcore/fleetcore.env
ExecStart=/opt/fleetcore/fleetcore serve
Restart=always
RestartSec=2
LimitNOFILE=@@FLEETCORE_NOFILE@@
NoNewPrivileges=true
ProtectSystem=full
PrivateTmp=true

[Install]
WantedBy=multi-user.target
