[Unit]
Description=Patroni (PostgreSQL high availability)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=postgres
Group=postgres
ExecStart=/usr/bin/patroni /etc/patroni/config.yml
ExecReload=/bin/kill -HUP $MAINPID
# Stopping Patroni leaves PostgreSQL running (as Patroni's own packaging does); the failover script kills postgres itself.
KillMode=process
TimeoutSec=60
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
