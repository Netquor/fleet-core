# Managed by deploy/cluster/40-fleetcore.sh. Bootstrap variables only: every other setting lives in the database
# and is changed through SettingsService.
DATABASE_URL=postgres://@@DB_ROLE@@:@@PG_FLEETCORE_PASSWORD@@@@@LB_IP@@:@@LB_PG_PRIMARY_PORT@@/@@DB_NAME@@
FLEETCORE_LISTEN=0.0.0.0:@@FLEETCORE_PORT@@
FLEETCORE_API_KEY=@@FLEETCORE_API_KEY@@
FLEETCORE_MASTER_KEY=@@FLEETCORE_MASTER_KEY@@
FLEETCORE_DB_MAX_CONNECTIONS=@@FLEETCORE_DB_MAX_CONNECTIONS@@
RUST_LOG=info
