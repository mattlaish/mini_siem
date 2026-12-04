#!/usr/bin/env python3
"""
mini-SIEM — single entry point
===============================
Runs the syslog listener AND the web dashboard together in one process,
so one command starts everything:

    sudo python3 siem.py

Options (all optional):
    --port 514              syslog listen port
    --protocol both         udp | tcp | both
    --host 0.0.0.0          syslog bind address
    --db siem.db            SQLite database path
    --dashboard-host 127.0.0.1
    --dashboard-port 8080
    --no-dashboard          run the listener only

The individual scripts (listener.py / dashboard.py) still work as separate
services on one host. They must share the same local receive journal.

Note: running this combined process with sudo (for port 514) means the
dashboard also runs as root. Keep --dashboard-host on 127.0.0.1 and use
an SSH tunnel for remote access, or use the setcap / port-redirect
options in the README to avoid root entirely.
"""

import argparse
from datetime import datetime, timezone
import signal
import sys
import threading
import time

from listener import ListenerRuntimeReporter, tcp_listener, udp_listener
import dashboard
import db as dbmod


def main():
    ap = argparse.ArgumentParser(description="mini-SIEM (listener + dashboard)")
    ap.add_argument("--host", default="0.0.0.0", help="syslog bind address")
    ap.add_argument("--port", default="514",
                    help="syslog port(s), comma-separated (default 514; e.g. 514,10514)")
    ap.add_argument("--protocol", choices=["udp", "tcp", "both"], default="both")
    ap.add_argument("--db", default="siem.db", help="SQLite path (fallback if no db-config.json / --db-config)")
    ap.add_argument("--db-config", default=None, help="path to db-config.json (sqlite/postgres selector)")
    ap.add_argument("--db-credentials", default=None, help="PostgreSQL credential overlay; secure split deployments should use separate services")
    ap.add_argument("--auth-config", default=None, help="path to auth-config.json (login/OAuth/SAML)")
    ap.add_argument("--dashboard-host", default="127.0.0.1")
    ap.add_argument("--dashboard-port", type=int, default=8080)
    ap.add_argument("--no-dashboard", action="store_true", help="run the listener only")
    args = ap.parse_args()

    db_cfg = dbmod.load_config(args.db_config, sqlite_fallback=args.db,
                               credentials_path=args.db_credentials)
    print(f"[db] backend: {dbmod.describe(db_cfg)}")
    boundary = db_cfg.get("postgres_privilege_boundary") or {}
    if db_cfg.get("backend") == "postgres" and boundary.get("enabled") and not args.no_dashboard:
        print("[error] PostgreSQL privilege boundary requires separate listener and dashboard processes; "
              "the combined siem.py process would share both trust domains.", file=sys.stderr)
        sys.exit(2)

    # Resolve syslog listen ports. Precedence:
    #   1. --port on the command line (explicit override), else
    #   2. "listen_ports" saved in the config file by configure-db.py, else
    #   3. default 514.
    port_arg_given = any(a == "--port" or a.startswith("--port=") for a in sys.argv[1:])
    if port_arg_given:
        try:
            ports = [int(p.strip()) for p in str(args.port).split(",") if p.strip()]
        except ValueError:
            print(f"[error] invalid --port value: {args.port!r}", file=sys.stderr)
            sys.exit(1)
    else:
        ports = db_cfg.get("listen_ports") or [int(p.strip()) for p in str(args.port).split(",") if p.strip()]
    if not ports:
        ports = [514]
    print(f"[listen] syslog ports: {', '.join(map(str, ports))}")
    import capacity
    from durable_ingest import DurableIngest
    from ingest_settings_store import for_listener
    runtime_cfg = for_listener(db_cfg)
    ingest = capacity.ingest_settings(runtime_cfg)
    pipeline = DurableIngest(runtime_cfg, processes=ingest["processes"], threads=ingest["threads"], listen_port=ports[0])
    if pipeline.owner is None:
        raise RuntimeError("Another receive-worker generation still owns this spool; wait for it to stop")
    runtime_reporter = ListenerRuntimeReporter(runtime_cfg)
    runtime_reporter.set_pipeline(pipeline)

    def receiver(transport):
        def on_message(raw, source_ip):
            received_at = datetime.now(timezone.utc).isoformat()
            accepted = pipeline.submit(raw, source_ip, transport=transport, received_at=received_at)
            if accepted:
                runtime_reporter.record_success(received_at, source_ip=source_ip)
            else:
                runtime_reporter.record_drop(source_ip)
                if transport != "udp":
                    raise OSError("Receive buffer is full")
            return accepted
        return on_message

    threads = []
    for p in ports:
        if args.protocol in ("udp", "both"):
            threads.append(threading.Thread(
                target=udp_listener, args=(args.host, p, receiver("udp"), ingest["udp_buffer_kb"] * 1024), daemon=True))
        if args.protocol in ("tcp", "both"):
            threads.append(threading.Thread(
                target=tcp_listener, args=(args.host, p, receiver("tcp")), daemon=True))

    runtime_reporter.set_threads(threads)

    if not args.no_dashboard:
        dashboard.DB_CONFIG = db_cfg
        dashboard.init_auth(args.auth_config)
        # API acceptance persists to the same journal; storage and checks run
        # independently, just as they do for device syslog.
        dashboard.set_ingest_hook(receiver("api"), None)
        dashboard.start_triage_worker()
        dashboard.start_automation_workers()
        def run_dashboard():
            from waitress import serve
            serve(dashboard.app, host=args.dashboard_host,
                  port=args.dashboard_port, threads=8)

        threads.append(threading.Thread(target=run_dashboard, daemon=True))

    for t in threads:
        t.start()
    runtime_reporter.start()

    dash = ("disabled" if args.no_dashboard
            else f"http://{args.dashboard_host}:{args.dashboard_port}")
    print(f"mini-SIEM running — syslog {args.protocol} on {args.host}:{','.join(map(str, ports))}, "
          f"dashboard: {dash}, db: {dbmod.describe(db_cfg)}")
    print("Press Ctrl+C to stop.")
    def terminate(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminate)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        pipeline.stop()
        runtime_reporter.stop()


if __name__ == "__main__":
    main()
