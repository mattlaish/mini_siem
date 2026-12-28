"""Supervise source-owned storage and separately queued event processing."""
import atexit
import json
import multiprocessing as mp
import os
import signal
import threading
import time
import uuid

import db
from ingest_journal import COUNT_REFUSED, FileLock, Journal, source_key, _private_file


class StopToken:
    """A killed worker cannot strand a multiprocessing Event's internal lock."""
    def __init__(self, path):
        self.path = path

    def is_set(self):
        return self.path.exists()

    def set(self):
        os.close(_private_file(self.path))

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while not self.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.1, remaining))
        return True


def _worker(config, generation, index, count, kind, stop, listen_port, assignments):
    """All generations retain a shared kernel lock until their work has ended."""
    from event_work import EventWorker, PROCESSING_STAGES, store_batch
    from listener import Storage
    from normalize import FieldIndexer

    journal = Journal(config)
    guard = FileLock(journal.root / "generation.lock", shared=True)
    os.lseek(guard.fd, 0, os.SEEK_SET)
    if os.read(guard.fd, 128).decode() != generation:
        guard.close()
        return
    if mp.current_process().name != "MainProcess":
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    name = f"{generation}:{kind}:{index}"
    store = None
    parent = mp.parent_process()
    last_beat, refreshed = 0, 0
    try:
        while not stop.is_set():
            if parent is not None and not parent.is_alive():
                break
            worked = False
            error = ""
            try:
                if store is None:
                    if kind == "ingest":
                        store = Storage(db_config=config)
                        try:
                            fields = FieldIndexer(store, background=False)
                        except BaseException:
                            store.close()
                            store = None
                            raise
                    else:
                        store = EventWorker(config, index, count, listen_port)
                if kind == "ingest":
                    if time.monotonic() - refreshed >= 5:
                        fields._reload()
                        store.conn.commit()
                        refreshed = time.monotonic()
                    rows = journal.next_batch(index, count, assignments,
                                              int((config.get("ingest") or {}).get("batch_size", 64)))
                    if rows:
                        try:
                            store_batch(store, rows, fields.extract,
                                        lambda log_id, event, count: fields._maybe_capture_unidentified(
                                            log_id, event, count, commit=False))
                            journal.acknowledge(rows)
                            worked = True
                        except Exception as exc:
                            journal.failed(rows[0]["source"], exc)
                            raise
                else:
                    # Failure in one stage must not suppress the other stages.
                    for stage in PROCESSING_STAGES:
                        try:
                            worked = store.run_once(stage) or worked
                        except Exception as exc:
                            error = type(exc).__name__
                            try:
                                store.real.rollback()
                            except Exception:  # noqa: BLE001
                                try:
                                    store.close()
                                except Exception:  # noqa: BLE001
                                    pass
                                store = None
                                break
            except Exception as exc:
                error = type(exc).__name__
                if store is not None:
                    conn = store.conn if kind == "ingest" else store.real
                    try:
                        conn.rollback()
                    except Exception:  # noqa: BLE001
                        try:
                            store.close()
                        except Exception:  # noqa: BLE001
                            pass
                        store = None
            if time.monotonic() - last_beat >= 2 or error:
                journal.heartbeat(name, error, store.telemetry if kind == "event" and store is not None else {})
                last_beat = time.monotonic()
            if not worked:
                stop.wait(0.1 if not error else 1)
    finally:
        try:
            if store is not None:
                store.close()
        finally:
            guard.close()


class DurableIngest:
    def __init__(self, config, processes=1, threads=2, detection_workers=None, listen_port=514, start=True):
        from capacity import validate
        _, error = validate(config.get("ingest") or {})
        if error:
            raise ValueError(error)
        self.config = config
        self.journal = Journal(config)
        self.count = int(processes) if int(processes) > 1 else int(threads)
        self.mode = "processes" if int(processes) > 1 else "threads"
        self.detection_count = int(detection_workers or (config.get("ingest") or {}).get("detection_workers", 1))
        if not 1 <= self.count <= 32 or not 1 <= self.detection_count <= 32:
            raise ValueError("Worker count must be between 1 and 32")
        self.assignments = {source_key(k): v for k, v in (config.get("ingest") or {}).get("source_assignments", {}).items()}
        if any(type(v) is not int or not 0 <= v < self.count for v in self.assignments.values()):
            raise ValueError("Each source assignment must name an existing receive worker index")
        self.listen_port = listen_port
        from collection_status import effective_settings
        self.effective_settings = effective_settings(config, processes=int(processes), threads=int(threads))
        self.effective_settings["detection_workers"] = self.detection_count
        self.generation = uuid.uuid4().hex
        self.ctx = mp.get_context("spawn")
        self.stop_event = StopToken(self.journal.root / (self.generation + ".stop"))
        self.workers = {}
        self.restarts = 0
        self.owner = None
        self.guard = None
        self._stopping = False
        self._monitor = None
        self._submission_lock = threading.Lock()
        self._submission_errors = 0
        self._udp_refused = 0
        self._tcp_refused = 0
        if start:
            self.start()

    def start(self):
        if self.owner is not None:
            return True
        try:
            self.owner = FileLock(self.journal.root / "supervisor.lock")
            self.guard = FileLock(self.journal.root / "generation.lock")
        except BlockingIOError:
            if self.owner:
                self.owner.close()
                self.owner = None
            return False
        try:
            os.ftruncate(self.guard.fd, 0)
            os.write(self.guard.fd, self.generation.encode())
            os.fsync(self.guard.fd)
            self.guard.share()
            with self.journal.connect() as conn:
                conn.execute("UPDATE journal_settings SET max_bytes=? WHERE id=1", (self.journal.limit,))
                conn.execute("INSERT INTO journal_runtime(id,settings) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET settings=excluded.settings",
                             (json.dumps({"generation": self.generation, "started_at": time.time(),
                                          "effective_settings": self.effective_settings}),))
            for kind, count in (("ingest", self.count), ("event", self.detection_count)):
                for index in range(count):
                    self._launch(kind, index, count)
            self._monitor = threading.Thread(target=self._supervise_loop, daemon=True, name="ingest-supervisor")
            self._monitor.start()
            atexit.register(self.stop)
            return True
        except BaseException:
            self.stop()
            raise

    def _launch(self, kind, index, count):
        args = (self.config, self.generation, index, count, kind, self.stop_event, self.listen_port, self.assignments)
        if self.mode == "processes":
            worker = self.ctx.Process(target=_worker, args=args, name=f"mini-siem-{kind}-{index}", daemon=True)
        else:
            worker = threading.Thread(target=_worker, args=args, name=f"mini-siem-{kind}-{index}", daemon=True)
        worker.start()
        self.workers[(kind, index)] = worker

    def _supervise_loop(self):
        while not self.stop_event.wait(1):
            self.supervise()

    def supervise(self):
        if self._stopping:
            return 0
        restarted = 0
        for (kind, index), worker in list(self.workers.items()):
            if not worker.is_alive():
                worker.join(timeout=0.1)
                self._launch(kind, index, self.count if kind == "ingest" else self.detection_count)
                restarted += 1
        self.restarts += restarted
        return restarted

    def submit(self, raw, source_ip, transport="udp", received_at=None, key=None):
        deadline = time.monotonic() + (2 if transport == "tcp" else 0)
        try:
            while True:
                if self.journal.submit(raw, source_ip, transport, received_at, count_refusal=False):
                    return True
                if time.monotonic() >= deadline:
                    with self.journal.connect() as conn:
                        conn.execute(COUNT_REFUSED)
                    with self._submission_lock:
                        if transport == "tcp":
                            self._tcp_refused += 1
                        else:
                            self._udp_refused += 1
                    return False
                time.sleep(0.05)
        except Exception:
            with self._submission_lock:
                self._submission_errors += 1
            raise

    def _event_work_status(self):
        from event_work import status

        conn = db.connect(self.config)
        try:
            if conn.backend == "postgres":
                conn.execute("SET TRANSACTION READ ONLY")
                conn.execute("SET LOCAL statement_timeout = '3s'")
            return status(conn)
        finally:
            conn.close()

    def stats(self):
        journal = self.journal.stats()
        with self.journal.read_snapshot() as local:
            errors = [dict(row) for row in local.execute(
                "SELECT name,error,heartbeat FROM receive_workers WHERE name LIKE ? AND error<>''",
                (self.generation + ":%",))]
        events = None
        try:
            if self.config.get("backend") == "postgres":
                from telemetry_sampling import SampleCache
                if not hasattr(self, "_work_samples"):
                    self._work_samples = SampleCache(max_keys=1)
                events, sampled_at = self._work_samples.get(self.generation, self._event_work_status)
                events["sampled_at"] = sampled_at
            else:
                events = self._event_work_status()
        except Exception:
            pass
        return {"mode": self.mode, "workers": self.count,
                "effective_settings": self.effective_settings, "generation": self.generation,
                "workers_alive": sum(w.is_alive() for (kind, _), w in self.workers.items() if kind == "ingest"),
                "processed": journal["stored"], "failed": journal["failures"] + self._submission_errors,
                "dropped": journal["refused"], "dropped_udp": self._udp_refused, "dropped_tcp": self._tcp_refused,
                "queue_depth": journal["queued"], "queue_capacity": None, "restarts": self.restarts,
                "journal": journal, "event_work": events,
                "worker_errors": errors,
                "detection_workers": self.detection_count,
                "detection_workers_alive": sum(w.is_alive() for (kind, _), w in self.workers.items() if kind == "event")}

    def stop(self, drain=True, timeout=30):
        if self._stopping:
            return
        self._stopping = True
        # Stop at transaction boundaries. Unconsumed journal/outbox work is
        # already durable and is resumed by the next generation.
        self.stop_event.set()
        deadline = time.monotonic() + max(0, timeout)
        for worker in list(self.workers.values()):
            worker.join(timeout=max(0, deadline - time.monotonic()))
        # Live consumers keep the shared generation lock, preventing a new
        # mapping from starting while a slow transaction still runs.
        if self.guard:
            self.guard.close()
            self.guard = None
        if self.owner:
            self.owner.close()
            self.owner = None


_publishers = {}
_publisher_lock = threading.Lock()


def publish(config, raw, source, transport="api", *, receipt_id=None):
    """HTTP and pollers acknowledge local persistence, including DB outages."""
    from ingest_journal import directory
    target = ({k: config["postgres"].get(k) for k in ("host", "port", "dbname")}
              if config.get("backend") == "postgres" else config["sqlite"]["path"])
    key = (str(directory(config)), json.dumps(target, sort_keys=True))
    with _publisher_lock:
        journal = _publishers.get(key)
        if journal is None:
            journal = Journal(config)
            _publishers[key] = journal
    receipt = journal.submit(raw, source, transport, receipt_id=receipt_id)
    if receipt is None:
        raise OSError("Receive buffer is full; event was not accepted")
    return receipt
