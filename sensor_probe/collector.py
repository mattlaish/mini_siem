"""Bounded, single-writer Linux network collector."""
import collections
import json
import os
import selectors
import signal
import socket
import sqlite3
import struct
import sys
import time
from dataclasses import dataclass

from .framing import FrameError, Framer
from .queue import Queue, Refused, secure_dir, writer_lock, utc_now

# Linux UAPI SO_RXQ_OVFL; some Python builds do not export the constant.
RXQ_OVFL = getattr(socket, 'SO_RXQ_OVFL', 40) if sys.platform.startswith('linux') else None


@dataclass
class Client:
    sock: socket.socket
    peer: tuple
    framer: Framer
    last_activity: float
    frame_start: float | None = None
    listener: socket.socket | None = None


class Collector:
    def __init__(self, cfg, queue):
        self.cfg, self.queue = cfg, queue
        self.selector = selectors.DefaultSelector()
        self.listeners = {}
        self.clients = {}
        self.kernel_last = {}
        self.counts = collections.Counter({k:0 for k in ('udp_received','tcp_received','accepted','acknowledged','refused','invalid_frames','connection_refusals','kernel_drop_count','tcp_idle_closes','shutdown_incomplete_frames','tcp_unprocessed_stream_closes','tcp_discarded_buffer_bytes')})
        self.reasons = collections.Counter()
        self.stop = False
        self.started_at = utc_now()
        self.last_error_code = None
        self.last_log = 0.0
        self.health_failed = False
        self.control = None

    def report(self, code):
        self.last_error_code = code
        self.reasons[code] += 1
        now = time.monotonic()
        if now - self.last_log >= 5 or not self.last_log:
            print('sensor_probe: '+code, file=sys.stderr, flush=True)
            self.last_log = now

    def refuse(self, code):
        self.counts['refused'] += 1
        self.report(code)

    def bind_one(self, item):
        af = socket.AF_INET6 if ':' in item.bind_address else socket.AF_INET
        sock = socket.socket(af, socket.SOCK_DGRAM if item.protocol=='udp' else socket.SOCK_STREAM)
        try:
            if af == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            sock.setblocking(False)
            if item.protocol=='tcp':
                sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            elif RXQ_OVFL is not None:
                try:
                    sock.setsockopt(socket.SOL_SOCKET,RXQ_OVFL,1)
                    self.kernel_last[sock] = 0
                except OSError:
                    pass
            sock.bind((item.bind_address,item.port))
            if item.protocol=='tcp': sock.listen(self.cfg.max_connections)
            self.selector.register(sock,selectors.EVENT_READ,item.protocol)
            self.listeners[sock] = item
            return sock
        except BaseException:
            self.kernel_last.pop(sock,None)
            sock.close()
            raise

    def bind(self):
        if isinstance(self.queue,Queue) and self.queue.capture_fenced():raise Refused('B5_CAPTURE_FENCED')
        for item in self.cfg.listeners: self.bind_one(item)

    def remove_listener(self,sock):
        self.selector.unregister(sock)
        self.listeners.pop(sock)
        self.kernel_last.pop(sock,None)
        sock.close()

    def apply_config(self,cfg,persist):
        """Collector thread only. Prepare new sockets; persist before switching.
        No queued data is deleted; removed listener streams close explicitly.
        """
        if isinstance(self.queue,Queue) and self.queue.capture_fenced():raise Refused('B5_CAPTURE_FENCED')
        existing=set(self.listeners.values());prepared=[]
        try:
            for item in cfg.listeners:
                if item not in existing: prepared.append(self.bind_one(item))
        except OSError:
            for sock in prepared:self.remove_listener(sock)
            return 'CONFIG_BIND_FAILED'
        try:
            persist()
        except BaseException:
            for sock in prepared:self.remove_listener(sock)
            # Persistence outcome may be uncertain after rename; stop rather than
            # report the old revision while the new one may be durable.
            raise
        for sock,item in list(self.listeners.items()):
            if item not in cfg.listeners:
                for client in list(self.clients.values()):
                    if client.listener is sock:
                        self.counts['tcp_unprocessed_stream_closes']+=1
                        if client.framer.pending:self.refuse('TCP_CONFIG_INCOMPLETE')
                        self.close_client(client)
                self.remove_listener(sock)
        self.cfg=cfg
        self.queue.cfg=cfg
        return None

    def accept_frame(self, raw, peer, transport):
        self.counts[transport+'_received'] += 1
        try:
            self.queue.append(raw,peer,transport,utc_now())
        except Refused as e:
            self.refuse(str(e))
            return False
        except (OSError, sqlite3.Error):
            self.refuse('QUEUE_IO_ERROR')
            raise
        self.counts['accepted'] += 1
        return True

    def udp(self,sock):
        # One datagram at a time to keep TCP/control progress bounded.
        raw,anc,flags,peer = sock.recvmsg(min(self.cfg.max_frame_bytes,65535),socket.CMSG_SPACE(4))
        for level,kind,data in anc:
            if sock in self.kernel_last and level==socket.SOL_SOCKET and kind==RXQ_OVFL and len(data)>=4:
                total = struct.unpack('=I',data[:4])[0]
                self.counts['kernel_drop_count'] += (total-self.kernel_last[sock]) & 0xffffffff
                self.kernel_last[sock] = total
        if flags & socket.MSG_TRUNC:
            self.counts['udp_received'] += 1
            self.refuse('UDP_TRUNCATED')
            return
        self.accept_frame(raw,peer,'udp')

    def new_client(self,sock):
        try:
            conn,peer = sock.accept()
        except ConnectionAbortedError:
            self.counts['connection_refusals'] += 1
            self.report('TCP_ACCEPT_ABORTED')
            return
        if len(self.clients)>=self.cfg.max_connections:
            conn.close()
            self.counts['connection_refusals'] += 1
            self.report('TCP_CONNECTION_LIMIT')
            return
        try:
            conn.setblocking(False)
            client=Client(conn,peer,Framer(self.cfg.max_frame_bytes,self.cfg.tcp_framing),time.monotonic(),listener=sock)
            self.selector.register(conn,selectors.EVENT_READ,client)
            self.clients[conn]=client
        except BaseException:
            conn.close()
            raise

    def close_client(self,client):
        self.selector.unregister(client.sock)
        self.clients.pop(client.sock,None)
        client.sock.close()

    def invalid(self,client,code):
        self.counts['invalid_frames'] += 1
        self.refuse(code)
        self.close_client(client)

    def tcp(self,client):
        try:
            data=client.sock.recv(65536)
        except BlockingIOError:
            raise
        except OSError:
            if client.framer.pending:
                self.invalid(client,'TCP_TRUNCATED')
            else:
                self.close_client(client)
            return
        if not data:
            try:
                client.framer.finish()
            except FrameError:
                self.invalid(client,'TCP_TRUNCATED')
                return
            self.close_client(client)
            return
        now=time.monotonic()
        client.last_activity=now
        if client.frame_start is None:
            client.frame_start=now
        try:
            for frame in client.framer.feed(data):
                if not self.accept_frame(frame,client.peer,'tcp'):
                    # Hard refusal closes connection; TCP itself is not ACK.
                    self.counts['tcp_unprocessed_stream_closes'] += 1
                    self.counts['tcp_discarded_buffer_bytes'] += len(client.framer.buffer)
                    self.close_client(client)
                    return
                client.frame_start=now
        except FrameError:
            self.invalid(client,'TCP_INVALID_FRAME')
            return
        if not client.framer.pending:
            client.frame_start=None

    def expire(self):
        now=time.monotonic()
        for client in list(self.clients.values()):
            if client.frame_start is not None and now-client.frame_start>=self.cfg.frame_timeout_seconds:
                self.invalid(client,'TCP_FRAME_TIMEOUT')
            elif now-client.last_activity>=self.cfg.idle_timeout_seconds:
                self.counts['tcp_idle_closes']+=1
                if client.framer.pending:
                    self.invalid(client,'TCP_TRUNCATED')
                else:
                    self.close_client(client)

    def kernel_drop_coverage(self):
        udp_count=sum(x.protocol=='udp' for x in self.listeners.values())
        return 'NOT_APPLICABLE' if not udp_count else ('AVAILABLE_OBSERVED_ONLY' if len(self.kernel_last)==udp_count else 'PARTIAL_OR_UNAVAILABLE')

    def health(self,state):
        try:
            queue=self.queue.status()
            capacity_reached = queue['events'] >= self.cfg.max_events or queue['raw_bytes'] >= self.cfg.max_queue_bytes
            doc={'state':state if state!='RUNNING' else ('DEGRADED' if self.last_error_code or capacity_reached or queue.get('quarantined_events',0) else 'RUNNING'),
                 'logical_capacity_reached':capacity_reached,
                 'pid':os.getpid(),'started_at':self.started_at,'observed_at':utc_now(),
                 'queue':queue,'collection':dict(self.counts),'reasons':dict(self.reasons),
                 'last_error_code':self.last_error_code,'tcp_connections':len(self.clients),
                 'kernel_drop_coverage': self.kernel_drop_coverage(),
                 'central_transport':'QUALIFICATION_BLOCKED','counters_scope':'CURRENT_PROCESS'}
            if self.control:doc['control_plane']={'status':self.control.status,'applied_revision':self.control.lkg['revision'] if self.control.lkg else 0,'error':self.control.error,'transport_status':self.control.transport_status,'transport_diagnostic':getattr(self.control,'transport_diagnostic',None)}
            path=self.cfg.queue_dir
            fd=os.open(path/'health.tmp',os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'w') as f:
                json.dump(doc,f,sort_keys=True); f.write('\n')
            os.replace(path/'health.tmp',path/'health.json')
            self.health_failed=False
        except (OSError, sqlite3.Error):
            if not self.health_failed:
                self.report('HEALTH_WRITE_FAILED')
                self.health_failed=True

    def run(self, control=None):
        try:
            self.control=control
            self.bind()
            self.health('RUNNING')
            if control: control.start(self)
            next_health=time.monotonic()+1
            while not self.stop:
                for key,_ in self.selector.select(0.25):
                    if self.stop:
                        break
                    try:
                        if key.data=='udp': self.udp(key.fileobj)
                        elif key.data=='tcp': self.new_client(key.fileobj)
                        else: self.tcp(key.data)
                    except BlockingIOError:
                        continue
                self.expire()
                if control: control.tick(self)
                if time.monotonic()>=next_health:
                    self.health('RUNNING')
                    next_health=time.monotonic()+1
        finally:
            if control: control.stop()
            for client in list(self.clients.values()):
                if client.framer.pending:
                    self.counts['shutdown_incomplete_frames']+=1
                    self.refuse('TCP_SHUTDOWN_INCOMPLETE')
                self.close_client(client)
            self.health('STOPPED' if self.stop else 'FAILED')
            for sock in self.listeners:
                sock.close()
            self.selector.close()


def run(cfg, control=None):
    secure_dir(cfg.queue_dir)
    with writer_lock(cfg.queue_dir):
        queue=Queue(cfg)
        try:
            collector=Collector(cfg,queue)
            old={sig:signal.signal(sig,lambda *_:setattr(collector,'stop',True)) for sig in (signal.SIGTERM,signal.SIGINT)}
            try:
                collector.run(control)
            finally:
                for sig,handler in old.items():
                    signal.signal(sig,handler)
        finally:
            queue.close()
