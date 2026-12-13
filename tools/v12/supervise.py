"""Supervise one non-voting Linux node. No wallet, database or peer mutations."""
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import urllib.request

STOP = threading.Event()
GENESIS = "0x678107bc4d21a4e7f9b12ee817af0c93f074cf04fbd7ee716976af42ca92f4c8"
PORT = 9954 if os.getenv("SVY_POOL_JOB_DIR") else 19904
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def rpc(method, *params):
    data = json.dumps(dict(id=1, jsonrpc="2.0", method=method, params=params)).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}", data, {"Content-Type": "application/json"})
    with OPENER.open(req, timeout=4) as r:
        return json.load(r)["result"]


class Health:
    def __init__(self, now):
        self.last_peer = self.last_rpc = self.progress = now
        self.best = self.final = -1

    def evaluate(self, now, sample):
        if sample is None:
            return "RPC unavailable" if now - self.last_rpc >= 150 else None
        peers, best, final = sample
        self.last_rpc = now
        if peers:
            self.last_peer = now
        if best > self.best or final > self.final:
            self.progress = now
            self.best, self.final = max(self.best, best), max(self.final, final)
        if now - self.last_peer >= 60 and now - self.progress >= 45:
            return "zero peers and no progress"
        if now - self.progress >= 300:
            return "no block or finality progress"
        return None


def sample():
    if rpc("chain_getBlockHash", 0) != GENESIS:
        raise SystemExit("Unexpected genesis on local RPC")
    return (int(rpc("system_health")["peers"]), int(rpc("chain_getHeader")["number"], 16),
            int(rpc("chain_getHeader", rpc("chain_getFinalizedHead"))["number"], 16))


def supervise(base, command):
    signal.signal(signal.SIGINT, lambda *_: STOP.set())
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    with (base / ".observer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        backoff = 5
        while not STOP.is_set():
            started = time.monotonic()
            health = Health(started)
            child = subprocess.Popen(command, start_new_session=True)
            reason = None
            try:
                while not STOP.wait(5):
                    if child.poll() is not None:
                        if child.returncode == 0:
                            return
                        if time.monotonic() - started < 15:
                            raise SystemExit("Early node failure. Check launcher configuration.")
                        reason = "child exited"
                        break
                    try:
                        status = sample()
                    except (OSError, ValueError, KeyError, TypeError):
                        status = None
                    reason = health.evaluate(time.monotonic(), status)
                    if reason:
                        break
            finally:
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                    try:
                        child.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        child.terminate()
                        child.wait()
            if STOP.is_set():
                return
            if time.monotonic() - started > 600:
                backoff = 5
            print(f"V12 observer recovery: {reason}, retry in {backoff}s", flush=True)
            STOP.wait(backoff)
            backoff = min(300, backoff * 2)


if __name__ == "__main__":
    supervise(Path(sys.argv[1]), sys.argv[2:])
