#!/usr/bin/python3
"""Recover an idle Residential worker only when its admission lanes stop polling."""
import fcntl
import http.client
import json
import math
import os
from pathlib import Path
import re
import select
import shlex
import socket
import sqlite3
import stat
import subprocess
import sys
import time

UNIT = "config-repair-egress.service"
PANEL = "config-repair.service"
DATABASE = Path("/var/lib/config-repair/panel.db")
SOCKET = "/var/lib/config-repair/probe.sock"
BUDGET = Path("/var/lib/config-repair/resource-budget")
DEPLOY = Path("/run/lock/config-repair-deploy.lock")
STATE = Path("/run/config-repair-egress-recovery/state.json")
QUIET = 180
COOLDOWN = 1800
MAX_GAP = 100
STOP_FENCE_MS = 45_000
SYSTEMD = "org.freedesktop.systemd1"
MANAGER = "/org/freedesktop/systemd1"
JOB_PATH = re.compile(r'o "(/org/freedesktop/systemd1/job/[1-9][0-9]*)"')
CAPACITY = re.compile(r"capacity_([1-9][0-9]*)")
METRIC = re.compile(r"egress_admission_metrics capacity=(\d+) active=(\d+) granted=(\d+) empty=(\d+) errors=(\d+) memory_denied=(\d+)$")


def snapshot():
    """Read singleton counters and a partial-index lease lookup in one snapshot."""
    db = sqlite3.connect(DATABASE.as_uri() + "?mode=ro", uri=True, timeout=0.25)
    try:
        db.execute("PRAGMA query_only=ON")
        row = db.execute("""
            SELECT s.enabled, w.status, w.code, w.active, w.heartbeat, m.completed,
                EXISTS(SELECT 1 FROM egress_jobs WHERE token!='' AND lease_until>?)
            FROM egress_settings s JOIN egress_worker w ON w.id=s.id
            JOIN egress_metrics m ON m.id=s.id WHERE s.id=1
        """, (int(time.time()*1000),)).fetchone()
    finally:
        db.close()
    if row is None:
        return None
    enabled, status, code, active, heartbeat, completed, leases = row
    if (enabled != 1 or status != "running" or not isinstance(code,str) or not CAPACITY.fullmatch(code)
            or type(completed) is not int or completed < 0 or type(heartbeat) is not int
            or active != 0 or leases or not 0 <= time.time()*1000-heartbeat <= 20_000):
        return None
    return completed


def running(name, now):
    keys = "ActiveState,UnitFileState,InvocationID,MainPID,ActiveEnterTimestampMonotonic,Job"
    raw = subprocess.check_output(["systemctl","show","-p",keys,name], text=True, timeout=3)
    p = dict(line.split("=",1) for line in raw.splitlines() if "=" in line)
    if (p["ActiveState"] != "active" or p["UnitFileState"] not in ("enabled","enabled-runtime")
            or p["Job"] or int(p["MainPID"]) <= 1 or not re.fullmatch("[0-9a-f]{32}",p["InvocationID"])
            or now-int(p["ActiveEnterTimestampMonotonic"])/1e6 < QUIET+60):
        return None
    return p["InvocationID"], int(p["MainPID"])


def poller_silent(records, now):
    """Four *distinct full* minute reports: ignore missing logs and any attempts."""
    if len(records) != 4:
        return False
    samples = sorted(records, key=lambda r:int(r["__MONOTONIC_TIMESTAMP"]))
    times = [int(r["__MONOTONIC_TIMESTAMP"])/1e6 for r in samples]
    if not 0 <= now-times[-1] <= 85 or any(not 45 <= b-a <= 90 for a,b in zip(times,times[1:])):
        return False
    for row in samples:
        m = METRIC.search(row["MESSAGE"])
        if m is None or int(m[1]) == 0 or any(int(v) for v in m.groups()[1:]):
            return False
    return True


def reports(identity, now):
    invocation, pid = identity
    result = subprocess.run(["journalctl","--boot","--quiet","--no-pager","-o","json",
        "--output-fields=MESSAGE","--grep=egress_admission_metrics","-n","4",
        "_SYSTEMD_UNIT="+UNIT,"_SYSTEMD_INVOCATION_ID="+invocation,"_PID="+str(pid)],
        text=True,timeout=5,capture_output=True)
    if result.returncode == 1 and not result.stdout:
        return False
    result.check_returncode()
    return poller_silent([json.loads(line) for line in result.stdout.splitlines()],now)


def ready():
    """Private, read-only readiness RPC reuses the real worker's exact claim rules."""
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(SOCKET)
        connection = http.client.HTTPConnection("localhost",timeout=3)
        connection.sock = sock
        try:
            connection.request("POST","/egress/ready",body=b"null",headers={"Content-Type":"application/json"})
            with connection.getresponse() as response:
                return response.status == 200 and response.read(17).strip() == b"true"
        finally:
            connection.close()


def pressure_ok():
    for resource, limit in (("memory",1.0),("io",25.0)):
        lines = Path("/proc/pressure",resource).read_text().splitlines()
        full = next(line for line in lines if line.startswith("full "))
        values = dict(field.split("=") for field in full.split()[1:])
        if float(values["avg10"]) >= limit:
            return False
    return True


def save(data):
    temp = STATE.with_suffix(".new")
    temp.write_text(json.dumps(data))
    os.replace(temp,STATE)


def valid_state(old, now):
    if not isinstance(old,dict):
        return {}
    action = old.get("action",-COOLDOWN)
    if not isinstance(action,(int,float)) or not math.isfinite(action) or not -COOLDOWN <= action <= now:
        return {}
    if (isinstance(old.get("invocation"),str) and type(old.get("completed")) is int
            and all(isinstance(old.get(k),(int,float)) and math.isfinite(old[k]) for k in ("since","last"))
            and 0 <= old["since"] <= old["last"] <= now):
        return old
    return {"action":action}


def candidate(old, now, invocation, completed):
    # Boot-scoped monotonic state. Every eligible tick must agree on the same
    # worker and the same authoritative cumulative completion counter.
    previous = old.get("last",0)
    same = (old.get("invocation")==invocation and old.get("completed")==completed
            and 0 <= now-previous <= MAX_GAP)
    since = old["since"] if same else now
    action = old.get("action",-COOLDOWN)
    state = {"last":now,"since":since,"invocation":invocation,"completed":completed,"action":action}
    return state, now-since >= QUIET and now-action >= COOLDOWN


def uses_pool(pid):
    # Query the manager instead of reading another process's protected
    # environment. Skip installations with externally supplied overrides.
    raw = subprocess.check_output(["systemctl","show","-p",
        "MainPID,Environment,EnvironmentFiles,UnsetEnvironment,RootDirectory,TimeoutStopUSec,"
        "ExecStop,SendSIGKILL,FinalKillSignal,KillMode,TimeoutStopFailureMode",UNIT],
        text=True, timeout=3)
    props = dict(line.split("=",1) for line in raw.splitlines() if "=" in line)
    if (int(props["MainPID"]) != pid or props.get("RootDirectory") or props.get("EnvironmentFiles")
            or any(v.split("=",1)[0]=="CONFIG_REPAIR_RESOURCE_DIR" for v in shlex.split(props.get("UnsetEnvironment","")))):
        return False
    # A stop helper or custom stop policy can extend the manager's native
    # timeout. Defer to the operator for configurations outside this fence.
    timeout = re.fullmatch(r"([0-9]+)s", props.get("TimeoutStopUSec",""))
    if (not timeout or not 0 < int(timeout[1]) <= 40 or props.get("ExecStop")
            or props.get("SendSIGKILL") != "yes" or props.get("FinalKillSignal") != "9"
            or props.get("KillMode") != "control-group" or props.get("TimeoutStopFailureMode") != "terminate"):
        return False
    return ("CONFIG_REPAIR_RESOURCE_DIR="+str(BUDGET)) in shlex.split(props["Environment"])


def bus(*args):
    return subprocess.check_output(["busctl","--system","--timeout=2s",*args],
                                   text=True,timeout=3).strip()


def exited(pidfd, timeout_ms):
    poll = select.poll()
    poll.register(pidfd,select.POLLIN)
    return bool(poll.poll(timeout_ms))


def restart_fenced(pidfd):
    # Hold the allocator fence until this exact old process has exited. The
    # replacement starts independently. Releases of existing reservations continue.
    try:
        reply = bus("call",SYSTEMD,MANAGER,SYSTEMD+".Manager","TryRestartUnit","ss",UNIT,"fail")
    except (subprocess.SubprocessError,OSError):
        # An acknowledgement can be lost after dispatch. Keep the fence for
        # the same bounded interval and report the inconclusive action.
        exited(pidfd,STOP_FENCE_MS)
        raise
    if exited(pidfd,STOP_FENCE_MS):
        return True
    # A job waiting on a dependency may never have begun the stop. Cancel
    # only the exact request returned by the manager. Never signal a process.
    job = JOB_PATH.fullmatch(reply)
    if job:
        try:
            if bus("get-property",SYSTEMD,job[1],SYSTEMD+".Job","State") == 's "waiting"':
                bus("call",SYSTEMD,job[1],SYSTEMD+".Job","Cancel")
                print("Residential admission restart canceled while awaiting systemd dispatch",file=sys.stderr)
                return False
        except (subprocess.SubprocessError,OSError):
            pass  # The job may already have finished or been canceled.
    status = subprocess.check_output(["systemctl","show","-p","ActiveState","--value",UNIT],
                                     text=True,timeout=2).strip()
    print("Residential worker exit unconfirmed after native stop deadline; unit state",status,file=sys.stderr)
    return False


def repair(identity, completed, state):
    # A memory permit is acquired before a worker can even begin its lease RPC.
    # Fence new grants and recheck for both existing permits and leases.
    if not uses_pool(identity[1]):
        return False
    d = BUDGET.lstat()
    if not stat.S_ISDIR(d.st_mode) or stat.S_IMODE(d.st_mode)&0o007:
        return False
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY | os.O_CLOEXEC
    with os.fdopen(os.open(BUDGET/"budget.lock",flags),"rb") as lock:
        f = os.fstat(lock.fileno())
        if not (stat.S_ISREG(f.st_mode) and f.st_nlink==1 and f.st_size==0 and
                (f.st_uid,f.st_gid,f.st_dev)==(d.st_uid,d.st_gid,d.st_dev)):
            return False
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        if not os.path.samestat(f,(BUDGET/"budget.lock").lstat()):
            return False
        if any(BUDGET.glob(str(identity[1])+"-*.permit")) or snapshot()!=completed:
            return False
        try:
            pidfd = os.pidfd_open(identity[1])
        except (AttributeError,ProcessLookupError):
            return False
        try:
            if running(UNIT,time.monotonic()) != identity or exited(pidfd,0):
                return False
            state["action"] = time.monotonic()
            save(state)
            return restart_fenced(pidfd)
        finally:
            os.close(pidfd)


def main():
    try:
        old = json.loads(STATE.read_text())
    except (FileNotFoundError,ValueError):
        old = {}
    old = valid_state(old,time.monotonic())
    def abandon():
        if "invocation" in old:
            save({"action":old.get("action",-COOLDOWN)})
    # /run/lock is sticky and writable by other local accounts. Both users
    # of this fence require the same boot-provisioned private, root-owned inode.
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
    with os.fdopen(os.open(DEPLOY,flags),"rb") as lock:
        f = os.fstat(lock.fileno())
        if (not stat.S_ISREG(f.st_mode) or stat.S_IMODE(f.st_mode) != 0o600
                or f.st_uid != 0 or f.st_gid != 0 or f.st_nlink != 1 or f.st_size != 0):
            raise PermissionError("untrusted deployment lock")
        try:
            fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:
            abandon()
            return
        if not os.path.samestat(f,DEPLOY.lstat()):
            raise PermissionError("deployment lock replaced")
        completed = snapshot()
        if completed is None:
            abandon()
            return
        now = time.monotonic()
        identity = running(UNIT,now)
        if not identity or not running(PANEL,now) or not pressure_ok() or not ready():
            abandon()
            return
        state,due = candidate(old,now,identity[0],completed)
        save(state)
        if due and reports(identity,now) and ready() and pressure_ok() and repair(identity,completed,state):
            print("Residential worker exited for recovery after four silent admission intervals with due work and no active reservation or lease")


if __name__ == "__main__":
    try:
        main()
    except (OSError,ValueError,KeyError,TypeError,StopIteration,sqlite3.Error,
            http.client.HTTPException,subprocess.SubprocessError) as err:
        print("Residential admission recovery deferred:",type(err).__name__,file=sys.stderr)
        sys.exit(1)
