#!/usr/bin/python3
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import socket
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("guard",Path(__file__).with_name("egress-admission-recovery.py"))
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
I = "a"*32
QUIET = "egress_admission_metrics capacity=12 active=0 granted=0 empty=0 errors=0 memory_denied=0"

def report(t, text=QUIET):
    return {"__MONOTONIC_TIMESTAMP":str(int(t*1e6)), "MESSAGE":text}

class Recovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for k,n in (("DATABASE","db"),("DEPLOY","deploy.lock"),("STATE","state"),("BUDGET","budget")):
            self.enterContext(patch.object(g,k,self.root/n))
        self.clock = 1800
        self.enterContext(patch.object(g.time,"monotonic",side_effect=lambda:self.clock))
        self.enterContext(patch.object(g,"pressure_ok",return_value=True))
        self.units = self.enterContext(patch.object(g,"running",return_value=(I,12345)))
        self.ready = self.enterContext(patch.object(g,"ready",return_value=True))
        self.metrics = self.enterContext(patch.object(g,"reports",return_value=True))
        self.enterContext(patch.object(g,"uses_pool",return_value=True))
        self.openpid = self.enterContext(patch.object(g.os,"pidfd_open",side_effect=lambda _:os.open("/dev/null",os.O_RDONLY)))
        self.exited = self.enterContext(patch.object(g,"exited",side_effect=lambda fd,timeout: bool(timeout)))
        self.exec = self.enterContext(patch.object(g,"bus",return_value='o "/org/freedesktop/systemd1/job/4321"'))
        g.DEPLOY.touch(mode=0o600)
        if os.geteuid()!=0 or os.getegid()!=0:
            real=os.fstat
            def fixture_owner(fd):
                st=real(fd)
                if os.path.samestat(st,g.DEPLOY.lstat()):
                    values=list(st);values[4]=0;values[5]=0
                    return os.stat_result(values)
                return st
            self.enterContext(patch.object(g.os,"fstat",side_effect=fixture_owner))
        g.BUDGET.mkdir(mode=0o700)
        (g.BUDGET/"budget.lock").touch()
        db=sqlite3.connect(g.DATABASE)
        self.addCleanup(db.close)
        self.db=db
        db.executescript("""
           CREATE TABLE egress_settings(id INTEGER PRIMARY KEY,enabled INTEGER);
           CREATE TABLE egress_worker(id INTEGER PRIMARY KEY,status TEXT,code TEXT,active INTEGER,heartbeat INTEGER);
           CREATE TABLE egress_metrics(id INTEGER PRIMARY KEY,completed INTEGER);
           CREATE TABLE egress_jobs(token TEXT,lease_until INTEGER);
           CREATE INDEX egress_active ON egress_jobs(lease_until) WHERE token!='';
           INSERT INTO egress_settings VALUES(1,1);
           INSERT INTO egress_metrics VALUES(1,100);
        """)
        db.execute("INSERT INTO egress_worker VALUES(1,'running','capacity_12',0,?)",(int(time.time()*1000),));db.commit()
    def sample(self,n=1):
        for _ in range(n):
            g.main(); self.clock+=60
    def test_independent_failure_and_cooldown(self):
        self.sample(3);self.exec.assert_not_called()
        self.sample();self.exec.assert_called_once()
        self.assertEqual(self.exec.call_args.args[-4:],("TryRestartUnit","ss",g.UNIT,"fail"))
        self.sample(10);self.assertEqual(self.exec.call_count,1)
    def test_progress_and_native_watchdog(self):
        self.sample(3)
        self.db.execute("update egress_metrics set completed=101");self.db.commit()
        self.sample(3);self.exec.assert_not_called()
        self.units.return_value=None
        self.sample(5);self.exec.assert_not_called()
    def test_no_incident_for_healthy_or_ineligible_queues(self):
        for sql in ("update egress_worker set active=1","update egress_worker set active=0,code='capacity_0'",
                    "update egress_worker set code='capacity_10',heartbeat=1"):
            self.db.execute(sql);self.db.commit();self.sample(6)
        self.exec.assert_not_called();self.ready.assert_not_called();self.metrics.assert_not_called()
    def test_disabled_and_no_due(self):
        self.db.execute("update egress_settings set enabled=0");self.db.commit();self.sample(5)
        self.ready.assert_not_called()
        self.db.execute("update egress_settings set enabled=1");self.db.commit()
        self.ready.return_value=False;self.sample(6);self.exec.assert_not_called()
    def test_do_not_interrupt_existing_lease_or_preclaim_permit(self):
        self.sample(3)
        self.db.execute("insert into egress_jobs values('lease',?)",(int(time.time()*1000)+300000,));self.db.commit()
        self.sample(5);self.exec.assert_not_called()
        self.db.execute("delete from egress_jobs");self.db.commit()
        p=g.BUDGET/"12345-1-pending-1.permit";p.touch()
        self.sample(5);self.exec.assert_not_called();self.assertTrue(p.exists())
        p.unlink()
        with (g.BUDGET/"budget.lock").open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX);self.sample(2);self.exec.assert_not_called()
    def test_operator_deploy_and_pressure(self):
        with g.DEPLOY.open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX);self.sample(5)
        with patch.object(g,"pressure_ok",return_value=False): self.sample(5)
        self.exec.assert_not_called()
    def test_current_progress_superseding_or_lost_logs(self):
        self.metrics.return_value=False;self.sample(5)
        self.metrics.return_value=True
        with patch.object(g,"snapshot",side_effect=[100,101]):self.sample()
        with patch.object(g,"running",side_effect=[(I,12345),(I,12345),("b"*32,12346)]):self.sample()
        with patch.object(g,"uses_pool",return_value=False):self.sample()
        self.exec.assert_not_called()
    @unittest.skipUnless(os.geteuid()==0 and shutil.which("systemd-tmpfiles"),"requires systemd-tmpfiles as root")
    def test_clean_boot_provisions_the_shared_inode(self):
        deploy=Path(__file__).resolve().parent.parent/"deploy"/"config-repair-egress-recovery.tmpfiles.conf"
        runtime=self.root/"run"/"lock"
        runtime.mkdir(parents=True,mode=0o1777)
        runtime.chmod(0o1777)
        # Build an isolated root with the same service account and empty budget
        # mountpoint as a fresh host has before its first reservation.
        etc=self.root/"etc";etc.mkdir()
        (etc/"passwd").write_text("root:x:0:0::/:/bin/false\nconfig-repair:x:1234:1234::/:/bin/false\n")
        (etc/"group").write_text("root:x:0:\nconfig-repair:x:1234:\n")
        pool=self.root/"var/lib/config-repair/resource-budget"
        pool.mkdir(parents=True,mode=0o700)
        os.chown(pool,1234,1234)
        cmd=["systemd-tmpfiles","--root="+str(self.root),"--create",str(deploy)]
        path=runtime/"config-repair-deploy.lock"
        self.assertFalse(path.exists())
        subprocess.check_call(cmd)
        budget=(pool/"budget.lock").stat()
        self.assertEqual((budget.st_mode&0o7777,budget.st_uid,budget.st_gid,budget.st_nlink,budget.st_size),(0o660,1234,1234,1,0))
        info=path.stat()
        self.assertEqual((info.st_mode&0o7777,info.st_uid,info.st_gid,info.st_nlink,info.st_size),(0o600,0,0,1,0))
        with patch.object(g,"DEPLOY",path),path.open("rb") as installer:
            fcntl.flock(installer,fcntl.LOCK_EX)
            subprocess.check_call(cmd)
            self.assertTrue(os.path.samestat(info,path.stat()))
            self.assertTrue(os.path.samestat(budget,(pool/"budget.lock").stat()))
            self.sample(4);self.ready.assert_not_called()
            fcntl.flock(installer,fcntl.LOCK_UN)
            self.sample();self.ready.assert_called_once()
        path.chmod(0o666)
        subprocess.check_call(cmd)
        self.assertEqual(path.stat().st_mode&0o777,0o666)
    def test_reject_untrusted_deployment_lock(self):
        g.DEPLOY.chmod(0o644)
        with self.assertRaises(PermissionError):self.sample()
        g.DEPLOY.chmod(0o600)
        link=self.root/"link"
        os.link(g.DEPLOY,link)
        with self.assertRaises(PermissionError):self.sample()
        g.DEPLOY.unlink();g.DEPLOY.symlink_to(link)
        with self.assertRaises(OSError):self.sample()
        self.exec.assert_not_called()
    def test_fail_closed_unknown_lock(self):
        self.sample(3)
        f=g.BUDGET/"budget.lock";os.link(f,g.BUDGET/"second-link")
        self.sample(2);self.exec.assert_not_called()
    def test_allocator_remains_fenced_until_old_pid_exits(self):
        def probe(fd,timeout):
            self.assertGreaterEqual(os.fstat(fd).st_ino,1)
            with (g.BUDGET/"budget.lock").open("rb") as other:
                with self.assertRaises(BlockingIOError): fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return bool(timeout)
        self.exited.side_effect=probe
        self.sample(4)
        self.assertEqual([c.args[1] for c in self.exited.call_args_list],[0,g.STOP_FENCE_MS])
        self.exec.assert_called_once()
        with (g.BUDGET/"budget.lock").open("rb") as other:
            fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
    def test_already_gone_or_missing_pidfd(self):
        self.exited.side_effect=lambda *args:True
        self.sample(4);self.exec.assert_not_called()
        self.openpid.side_effect=ProcessLookupError()
        self.sample();self.exec.assert_not_called()
    def test_native_stop_deadline(self):
        self.exited.side_effect=lambda *args:False
        job='/org/freedesktop/systemd1/job/4321'
        self.exec.side_effect=['o "'+job+'"','s "waiting"','']
        self.sample(4)
        self.assertEqual(self.exec.call_args_list[-1].args,('call',g.SYSTEMD,job,g.SYSTEMD+'.Job','Cancel'))
        g.STATE.unlink()
        self.exec.reset_mock()
        self.exec.side_effect=['o "'+job+'"','s "running"']
        with patch.object(g.subprocess,'check_output',return_value='deactivating'):
            self.sample(4)
        self.assertEqual(self.exec.call_count,2)
    def test_lost_manager_ack_remains_fenced(self):
        self.exec.side_effect=subprocess.TimeoutExpired('busctl',3)
        with self.assertRaises(subprocess.TimeoutExpired): self.sample(4)
        self.assertEqual(self.exited.call_args.args[1],g.STOP_FENCE_MS)
    def test_state_reset(self):
        for state in ('{','{"last":"bad","since":1}','{"action":"bad"}'):
            g.STATE.write_text(state);self.sample()
        self.exec.assert_not_called()

class Evidence(unittest.TestCase):
    def test_clamped_to_real_recent_minute_intervals(self):
        rows=[report(i) for i in (600,660,720,780)]
        self.assertTrue(g.poller_silent(list(reversed(rows)),800))
        self.assertFalse(g.poller_silent(rows[:3],800))
        self.assertFalse(g.poller_silent(rows,1000))
        self.assertFalse(g.poller_silent(rows[:2]+[report(720),report(720)],800))
        for name in ("granted","empty","errors","memory_denied","active"):
            self.assertFalse(g.poller_silent(rows[:3]+[report(780,QUIET.replace(name+"=0",name+"=1"))],800))
        self.assertFalse(g.poller_silent(rows[:3]+[report(780,QUIET.replace("capacity=12","capacity=0"))],800))
    def test_actual_private_readiness_rpc(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
            addr=tmp+"/probe.sock";server.bind(addr);server.listen()
            with patch.object(g,"SOCKET",addr):
                for payload, expected in ((b"false",False),(b"true",True),(b'{"ready":true}',False)):
                    def respond():
                        conn,_=server.accept()
                        with conn:
                            with conn.makefile("rb") as reader:
                                request=reader.readline()
                                self.assertTrue(request.startswith(b"POST /egress/ready "))
                                while reader.readline() not in (b"\r\n",b""):
                                    pass
                                self.assertEqual(reader.read(4),b"null")
                            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n"+payload)
                    th=threading.Thread(target=respond);th.start()
                    try:self.assertEqual(g.ready(),expected)
                    finally:th.join(4)

if __name__=="__main__":
    unittest.main()
