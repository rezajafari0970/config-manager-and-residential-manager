#!/usr/bin/python3
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('installer',Path(__file__).resolve().parents[1]/'deploy'/'install.py')
installer=importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)

class StoreGuard(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data=self.base/'data'
        self.etc=self.base/'etc'
        self.data.mkdir();self.etc.mkdir()
        self.db=self.data/'panel.db'
        self.cfg=self.etc/'panel.json'
        self.cfg.write_text(json.dumps({'database':str(self.db)}))
    def test_deploy_lock_validates_inode_before_use(self):
        expected=self.base/'expected'
        expected.touch(mode=0o600)
        self.assertEqual(expected.stat().st_size,0)
        symlink=self.base/'link'
        symlink.symlink_to(expected)
        with self.assertRaises(OSError):installer.exclusive_deploy_lock(symlink)
        hardlink=self.base/'hardlink'
        hardlink.hardlink_to(expected)
        with self.assertRaises(RuntimeError):installer.exclusive_deploy_lock(hardlink)
        hardlink.unlink()
        if os.geteuid()==0:
            with installer.exclusive_deploy_lock(expected):
                with self.assertRaises(BlockingIOError):installer.exclusive_deploy_lock(expected)
    def test_missing_empty_invalid_and_pinned_database(self):
        with self.assertRaises(RuntimeError):installer.check_existing_database(self.cfg)
        self.assertFalse(self.db.exists())
        self.db.touch()
        with self.assertRaises(RuntimeError):installer.check_existing_database(self.cfg)
        sentinel=b'a'*47
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            conn.executescript("create table metadata(key,value);pragma user_version=61;")
            conn.execute("insert into metadata values('key-check',?)",(sentinel,));conn.commit()
        self.assertEqual(installer.check_existing_database(self.cfg),self.db)
        bind=self.etc/'panel.json.database-id'
        bind.write_text(hashlib.sha256(sentinel).hexdigest())
        self.assertEqual(installer.check_existing_database(self.cfg),self.db)
        bind.write_text('0'*64)
        with self.assertRaises(RuntimeError):installer.check_existing_database(self.cfg)
    def test_copy_failure_resumes_only_previously_active_units(self):
        calls=[]
        with patch.object(installer,'active',side_effect=lambda x:x in ['A','config-repair-network-update.timer']),patch.object(installer,'run',side_effect=lambda *x:calls.append(x)),patch.object(installer.shutil,'copytree',side_effect=OSError('injected')):
            with self.assertRaises(OSError):installer.stopped_backup(self.data,self.etc,self.db,self.base/'bak',['A','B'],installer.DATA_UPDATERS)
        self.assertEqual(calls[0],('systemctl','stop','config-repair-country-update.timer',
            'config-repair-network-update.timer','config-repair-country-update.service',
            'config-repair-network-update.service'))
        self.assertIn(('systemctl','start','A','config-repair-network-update.timer'),calls)
        self.assertFalse((self.base/'bak.partial').exists())
        self.assertNotIn(('systemctl','start','B'),calls)
        self.assertFalse((self.base/'bak').exists())
    def test_complete_backup_keeps_wal_and_vault_but_skips_volatile_state(self):
        for name in ('panel.db','panel.db-wal','probe.sock','worker.lock'): (self.data/name).touch()
        (self.data/'blobs').mkdir();(self.data/'blobs'/'sample').write_text('fixture')
        (self.data/'resource-budget').mkdir();(self.data/'resource-budget'/'old.permit').touch()
        with patch.object(installer,'active',return_value=True),patch.object(installer,'run'):
            installer.stopped_backup(self.data,self.etc,self.db,self.base/'bak',['A'],[])
        files={p.name for p in (self.base/'bak'/'data').iterdir()}
        self.assertEqual(files,{'panel.db','panel.db-wal','blobs'})
        self.assertTrue((self.base/'bak'/'etc'/'panel.json').is_file())

class ReleaseInstall(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source=self.base/'source'
        self.stage=self.base/'built'
        self.runtime=self.base/'runtime'
        for path in (self.source,self.stage,self.runtime):path.mkdir()
        self.release=self.runtime/'releases'/'cmrm-fixture'
        self.enterContext(patch.object(installer,'ROOT',self.source))
        self.enterContext(patch.object(installer,'OPT',self.runtime))
        for name in ('README.md','THIRD_PARTY.md','scripts/helper.py','deploy/unit','docs/info.md'):
            for base in (self.source,self.stage):
                target=base/name;target.parent.mkdir(exist_ok=True);target.write_text('fixture')
        for name in installer.RELEASE_PROGRAMS:(self.stage/name).write_bytes(b'fixture executable')

    def test_partial_release_is_never_published(self):
        def fail(source,destination,*args,**kwargs):
            destination.mkdir()
            (destination/'config-panel').write_bytes(b'partial')
            self.assertFalse(self.release.exists())
            raise OSError('copy interrupted')
        with patch.object(installer.shutil,'copytree',side_effect=fail):
            with self.assertRaises(OSError):installer.publish_release(self.stage,self.release)
        self.assertEqual(list(self.release.parent.iterdir()),[])
        installer.publish_release(self.stage,self.release)
        self.assertTrue(installer.release_ready(self.release))

    def test_historical_partial_release_can_be_repaired_if_inactive(self):
        installer.publish_release(self.stage,self.release)
        (self.release/'scripts'/'helper.py').write_bytes(b'partial')
        self.assertFalse(installer.release_ready(self.release))
        current=self.runtime/'current'
        current.symlink_to(self.release)
        with self.assertRaises(RuntimeError):installer.publish_release(self.stage,self.release)
        self.assertEqual((self.release/'scripts'/'helper.py').read_bytes(),b'partial')
        current.unlink()
        installer.publish_release(self.stage,self.release)
        self.assertTrue(installer.release_ready(self.release))
        (self.release/'config-panel').unlink()
        self.assertFalse(installer.release_ready(self.release))

    def test_core_copy_uses_target_filesystem_and_preserves_previous_on_failure(self):
        source=self.stage/'config-panel'
        destination=self.runtime/'xray'
        destination.write_bytes(b'previous')
        def fail(source,staged):
            self.assertEqual(staged.parent.parent,destination.parent)
            staged.write_bytes(b'partial')
            raise OSError('copy interrupted')
        with patch.object(installer.shutil,'copyfile',side_effect=fail):
            with self.assertRaises(OSError):installer.install_core_file(source,destination,0o755)
        self.assertEqual(destination.read_bytes(),b'previous')
        self.assertEqual(list(self.runtime.iterdir()),[destination])
        installer.install_core_file(source,destination,0o755)
        self.assertEqual(destination.read_bytes(),source.read_bytes())
        self.assertEqual(destination.stat().st_mode & 0o777,0o755)

    def test_core_retry_checks_optional_archive_assets(self):
        archive=self.base/'xray.zip'
        executable=b'fixture executable'
        item={'sha256':hashlib.sha256(executable).hexdigest(),'archive_sha256':'pinned-archive'}
        destination=self.runtime/'core'
        destination.mkdir()
        (destination/'xray').write_bytes(executable)
        self.assertFalse(installer.xray_ready(destination,item))
        with installer.zipfile.ZipFile(archive,'w') as bundle:
            bundle.writestr('xray',executable)
            bundle.writestr('geoip.dat',b'country data')
        installer.install_xray(archive,destination,item,self.stage)
        self.assertTrue(installer.xray_ready(destination,item))
        (destination/'geoip.dat').write_bytes(b'damaged')
        self.assertFalse(installer.xray_ready(destination,item))
        installer.install_xray(archive,destination,item,self.stage)
        self.assertTrue(installer.xray_ready(destination,item))

class UpgradeRecovery(unittest.TestCase):
    def setUp(self):
        self.base=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.current=self.base/'current'
        self.current.symlink_to('prior')
        self.conf=self.base/'panel.service'
        self.conf.write_text('old configuration')
        self.conf.chmod(0o640)
        self.addition=self.base/'new.timer'
        self.db=self.base/'panel.db'
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            db.execute('CREATE TABLE records(value)')
        self.enterContext(patch.object(installer,'active',side_effect=lambda unit:unit=='panel.service'))
        self.enterContext(patch.object(installer,'unit_enabled',return_value='enabled'))
        self.actions=self.enterContext(patch.object(installer,'run'))
        self.guard=installer.Upgrade(self.db,[self.current,self.conf,self.addition],['panel.service'],None)
        self.retries=[]
    def fail_after_backup(self):
        self.current.unlink()
        self.current.symlink_to('candidate')
        self.conf.write_text('new configuration')
        self.conf.chmod(0o600)
        self.addition.touch()
    def fail_start(self):
        self.retries.append(True)
        raise OSError('start remains unavailable')

    def test_invalid_prestart_config_resumes_prior_units_and_exact_files(self):
        with self.assertRaisesRegex(OSError,'new config invalid'):
            with installer.guarded_upgrade(self.guard,self.fail_start):
                self.fail_after_backup()
                raise OSError('new config invalid')
        self.assertEqual(self.retries,[])
        self.assertEqual(os.readlink(self.current),'prior')
        self.assertEqual(self.conf.read_text(),'old configuration')
        self.assertEqual(self.conf.stat().st_mode & 0o777,0o640)
        self.assertFalse(self.addition.exists())
        self.actions.assert_any_call('systemctl','start','panel.service')

    def test_candidate_start_retries_and_keeps_healthy_release(self):
        with installer.guarded_upgrade(self.guard,lambda:self.retries.append(True)):
            self.fail_after_backup()
            self.guard.watch_database()
            raise OSError('first startup interrupted')
        self.assertEqual(self.retries,[True])
        self.assertEqual(os.readlink(self.current),'candidate')

    def test_no_commit_permits_runtime_rollback(self):
        with self.assertRaisesRegex(OSError,'first startup'):
            with installer.guarded_upgrade(self.guard,self.fail_start):
                self.fail_after_backup()
                self.guard.watch_database()
                raise OSError('first startup')
        self.assertEqual(self.retries,[True])
        self.assertEqual(os.readlink(self.current),'prior')
        self.actions.assert_any_call('systemctl','stop','panel.service')
        self.actions.assert_any_call('systemctl','start','panel.service')

    def test_postmigration_failure_preserves_candidate_and_committed_writes(self):
        with self.assertRaisesRegex(RuntimeError,'Keeping its release and data'):
            with installer.guarded_upgrade(self.guard,self.fail_start):
                self.fail_after_backup()
                self.guard.watch_database()
                with contextlib.closing(sqlite3.connect(self.db)) as db:
                    db.execute('INSERT INTO records VALUES(42)')
                    db.commit()
                raise OSError('first startup')
        self.assertEqual(self.retries,[True])
        self.assertEqual(os.readlink(self.current),'candidate')
        with contextlib.closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT value FROM records').fetchone(),(42,))

if __name__=='__main__':unittest.main()
