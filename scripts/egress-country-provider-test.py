#!/usr/bin/env python3
import importlib.util,io,json,pathlib,tempfile,time,unittest
from unittest.mock import patch
HERE=pathlib.Path(__file__).parent
def load(name,file):
 s=importlib.util.spec_from_file_location(name,HERE/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
u=load('providers_update','egress-country-providers-update.py');g=load('country','egress-country.py')
class Providers(unittest.TestCase):
 def test_cidr_import_sorts_and_checks_boundaries(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'db.sqlite'
   n=u.build_cidr(io.StringIO('network,country_code\n2001:4860::/32,MO\n8.8.8.0/24,TW\n1.1.1.0/24,TR\n'),p);self.assertEqual(n,3)
   driver=g.SQLiteRanges(p)
   try:
    import ipaddress
    self.assertEqual(driver.lookup(ipaddress.ip_address('8.8.8.255')),'TW');self.assertEqual(driver.lookup(ipaddress.ip_address('8.8.9.0')),'')
   finally:driver.close()
 def test_cidr_overlap_and_wrong_fields_rejected(self):
  for raw in ['network,country_code\n8.8.8.0/24,TR\n8.8.8.0/25,TW\n','wrong,country_code\n8.8.8.0/24,TR\n','network,country_code\n8.8.8.1/24,TR\n']:
   with tempfile.TemporaryDirectory() as d,self.assertRaises(Exception):u.build_cidr(io.StringIO(raw),pathlib.Path(d)/'db')
 def test_both_refresh_failures_retain_original_provider_pins_and_age(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);config=root/'manifest.json';old={'version':'ads-country.v2','geojs':True,'providers':[{'name':'dbip-country-lite','lineage':'dbip','path':'/private/db','sha256':'a'*64,'released_at':123}]};config.write_text(json.dumps(old))
   with patch.object(u.dbip,'update',side_effect=TimeoutError()),patch.object(u,'iplocate',side_effect=TimeoutError()),patch('builtins.print'):
    u.update(root,config)
   now=json.loads(config.read_text());self.assertEqual(now,old);self.assertTrue((root/'update-status.json').exists())
 def test_unknown_remote_addresses_cannot_be_substituted(self):
  class Response:
   def __enter__(self):return self
   def __exit__(self,*a):pass
   def read(self,n):return b'[{"ip":"1.1.1.1","country":"MO"}]'
  class Opener:
   def open(self,*a,**k):return Response()
  r=g.Registry()
  with patch.object(g.urllib.request,'build_opener',return_value=Opener()):self.assertEqual(r.remote_lookup(['8.8.8.8']),{})
  self.assertEqual(len(r.cache),0)
 def test_remote_failure_has_bounded_backoff(self):
  r=g.Registry()
  with patch.object(g.urllib.request,'build_opener',side_effect=TimeoutError()) as request:
   self.assertEqual(r.remote_lookup(['8.8.8.8']),{});self.assertEqual(r.remote_lookup(['8.8.8.8']),{});self.assertEqual(request.call_count,1)
  self.assertGreater(r.remote_retry,time.monotonic())
class ExportRegistry(unittest.TestCase):
 def test_private_inputs_stay_private_and_failed_generation_preserves_registry(self):
  import hashlib, os, stat
  publisher=load('export_country_publish_test','export_country_publish.py')
  with tempfile.TemporaryDirectory() as work:
   root=pathlib.Path(work);source=root/'private';source.mkdir(mode=0o700);config=root/'registry';output=root/'exports'
   def entry(lineage,content):
    digest=hashlib.sha256(content).hexdigest()
    prefix='dbip-2026-11-' if lineage=='dbip' else 'iplocate-'
    path=source/(prefix+digest[:16]+'.sqlite')
    path.write_bytes(content);path.chmod(0o600)
    return dict(name='dbip-country-lite' if lineage=='dbip' else 'iplocate-country',lineage=lineage,driver='sqlite-ranges',path=str(path),released_at=1,sha256=digest,private='not-for-export')
   first=entry('dbip',b'public data A');second=entry('iplocate',b'public data B')
   def save(rows):config.write_text(json.dumps(dict(version='ads-country.v2',providers=rows)));config.chmod(0o600)
   save([first,second]);publisher.publish(source,config,output)
   manifest=output/'manifest.json';old=manifest.read_bytes();self.assertNotIn(b'private',old)
   for row in json.loads(old)['providers']:
    self.assertEqual(set(row),{'lineage','file','sha256','released_at'})
    self.assertEqual(stat.S_IMODE((output/row['file']).stat().st_mode),0o444)
   self.assertEqual(stat.S_IMODE(pathlib.Path(first['path']).stat().st_mode),0o600)
   self.assertEqual(stat.S_IMODE(source.stat().st_mode),0o700)
   publisher.publish(source,config,output);self.assertEqual(manifest.read_bytes(),old)
   new=entry('dbip',b'new dbip');new_path=pathlib.Path(new['path']);new_path.write_bytes(b'wrong')
   save([new,second])
   with self.assertRaisesRegex(ValueError,'checksum'):publisher.publish(source,config,output)
   self.assertEqual(manifest.read_bytes(),old)
   new_path.unlink();new_path.symlink_to(first['path'])
   with self.assertRaises(OSError):publisher.publish(source,config,output)
   self.assertEqual(manifest.read_bytes(),old)
   new_path.unlink();new_path.write_bytes(b'new dbip');new_path.chmod(0o600)
   previous=output/json.loads(old)['providers'][0]['file'];os.utime(previous,(1,1))
   publisher.publish(source,config,output);self.assertNotEqual(manifest.read_bytes(),old)
   self.assertTrue(previous.exists())
   self.assertFalse(any(p.name.startswith(('.geo-', '.manifest-')) for p in output.iterdir()))

if __name__=='__main__':unittest.main()
