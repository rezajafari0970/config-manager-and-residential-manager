#!/usr/bin/env python3
"""Bounded non-network regression for V3.2 payload plus V4 exit observations."""
import concurrent.futures,importlib.util,json,pathlib,threading,unittest
from unittest.mock import patch
from types import SimpleNamespace
p=pathlib.Path(__file__).with_name('minimal-health.py')
spec=importlib.util.spec_from_file_location('minimal_health',p)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class HealthTests(unittest.TestCase):
 def test_tls_and_exact_transfer_bytes_required(self):
  for upload in (False,True):
   with self.subTest(upload=upload):
    row={'ssl_verify_result':0,'http_code':200,'size_upload':65536,'size_download':65536}
    with patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=(json.dumps(row)+'\n').encode())):
     self.assertTrue(m.transfer('https://example.test',8,'/tmp/fake' if upload else None))
    row['ssl_verify_result']=1
    with patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=(json.dumps(row)+'\n').encode())):
     self.assertFalse(m.transfer('https://example.test',8,'/tmp/fake' if upload else None))
 def test_cloudflare_upload_requires_server_receipt(self):
  row={'ssl_verify_result':0,'http_code':200,'size_upload':1048576}
  def run(result):return SimpleNamespace(returncode=0,stdout=(json.dumps(row)+'\n'+result).encode())
  with patch.object(m.subprocess,'run',return_value=run('')):
   self.assertFalse(m.transfer('https://speed.cloudflare.com/__up',8,'/tmp/fake',1048576))
  with patch.object(m.subprocess,'run',return_value=run('1048576')):
   self.assertTrue(m.transfer('https://speed.cloudflare.com/__up',8,'/tmp/fake',1048576))
 def test_all_legs_routes_and_exit_start_concurrently(self):
  first_wave=threading.Barrier(11, timeout=5)
  def transfer(*args):
   first_wave.wait()
   return True,'200-3-1048576-0-1-ack'
  def route(*args):
   first_wave.wait()
   return 'passed','204-1-0-0-1'
  def witness(name,folder,timeout,wave=0):
   self.assertEqual(wave,0)
   first_wave.wait()
   return {'provider':name,'ip':'8.8.8.8','wave':wave}
  with patch.object(m,'transfer',side_effect=transfer) as transfers,patch.object(m,'route_check',side_effect=route) as routes,patch.object(m,'exit_witness',side_effect=witness) as witnesses:
   result=m.run(8)
  self.assertEqual((transfers.call_count,routes.call_count,witnesses.call_count),(4,4,3))
  self.assertEqual(result['network_route_version'],'v32')
  self.assertEqual(result['network_exit_version'],'v4')
  self.assertEqual(result['network_exit_status'],'observed')
  self.assertEqual(result['minimal_download'],'passed')
  self.assertEqual(result['minimal_upload'],'passed')
  self.assertEqual(result['minimal_upload_bytes'],'1048576')
 def test_exit_witness_proxy_tls_and_public_ip(self):
  import tempfile
  with tempfile.TemporaryDirectory() as folder:
   called=[]
   def fake(args,**kwargs):
    called.append(args)
    pathlib.Path(args[args.index('--output')+1]).write_text('8.8.8.8\n')
    return SimpleNamespace(returncode=0,stdout=json.dumps({'ssl_verify_result':0,'http_code':200,'size_download':8}).encode())
   with patch.object(m.subprocess,'run',side_effect=fake):
    result=m.exit_witness('amazon',folder,6)
   self.assertEqual(result,{'provider':'amazon','ip':'8.8.8.8','wave':0})
   args=called[0]
   self.assertEqual(args[0:2],['/usr/bin/curl','-q'])
   self.assertIn('socks5h://127.0.0.1:10808',args)
   self.assertIn('--noproxy',args)
   self.assertNotIn('--insecure',args)
   def spoof(args,**kwargs):
    pathlib.Path(args[args.index('--output')+1]).write_text('127.0.0.1\n')
    return SimpleNamespace(returncode=0,stdout=json.dumps({'ssl_verify_result':0,'http_code':200,'size_download':10}).encode())
   with patch.object(m.subprocess,'run',side_effect=spoof):
    self.assertIsNone(m.exit_witness('amazon',folder,6))
 def test_conflicting_ip_triggers_second_wave(self):
  calls=[]
  def fake(name,folder,timeout,wave=0):
   calls.append((name,wave));return {'provider':name,'ip':'8.8.8.8' if name=='ipify' else '1.1.1.1','wave':wave}
  with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool,patch.object(m,'exit_witness',side_effect=fake):
   res=m.exit_proof(pool,'/tmp',5)
  self.assertEqual(len(calls),6)
  self.assertEqual(res['network_exit_status'],'observed')
  self.assertEqual(len([k for k in res if k.startswith('network_exit_') and k not in ('network_exit_status','network_exit_version')]),6)
  self.assertEqual(res['network_exit_amazon_1'],'v401010101')

if __name__=='__main__':unittest.main()
