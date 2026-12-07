#!/usr/bin/env python3
"""Unprivileged regression tests. Kernel sandbox acceptance is --self-test."""
import sys
import base64, copy, importlib.util, json, pathlib, tempfile, unittest, subprocess, threading, time
from types import SimpleNamespace
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('probe',pathlib.Path(__file__).with_name('live-probe.py'))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class ProbeTests(unittest.TestCase):
 def test_launcher_sets_membership_limits_and_preserves_args_before_exec(self):
  with tempfile.TemporaryDirectory() as work:
   group = pathlib.Path(work)
   script = str(pathlib.Path(__file__).with_name('live-probe.py'))
   child = ('import json,os,resource,sys; print(json.dumps([os.getpid(),sys.argv[1:],'
            '[resource.getrlimit(x) for x in (resource.RLIMIT_NOFILE, resource.RLIMIT_FSIZE, resource.RLIMIT_CORE)]]))')
   args = [sys.executable, script, '--sandbox-launch', str(group),sys.executable, '-c', child, 'first argument', 'second']
   run = subprocess.run(args, check=True, capture_output=True, timeout=10)
   pid, argv, limits = json.loads(run.stdout)
   self.assertEqual((group/'cgroup.procs').read_text(), str(pid))
   self.assertEqual(argv, ['first argument', 'second'])
   self.assertEqual(limits, [[256,256],[1048576,1048576],[0,0]])
   (group/'cgroup.procs').unlink()
   (group/'cgroup.procs').mkdir()
   failed = subprocess.run(args, capture_output=True, timeout=10)
   self.assertNotEqual(failed.returncode, 0)
   self.assertEqual(failed.stdout, b'')

 def test_ordinary_startup_retains_slow_core_observations(self):
  with patch.object(p,'listener_ready',return_value=False), patch.object(p.time,'sleep') as sleep:
   core=SimpleNamespace(poll=lambda:None)
   from unittest.mock import Mock
   box=Mock()
   box.net.side_effect=[SimpleNamespace(stdout=b'111')]*28+[SimpleNamespace(stdout=b'0')]
   self.assertTrue(p.ordinary_listener_ready(box,core))
   self.assertEqual((box.net.call_count,sleep.call_count),(29,29))

 def test_ordinary_startup_pidfd_fallback_and_exited_core(self):
  from unittest.mock import Mock
  box=Mock()
  box.net.return_value=SimpleNamespace(stdout=b'0')
  core=SimpleNamespace(pid=123,poll=lambda:None)
  with patch.object(p.os,'pidfd_open',create=True,side_effect=PermissionError(p.errno.EPERM,'blocked')),patch.object(p.time,'sleep') as sleep:
   self.assertTrue(p.ordinary_listener_ready(box,core))
   self.assertEqual(box.net.call_count,1)
   sleep.assert_not_called()
  box.reset_mock()
  self.assertFalse(p.ordinary_listener_ready(box,SimpleNamespace(poll=lambda:1)))
  box.net.assert_not_called()

 def test_supervisor_sandbox_check_uses_allowed_upstream(self):
  cfg = p.preflight.parse_runtime_config(p.SANDBOX_CHECK_CONFIG)
  p.preflight.require_enabled_config(cfg)
  self.assertEqual(cfg['outbounds'][0]['settings']['servers'][0]['address'], '127.0.0.1')

 def test_payload_qualified_alternative_beats_short_https_success(self):
  spec=importlib.util.spec_from_file_location('candidate_driver',pathlib.Path(__file__).with_name('probe-one.py'))
  driver=importlib.util.module_from_spec(spec);spec.loader.exec_module(driver)
  candidate={'requires_connection':True}
  base={'core':'passed','connection':'passed','code':'https_payload_incomplete'}
  good={**base,'code':'https_payload_verified'}
  self.assertGreater(driver.attempt_score(good,candidate),driver.attempt_score(base,candidate))
  self.assertLess(driver.attempt_score({**good,'core':'failed'},candidate),driver.attempt_score(base,candidate))

 def test_worker_and_lab_networks_are_disjoint(self):
  seen=set()
  for prefix in p.SANDBOX_ADDRESS_BASES:
   for slot in range(32 if prefix == 'csi' else 9):
    box=p.Sandbox('/synthetic/core','abcdef',8192+slot,prefix=prefix)
    self.assertEqual(box.name,prefix+'abcdef'+format(8192+slot,'x'))
    self.assertNotIn(box.gateway,seen);self.assertNotIn(box.addr,seen)
    seen.update([box.gateway,box.addr])
  self.assertEqual(p.Sandbox('/synthetic/core','abcdef',8192,prefix='crw').gateway,'198.18.128.5')
  with self.assertRaisesRegex(ValueError,'namespace_slot_capacity'):p.Sandbox('/synthetic/core','abcdef',8191,prefix='crw')
  with self.assertRaisesRegex(ValueError,'namespace_address_capacity'):p.Sandbox('/synthetic/core','abcdef',-1)

 def test_classification_removed_tls(self):
  self.assertEqual(p.classify('The feature "allowInsecure" has been removed','unknown'),'removed_allow_insecure')
  self.assertEqual(p.classify('trojan without TLS is prohibited','unknown'),'public_endpoint_requires_tls')
  self.assertEqual(p.classify('vless without TLS or other encryption is prohibited','unknown'),'public_endpoint_requires_tls')
 def test_runtime_diagnosis_uses_specific_auth_error(self):
  self.assertEqual(p.classify('REALITY: received real certificate (potential MITM or redirection)','unknown'),'reality_authentication_rejected')
  self.assertEqual(p.classify('certificate loaded successfully','unknown'),'unknown')
  self.assertEqual(p.classify('curl: (35) Recv failure: Connection reset by peer','unknown'),'peer_reset_connection')

 def test_download_endpoint_allowlist_and_one_resolution_per_host(self):
  class R:stdout=b'["1.1.1.1"]'
  stream={'xhttpSettings':{'downloadSettings':{'address':'ignored.example','port':443},'extra':{'downloadSettings':{'address':'download.example','port':8443,'xhttpSettings':{'extra':{'downloadSettings':{'address':'download.example','port':8444}}}}}}}
  cfg={'outbounds':[{'protocol':'vless','settings':{'address':'upload.example','port':443},'streamSettings':stream}]}
  with patch.object(p,'cmd',return_value=R()) as run:
   r=p.endpoints(cfg)
   self.assertEqual(set(r),{'download.example','upload.example'})
   self.assertEqual(set(r['download.example']['ports']),{'8443','8444'})
   self.assertEqual(run.call_count,2)
  cfg['outbounds'][0]['streamSettings']['xhttpSettings']['extra']['downloadSettings']['address']='127.0.0.1'
  class Private:stdout=b'["127.0.0.1"]'
  with patch.object(p,'cmd',return_value=Private()):
   with self.assertRaisesRegex(ValueError,'nonpublic_endpoint_blocked'):p.endpoints(cfg)
  with self.assertRaisesRegex(ValueError,'invalid_download_endpoint'):
   p.download_endpoints({'xhttpSettings':{'downloadSettings':{'host':'not-a-dial-target'}}})

 def test_distinct_dns_hosts_resolve_concurrently_and_keep_port_sets(self):
  class R:stdout=b'["1.1.1.1"]'
  count=0
  def slowly(*args,**kwargs):
   nonlocal count
   count+=1
   time.sleep(.09)
   return R()
  pairs=[('a.example',443),('b.example',443),('c.example',8443),('a.example',8443)]
  start=time.monotonic()
  with patch.object(p,'cmd',side_effect=slowly):
   resolved=p.resolve_endpoints(pairs,{})
  elapsed=time.monotonic()-start
  self.assertEqual(count,3)
  self.assertLess(elapsed,.25, "sequential DNS blocked the whole worker")
  self.assertEqual(set(resolved['a.example']['ports']),{'443','8443'})

 def test_dns_failure_does_not_override_private_address_guard(self):
  class R:stdout=b'["127.0.0.1"]'
  with patch.object(p,'cmd',return_value=R()):
   with self.assertRaisesRegex(ValueError,'nonpublic_endpoint_blocked'):
    p.resolve_endpoints([('one.example',443)],{})
  with patch.object(p,'cmd',side_effect=subprocess.TimeoutExpired(cmd=['dns'],timeout=8)):
   with self.assertRaisesRegex(ValueError,'endpoint_dns_failed'):
    p.resolve_endpoints([('one.example',443)],{})

 def test_no_direct_success(self):
  c={'inbounds':[],'outbounds':[{'protocol':'freedom','settings':{},'tag':'direct'},{'protocol':'trojan','settings':{'address':'example.com','port':443,'password':'synthetic'}}],'routing':{'rules':[{'outboundTag':'direct','domain':['example.org']}]}}
  before=copy.deepcopy(c)
  with self.assertRaisesRegex(ValueError,'direct_route_not_qualified'):p.runtime_config(c,{'example.com':{'ips':['1.1.1.1'],'port':443}})
  self.assertEqual(c,before)
 def test_runtime_preserves_custom_dns_without_rewriting(self):
  c={'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'udp':True}}],'outbounds':[{'tag':'proxy','protocol':'trojan','settings':{'address':'example.com','port':443}}],'routing':{'rules':[]},'dns':{'hosts':{'example.com':'8.8.8.8'}}}
  self.assertEqual(p.runtime_config(c,{'example.com':{'ips':['1.1.1.1'],'port':443}}),c)
 def test_relay_scope_and_exact_runtime(self):
  c={'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'udp':True}}, {'tag':'relay','listen':'127.0.0.1','port':39081,'protocol':'dokodemo-door','settings':{'address':'1.1.1.1','port':443,'network':'tcp','followRedirect':False}}], 'outbounds':[{'tag':'proxy','protocol':'vless','settings':{'address':'127.0.0.1','port':39081,'id':'synthetic','encryption':'none'},'streamSettings':{'network':'tcp','security':'none'}},{'tag':'transport','protocol':'freedom','settings':{}},{'tag':'block','protocol':'blackhole','settings':{}}], 'routing':{'rules':[{'type':'field','inboundTag':['relay'],'network':'tcp','ip':['1.1.1.1'],'port':'443','outboundTag':'transport'},{'type':'field','inboundTag':['relay'],'network':'tcp,udp','outboundTag':'block'},{'type':'field','network':'tcp,udp','outboundTag':'proxy'}]}}
  self.assertEqual(p.runtime_config(c,{}),c)
  cases=[]
  bad=copy.deepcopy(c);bad['routing']['rules'][0]['port']='1-65535';cases.append(bad)
  bad=copy.deepcopy(c);bad['routing']['rules'].pop(1);cases.append(bad)
  bad=copy.deepcopy(c);bad['inbounds'][1]['listen']='0.0.0.0';cases.append(bad)
  bad=copy.deepcopy(c);bad['routing']['rules'].insert(0,{'outboundTag':'transport'});cases.append(bad)
  bad=copy.deepcopy(c);bad['inbounds'].append(copy.deepcopy(bad['inbounds'][0]));cases.append(bad)
  for bad in cases:
   with self.assertRaises(ValueError):p.runtime_config(bad,{})
 def test_mixed_public_private_dns_fails_closed(self):
  class R:stdout=b'["1.1.1.1","127.0.0.1"]'
  with patch.object(p,'cmd',return_value=R()):
   with self.assertRaisesRegex(ValueError,'nonpublic_endpoint_blocked'):
    p.endpoints({'outbounds':[{'protocol':'trojan','settings':{'address':'example.com','port':443}}]})
 def test_multicast_is_not_a_public_proxy(self):
  class R:stdout=b'["224.0.0.1"]'
  with patch.object(p,'cmd',return_value=R()):
   with self.assertRaisesRegex(ValueError,'nonpublic_endpoint_blocked'):
    p.endpoints({'outbounds':[{'protocol':'trojan','settings':{'address':'example.com','port':443}}]})
 def test_unsupported_does_not_guess(self):
  with self.assertRaisesRegex(ValueError,'protocol_disabled'):
   p.endpoints({'outbounds':[{'protocol':'future-protocol','settings':{'address':'example.com','port':443}}]})
 def test_hysteria_blocked_before_core_validation_and_dial(self):
  for member in [{'protocol':'hysteria'}, {'protocol':'socks'}, {'type':'tuic'}, {'type':'new-provider-protocol'}, {'type':'HyStErIa2'}, {'protocol':'vless','streamSettings':{'network':'hysteria'}}, {'protocol':'vless','streamSettings':{'network':'xhttp','xhttpSettings':{'extra':{'downloadSettings':{'method':'hy2'}}}}}]:
   config={'outbounds':[{'protocol':'trojan'},member]}
   with self.assertRaisesRegex(ValueError,'protocol_disabled'):
    p.Sandbox.launch(None,json.dumps(config).encode(),True)
  for config in [
   b'{"outbounds":[{"type":"tuic","type":"vless"}]}',
   b'{"outbounds":[{"type":"vless"}],"OutBounds":[{"type":"tuic"}]}',
   b'{"outbounds":[{"protocol":"vless","streamSettings":{"hysteriaSettings":{"version":2}}}]}',
   b'{"outbounds":[{"protocol":"vless"}],"inbounds":[{"type":"hysteria2"}]}',
  ]:
   with self.assertRaisesRegex(ValueError,'protocol_disabled'):
    p.Sandbox.launch(None,config,True)
  p.preflight.require_enabled_config({'outbounds':[{'type':'vless','tag':'hysteria','transport':{'type':'quic'}}]})

 def test_same_host_multiple_ports_and_hopping_preserved(self):
  class R:stdout=b'["1.1.1.1"]'
  with patch.object(p,'cmd',return_value=R()):
   r=p.endpoints({'outbounds':[{'protocol':'trojan','settings':{'address':'example.com','port':443},'streamSettings':{'finalmask':{'quicParams':{'udpHop':{'ports':'8443,9000-9010'}}}}},{'protocol':'trojan','settings':{'address':'example.com','port':444}}]})
   self.assertEqual(set(r['example.com']['ports']),{'443','444','8443','9000-9010'})
 def test_hopping_cannot_inject_firewall_syntax(self):
  with self.assertRaisesRegex(ValueError,'port_hopping_invalid'):
   p.endpoints({'outbounds':[{'protocol':'trojan','settings':{'address':'example.com','port':443},'streamSettings':{'finalmask':{'quicParams':{'udpHop':{'ports':'443;accept'}}}}}]})
 def test_exact_candidate_hash_before_execution(self):
  with self.assertRaisesRegex(ValueError,'candidate_hash_mismatch'):
   p.test_candidate(None,{'sha256':'wrong','config':base64.b64encode(b'{}').decode()},1)

 def test_mixed_ipv4_ipv6_pool_keeps_all_original_outbounds(self):
  class V4:stdout=b'["1.1.1.1"]'
  class V6:stdout=b'["2606:4700:4700::1111"]'
  c={'outbounds':[{'tag':'a','protocol':'trojan','settings':{'address':'a.example','port':443}}, {'tag':'b','protocol':'trojan','settings':{'address':'b.example','port':443}}]}
  with patch.object(p,'cmd',side_effect=[V4(),V6()]):
   resolved=p.endpoints(c)
  self.assertEqual(set(resolved),{'a.example','b.example'})
  c['inbounds']=[{'listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'udp':True}}]
  runtime=p.runtime_config(c,resolved)
  self.assertEqual(runtime['outbounds'],c['outbounds'])
  with patch.object(p,'cmd',return_value=V6()):
   self.assertEqual(set(p.endpoints(c)),{'a.example','b.example'})
 def test_mixed_pool_still_rejects_nonpublic_ipv6(self):
  class V4:stdout=b'["1.1.1.1"]'
  class V6:stdout=b'["fd00::1"]'
  c={'outbounds':[{'protocol':'trojan','settings':{'address':'a.example','port':443}}, {'protocol':'trojan','settings':{'address':'b.example','port':443}}]}
  with patch.object(p,'cmd',side_effect=[V4(),V6()]):
   with self.assertRaisesRegex(ValueError,'nonpublic_endpoint_blocked'):p.endpoints(c)

 def test_outbound_only_redirects_are_per_tag_and_do_not_edit_runtime(self):
  c={'inbounds':[{'protocol':'socks','listen':'127.0.0.1','port':10808,'settings':{'udp':True}}],'outbounds':[],'routing':{'rules':[{'network':'tcp,udp','outboundTag':'proxy-a'}]}}
  for label,host in [('a','1.1.1.1'),('b','8.8.8.8')]:
   c['outbounds'] += [
    {'tag':'proxy-'+label,'protocol':'vless','settings':{'address':'127.0.0.1','port':443,'id':'synthetic','encryption':'none'},'streamSettings':{'network':'tcp','sockopt':{'dialerProxy':'transport-'+label}}},
    {'tag':'transport-'+label,'protocol':'freedom','settings':{'redirect':host+':443'}}]
  original=copy.deepcopy(c)
  class R:stdout=b'["1.1.1.1"]'
  with patch.object(p,'cmd',return_value=R()):
   self.assertEqual(set(p.endpoints(c)),{'1.1.1.1','8.8.8.8'})
  self.assertEqual(p.runtime_config(c,{}),original)
  self.assertEqual(c,original)
  masked=copy.deepcopy(c)
  mask={'tcp':[{'type':'fragment','settings':{'packets':'1-1','lengths':['1'],'delays':['4']}}]}
  masked['outbounds'][0]['streamSettings']['finalmask']=mask
  with patch.object(p,'cmd',return_value=R()):self.assertEqual(set(p.endpoints(masked)),{'1.1.1.1','8.8.8.8'})
  self.assertEqual(p.runtime_config(masked,{}),masked)
  for badmask in [None,{'tcp':[{'type':'xdns'}]},{'udp':[]},{'future':True}]:
   bad=copy.deepcopy(masked);bad['outbounds'][0]['streamSettings']['finalmask']=badmask
   with self.assertRaises(ValueError):p.runtime_config(bad,{})
  for value in ['127.0.0.1:443','1.1.1.1:444','1.1.1.1:0','bad value:443']:
   bad=copy.deepcopy(c);bad['outbounds'][1]['settings']['redirect']=value
   with self.assertRaises(ValueError):p.runtime_config(bad,{})
  bad=copy.deepcopy(c);bad['routing']['rules'][0]['outboundTag']='transport-a'
  with self.assertRaises(ValueError):p.runtime_config(bad,{})
  bad=copy.deepcopy(c);bad['burstObservatory']={'subjectSelector':['transport-']}
  with self.assertRaises(ValueError):p.runtime_config(bad,{})


if __name__=='__main__':unittest.main()
