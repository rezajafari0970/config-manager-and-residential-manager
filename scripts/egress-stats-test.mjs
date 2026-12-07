import assert from 'node:assert/strict';
import {readFile, mkdtemp, cp, writeFile, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {test, after} from 'node:test';

const web = new URL('../internal/panel/web/', import.meta.url);
const dir = await mkdtemp(join(tmpdir(), 'egress-ui-'));
await writeFile(join(dir,'package.json'), '{"type":"module"}');
for (const file of ['core','auto-policy','egress','egress-stats','egress-health','egress-countries','egress-accounting','egress-evidence','egress-profiles','egress-rescan']) {
 await cp(new URL(file+'.js',web), join(dir,file+'.js'));
}
after(()=>rm(dir,{recursive:true,force:true}));
const stats = await import(pathToFileURL(join(dir,'egress-stats.js')));
const zeros = keys => Object.fromEntries(keys.split(' ').map(key=>[key,0]));
function sample(published=0) {
 const now=1700000000000;
 const scope=zeros('awaiting ready running delayed delayed_recovery paused safety_review excluded missing_job oldest_waiting_at oldest_waiting_age_ms');
 const q=zeros('running due scheduled cached paused');
 const publication={...zeros('awaiting_proof route_verified hosting mixed network_unverified eligible_network_unattributed eligible_with_shared_hosting country_filtered country_unknown'),eligible:published,retained:published,published,raw_count:published,identities:published,template_count:published};
 return {now,eligible:published,retained:published,accounting:{at:now,current_identities:0,retained_outside_current:0,current_assessment:zeros('tested awaiting excluded missing'),queue:q,renewal:q,safety_review:zeros('iran country_conflict network network_review route_or_health_loss'),publication,first_assessment:{current:scope,withdrawn:scope,first_results_5m:{...zeros('current withdrawn historical observed_ms'),per_minute:null}}},
  metrics:zeros('since completed first_assessments lease_recoveries registered'),iran_guard:zeros('quarantined_identities blocked_identities overdue_retained'),country:{published,known:published,unknown:0,shared:0,policy:{countries:[],revision:1},codes:[],counts:{}},profile_stats:{published,...zeros('complete_tested_ads partial_tested_ads')},datacenter_rejections:{...zeros('count review_pending review_inconclusive'),raw_url:'https://export.example/egress-subscription/private-reject/raw.txt'},throughput:zeros('unique_definitive_5m target_5m first_settled_5m previously_settled_5m settlement_unknown_5m completed_5m unique_definitive_10m'),rescan:{id:0},worker:{heartbeat:now,active:4},lifecycle:{health_minutes:5,revision:1},
  entries:Array.from({length:published},(_,i)=>({hash:'private-row-'+i,state:'RESIDENTIAL',sources:['private-source'],tested:1,revision:1})),offset:0,links:Object.fromEntries(['configs.json','configs.jsonl','next.json','raw.txt'].map(f=>[f,'https://export.example/egress-subscription/private-key/'+f]))};
}
function memory() {
 const values = new Map();
 globalThis.sessionStorage={getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)};
 return values;
}
test('only validated numeric aggregates survive reload, including real zeros', () => {
 const values=memory(), data=sample(6);
 const good=stats.aggregateSnapshot(data);
 stats.rememberAggregate(data);
 assert.deepEqual(stats.lastAggregate(),good);
 const saved=[...values.values()][0];
 assert.doesNotMatch(saved,/private|https|policy|countries|entries|links|raw_url/);
 for(const edit of [d=>delete d.metrics.completed,d=>d.accounting.at--,d=>d.country.published=0,d=>d.eligible=0,d=>d.throughput.completed_5m='0',d=>d.country.unknown=-1,d=>{d.snapshot_version=1;d.as_of_ms=d.now-1}]) {
  const broken=sample(6);edit(broken);
  assert.throws(()=>stats.aggregateSnapshot(broken));
  stats.rememberAggregate(broken);
  assert.deepEqual(stats.lastAggregate(),good);
 }
 stats.rememberAggregate(sample(0));
 assert.equal(stats.lastAggregate().accounting.publication.published,0);
 values.set([...values.keys()][0], '{');
 assert.equal(stats.lastAggregate(),null);
 stats.forgetAggregate();assert.equal(values.size,0);
});
test('overlapping polls coalesce and obsolete responses cannot commit',async()=>{
 let finish,calls=0,commits=0;
 const refresh=stats.latestRefresh(async current=>{
  if(++calls===1)await new Promise(resolve=>{finish=resolve});
  if(current())commits++;
 });
 const one=refresh.poll();
 await Promise.resolve();
 assert.equal(refresh.invalidate(),one);
 assert.equal(refresh.poll(),one);
 finish();
 await one;
 assert.equal(calls,2);assert.equal(commits,1);
});
async function panelFixture(){
 const values=memory(), nodes=new Map();
 const counterIds=[...(await readFile(new URL('egress.html',web),'utf8')).matchAll(/data-egress-counter id="([^"]+)"/g)].map(m=>'#'+m[1]);
 function el(selector) {
  if(!nodes.has(selector))nodes.set(selector,{textContent:'',value:'',open:false,disabled:false,innerHTML:'',removeAttribute(k){delete this[k]},replaceChildren(){this.textContent='';this.innerHTML=''},addEventListener(){},querySelectorAll(){return []}});
  return nodes.get(selector);
 }
 globalThis.document={querySelector:el,querySelectorAll:()=>counterIds.map(el)};
 globalThis.location={origin:'https://panel.example',hash:''};
 const Egress=(await import(pathToFileURL(join(dir,'egress.js')))).default;
 return {Egress,el,nodes,values};
}
test('panel renders verified data, independent summary, stale reload, revocation and recovery',async()=>{
 const {Egress,el,nodes,values}=await panelFixture();
 let routes=[],seen=[];
 globalThis.fetch=async path=>{
  seen.push(path);
  const result=routes.shift();
  assert.ok(result,'unexpected request '+path);
  return new Response(JSON.stringify(result[1]),{status:result[0]});
 };
 const fail=[503,{error:'unavailable'}],good=sample(6);
 let view=Egress(),poll=view.tasks[0];
 routes=[[200,good]];await poll();
 assert.match(el('#egress-list').innerHTML,/private-row/);
 assert.match(el('#egress-progress').textContent,/۶/);
 assert.equal(el('#egress-snapshot-status').textContent,'');
 assert.equal(el('#egress-dc-rejected-copy').disabled,false);
 assert.match(el('#egress-links').innerHTML,/export\.example/);
 const incomplete=sample(6);incomplete.entries=[];
 routes=[[200,incomplete]];await poll();
 assert.match(el('#egress-list').textContent,/دسترس نیست/);
 assert.match(el('#egress-progress').textContent,/۶/);
 assert.match(el('#egress-snapshot-status').textContent,/فهرست کانفیگ‌ها کامل نبود/);
 const zero=sample();
 routes=[fail,[200,zero]];await poll();
 assert.match(el('#egress-progress').textContent,/۰/);
 assert.match(el('#egress-snapshot-status').textContent,/آمار به‌روز/);
 assert.equal(el('#egress-dc-rejected-copy').disabled,true);
 assert.match(el('#egress-list').textContent,/دسترس نیست/);
 assert.ok(seen.includes('/api/egress/stats'));
 nodes.clear();view=Egress();poll=view.tasks[0];
 assert.match(el('#egress-progress').textContent,/۰/);assert.match(el('#egress-snapshot-status').textContent,/آخرین آمار معتبر/);
 routes=[fail,fail];await poll();
 assert.match(el('#egress-snapshot-status').textContent,/ارتباط با آمار زنده برقرار نیست/);
 assert.match(el('#egress-progress').textContent,/۰/);
 routes=[[403,{error:'denied'}]];await poll();
 assert.equal(values.size,0);assert.equal(el('#egress-progress').textContent,'');
 assert.match(el('#egress-snapshot-status').textContent,/دسترسی/);
 routes=[[200,good]];await poll();
 assert.match(el('#egress-list').innerHTML,/private-row/);assert.match(el('#egress-progress').textContent,/۶/);
 assert.equal(el('#egress-snapshot-status').textContent,'');
});
test('viewport polling keeps counts fresh and preserves rows, evidence, filters and links',async t=>{
 const {Egress,el}=await panelFixture();
 const list=el('#egress-list'),exports=el('#egress-links'),rejected=el('#datacenter-rejected');
 let observer;
 t.mock.method(globalThis,'fetch',async path=>{
  requested.push(path);
  if(path==='/api/egress/evidence/private-row-0')return Response.json({entries:[sample(1).entries[0]]});
  const {url,body,status=200}=replies.shift()??{};
  assert.equal(path,url);
  return Response.json(await body,{status});
 });
 const brief='/api/egress?brief=1&offset=0',statsURL='/api/egress/stats',diag=brief+'&view=diagnostics';
 const requested=[],replies=[];
 function reply(url,body,status){replies.push({url,body,status})}
 function summary(count){
  const data=sample(count);
  delete data.entries;delete data.links;delete data.datacenter_rejections.raw_url;
  return data;
 }
 const listeners={};
 document.addEventListener=(type,fn)=>{listeners[type]=fn};
 globalThis.IntersectionObserver=class{
  targets=[];
  constructor(callback){this.callback=callback;observer=this}
  observe(node){this.targets.push(node)}
  set(...visible){this.callback(this.targets.map(target=>({target,isIntersecting:visible.includes(target)})))}
 };
 t.after(()=>{delete globalThis.IntersectionObserver});
 let html='',details=[];
 Object.defineProperty(list,'innerHTML',{
  get:()=>html,
  set:value=>{
   html=value;
   details=[...value.matchAll(/<details data-evidence="([^"]+)" data-tested="([^"]+)" data-revision="([^"]+)"/g)]
    .map(([,evidence,tested,revision])=>({dataset:{evidence,tested,revision},open:false,isConnected:true,querySelector:()=>({textContent:''})}));
  }
 });
 list.querySelectorAll=selector=>selector.includes('[open]')?details.filter(d=>d.open):details;
 const poll=Egress().tasks[0];
 assert.deepEqual(observer.targets,[list,exports,rejected]);
 observer.set();
 reply(brief,sample(3));await poll();
 const firstRow=details[0],originalLinks=exports.innerHTML;
 firstRow.open=true;
 el('#country-search').value='DE';
 const fresh=summary(0);fresh.lifecycle.health_minutes=7;
 reply(statsURL,fresh);await poll();
 assert.equal(stats.lastAggregate().accounting.publication.published,0);
 assert.match(el('#egress-progress').textContent,/۰/);
 assert.equal(el('#egress-health-minutes').value,7);
 assert.equal(el('#country-search').value,'DE');
 assert.equal(details[0],firstRow);assert.equal(firstRow.open,true);
 assert.equal(exports.innerHTML,originalLinks);
 assert.equal(el('#egress-dc-rejected-copy').disabled,false);
 reply(statsURL,{},503);assert.equal(await poll(),false);
 assert.match(el('#egress-snapshot-status').textContent,/آخرین آمار معتبر/);
 assert.equal(stats.lastAggregate().eligible,0);assert.equal(details[0],firstRow);

 // Returning to the list invalidates even a stats request already in flight.
 let complete,release;
 const started=new Promise(resolve=>{release=resolve});
 const delayed=new Promise(resolve=>{complete=resolve});
 reply(statsURL,{then(resolve){release();delayed.then(resolve)}});
 const pending=poll();
 await started;
 reply(brief,sample(2));
 observer.set(list);
 complete(summary(40));
 await pending;
 assert.equal(stats.lastAggregate().eligible,2);
 assert.equal(details.length,2);assert.equal(details[0].open,true);
 assert.notEqual(details[0],firstRow);
 assert.deepEqual(requested,[brief,statsURL,statsURL,statsURL,brief,'/api/egress/evidence/private-row-0']);

 // Returning to a visible export alone immediately refreshes its capability URLs.
 observer.set();
 const rotated=sample(1);
 rotated.links['raw.txt']=rotated.links['raw.txt'].replace('private-key','second-key');
 reply(brief,rotated);observer.set(exports);await poll();
 assert.match(exports.innerHTML,/second-key/);
 observer.set();
 document.hidden=true;
 const before=requested.length;
 observer.set(rejected);await Promise.resolve();
 assert.equal(requested.length,before);
 document.hidden=false;
 reply(brief,sample(2));listeners.visibilitychange();await poll();
 assert.equal(stats.lastAggregate().eligible,2);
 assert.equal(requested.length,before+1);

 // Explicit view changes still request their rows while the section is offscreen.
 observer.set();
 el('#egress-diagnostics').checked=true;
 reply(diag,sample(1));await el('#egress-diagnostics').onchange();
 assert.equal(details.length,1);
 reply(statsURL,{},403);await poll();
 assert.equal(stats.lastAggregate(),null);
 assert.equal(el('#egress-dc-rejected-copy').disabled,true);
 assert.equal(exports.innerHTML,'');
 assert.match(el('#egress-snapshot-status').textContent,/دسترسی/);
 reply(diag,sample(2));await poll();
 assert.equal(stats.lastAggregate().eligible,2);assert.equal(details.length,2);
 assert.equal(replies.length,0);
});
