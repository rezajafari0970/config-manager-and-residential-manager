// A snapshot contains only numeric aggregate counters. Credentials, entries,
// source names, diagnostic evidence and editable policy never enter storage.
const cacheKey='residential-aggregate-v1';
const count=n=>Number.isSafeInteger(n)&&n>=0;
export function requireStatus(ok){
 if(!ok)throw new Error('پاسخ وضعیت کامل یا سازگار نیست.');
}
function counters(object, fields){
 requireStatus(object && typeof object==='object' && !Array.isArray(object));
 const result={};
 for(const key of fields.split(' ')){
  requireStatus(count(object[key]));
  result[key]=object[key];
 }
 return result;
}
function queueScope(scope){
 return counters(scope,'awaiting ready running delayed delayed_recovery paused safety_review excluded missing_job oldest_waiting_at oldest_waiting_age_ms');
}
export function aggregateSnapshot(data){
 const s=counters(data,'now eligible retained');
 if('snapshot_version' in data || 'as_of_ms' in data)requireStatus(data.snapshot_version===1 && data.as_of_ms===s.now);
 const a=s.accounting=counters(data.accounting,'at current_identities retained_outside_current');
 a.current_assessment=counters(data.accounting.current_assessment,'tested awaiting excluded missing');
 a.queue=counters(data.accounting.queue,'running due scheduled cached paused');
 a.renewal=counters(data.accounting.renewal,'running due scheduled cached paused');
 a.safety_review=counters(data.accounting.safety_review,'iran country_conflict network network_review route_or_health_loss');
 const p=a.publication=counters(data.accounting.publication,'eligible retained published awaiting_proof route_verified hosting mixed network_unverified eligible_network_unattributed eligible_with_shared_hosting raw_count template_count identities country_filtered country_unknown');
 const f=data.accounting.first_assessment;
 const w=counters(f.first_results_5m,'current withdrawn historical observed_ms');
 const rate=f.first_results_5m.per_minute;
 requireStatus(rate===null || (Number.isFinite(rate)&&rate>=0));
 w.per_minute=rate;
 a.first_assessment={current:queueScope(f.current),withdrawn:queueScope(f.withdrawn),first_results_5m:w};
 s.metrics=counters(data.metrics,'since completed first_assessments lease_recoveries registered');
 s.iran_guard=counters(data.iran_guard,'quarantined_identities blocked_identities overdue_retained');
 s.country=counters(data.country,'published known shared unknown');
 s.profile_stats=counters(data.profile_stats,'published complete_tested_ads partial_tested_ads');
 s.datacenter_rejections=counters(data.datacenter_rejections,'count review_pending review_inconclusive');
 s.throughput=counters(data.throughput,'unique_definitive_5m target_5m first_settled_5m previously_settled_5m settlement_unknown_5m completed_5m unique_definitive_10m');
 s.rescan=counters(data.rescan,'id');
 if(s.rescan.id){
  Object.assign(s.rescan,counters(data.rescan,'completed total pending excluded settled definitive accepted_completed accepted_excluded first_1000_ms first_2000_ms'));
  requireStatus(typeof data.rescan.finished==='boolean');
  s.rescan.finished=data.rescan.finished;
 }
 requireStatus(s.now>0 && s.now<=8640000000000000 && a.at===s.now && p.eligible===s.eligible && p.retained===s.retained &&
  p.published<=p.eligible && p.published===p.raw_count && p.published===p.template_count && p.published===p.identities &&
  p.published===s.country.published && p.published===s.profile_stats.published);
 return s;
}
export function lastAggregate(){
 try{return aggregateSnapshot(JSON.parse(sessionStorage.getItem(cacheKey)))}catch{return null}
}
export function rememberAggregate(s){
 try{sessionStorage.setItem(cacheKey,JSON.stringify(aggregateSnapshot(s)))}catch{}
}
export function forgetAggregate(){
 try{sessionStorage.removeItem(cacheKey)}catch{}
}
export function verifyControls(data){
 const c=data.country;
 const code=x=>typeof x==='string'&&/^[A-Z]{2}$/.test(x);
 requireStatus(c.policy && count(c.policy.revision) && Array.isArray(c.policy.countries) && c.policy.countries.every(code) &&
  Array.isArray(c.codes) && c.codes.every(code) && c.counts && Object.values(c.counts).every(count));
 requireStatus(data.lifecycle && count(data.lifecycle.revision) && count(data.lifecycle.health_minutes) &&
  data.lifecycle.health_minutes>=1 && data.lifecycle.health_minutes<=60);
 requireStatus(data.worker && count(data.worker.heartbeat) && count(data.worker.active));
}
export function verifyCoverage(data){
 requireStatus(count(data.as_of_ms) && data.as_of_ms>0 && count(data.page_size) && data.page_size>0 &&
  count(data.enabled_sources) && Array.isArray(data.sources));
 const cols='residential published current_unique registered current_tested awaiting excluded missing_job withdrawn_awaiting_first';
 counters(data.global,cols);
 for(const row of data.sources){
  counters(row,cols);
  requireStatus(typeof row.id==='string' && typeof row.name==='string');
 }
 counters(data.outside_active_sources,'residential published');
}
export function latestRefresh(work){
 let revision=0,pending;
 function poll(){
  if(!pending)pending=Promise.resolve().then(async()=>{
   try{
    let current,result;
    do{
     current=revision;
     result=await work(()=>current===revision);
    }while(current!==revision);
    return result;
   }finally{pending=null}
  });
  return pending;
 }
 return {poll,invalidate(){revision++;return poll()}};
}
