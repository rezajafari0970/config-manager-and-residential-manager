import {conversionCodes as codes,conversionDetail,evidenceRows} from './diagnostics.js';
import {$,fa,esc,dateTime,countdown,toast,api,verifiedJSON,empty} from './core.js';
export default function Output(ctx){
 const params=new URLSearchParams(location.search);
 const source=params.get('source')||'',sourceQuery=source?'&source='+encodeURIComponent(source):'';
 const diagnostics=Boolean(source)&&params.get('view')==='diagnostics';
 const rawURL=new URL(source?'/input/raw/'+encodeURIComponent(source):'/output/raw.txt',location.origin).href;$('#raw-all-url').href=rawURL;$('#raw-all-url').textContent=rawURL;$('#copy-raw-all').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(rawURL);toast('لینک خام کپی شد')}catch{toast('کپی انجام نشد.')}});
 let page=0,busy=false,signature='',url='',singleURL='';
 if(source)for(const link of document.querySelectorAll('.subscription-box a[href^="/api/prepared/export"]')){const scoped=new URL(link.href);scoped.searchParams.set('source',source);link.href=scoped.href}
 $('#all-output').hidden=!source;
 let sourcePage=0,sourceBusy=false,sourceSignature='',sourceRefreshAt=0,sourceTimer;

 async function refresh(){if(busy)return;busy=true;try{const requestedPage=page;const s=await api('/api/conversions?page='+requestedPage+sourceQuery+(diagnostics?'':'&healthy=1'));if(requestedPage!==page)return;$('#feature-status').textContent='';$('#copy-jsonl').disabled=false;$('#copy-single').disabled=false;$('#output-scope-title').textContent=(diagnostics?'وضعیت آزمون ورودی‌های ':'کانفیگ‌های ')+s.source_name;url=s.export_url;singleURL=s.single_export_url;$('#single-url').href=singleURL;$('#single-url').textContent=singleURL;$('#jsonl-url').href=url;$('#jsonl-url').textContent=url;$('#conversion-page').textContent=fa.format(page+1);$('#conversion-prev').disabled=page===0;$('#conversion-next').disabled=s.entries.length<100;
 const sig=JSON.stringify(s.entries);if(sig===signature)return;signature=sig;
 const host=$('#output-list'),evidenceCache=new Map([...$('#output-list').querySelectorAll('[data-evidence-key]')].map(d=>[d.dataset.evidenceKey,{html:d.innerHTML,hidden:d.hidden}])),cached=new Map([...host.querySelectorAll('pre')].map(p=>[p.dataset.revision,{text:p.textContent,hidden:p.hidden}]));
 host.innerHTML=s.entries.length?s.entries.map(c=>{const connected=c.current!==false&&c.connection==='passed'&&c.valid_until>Date.now();const core=c.current===false?'در انتظار بررسی قالب جدید':c.core==='passed'?'هسته: پذیرفته شد':c.core==='failed'?'هسته: رد شد':c.state==='running'?'در حال تبدیل و بررسی':c.state==='queued'?'در صف بررسی':'هسته: آزمون اجرا نشد';const connection=connected?'اتصال HTTPS تأیید شد':c.connection==='partial'?'اتصال محدود':c.connection==='failed'?'اتصال برقرار نشد':'اتصال تأیید نشده';const preparedURL=new URL('/api/prepared/export',location.origin);preparedURL.searchParams.set('engine',c.engine||'xray');preparedURL.searchParams.set('id',c.id);preparedURL.searchParams.set('single','1');if(source)preparedURL.searchParams.set('source',source);
 const nativeImport=connected&&c.native_profile_url?'sing-box://import-remote-profile?url='+encodeURIComponent(c.native_profile_url)+'#'+encodeURIComponent(c.export_name):'';
 return `<article class="output-row"><div class="output-summary"><span class="protocol">${esc(c.family||c.kind)}</span><div class="output-meta"><b dir="ltr">${esc(c.export_name||c.id.slice(0,12))}</b><span>${core} · ${connection} · ${esc(c.engine||"xray")}</span><span>قالب آزموده: ${fa.format(c.current!==false&&c.tested>0&&["passed","failed"].includes(c.core)?1:0)} · قالب سالم: ${fa.format(connected?1:0)}</span><span>قالب: ${c.prepared?"آماده":"آماده نشده"}${c.next_retry>Date.now()?" · آزمون بعدی: "+countdown(c.next_retry):""}</span><span>حذف تا ${countdown(c.expires)} دیگر · بررسی: ${dateTime(c.tested)}</span>${!c.available||c.connection!=='passed'||c.code==='https_proxy_verified_site_unavailable'?`<span class="hint">${esc(c.code?conversionDetail(c.code).message:'تبدیل خودکار در انتظار اجراست')}</span>`:''}</div>${connected?`<a class="button secondary" href="${esc(preparedURL.href)}">قالب آزموده با اتصال تأییدشده</a>`:''}${nativeImport?`<a class="button secondary" href="${esc(nativeImport)}">وارد کردن در sing-box</a>`:''}${c.available?`<div class="output-actions"><button class="secondary" data-view="${c.id}" data-hash="${c.candidate_hash}">نمایش</button><button class="secondary" data-copy="${c.id}" data-hash="${c.candidate_hash}">کپی JSON</button></div>`:''}</div>${c.tested>0&&c.candidate_hash?`<button type="button" class="secondary" data-evidence="${esc(c.hash)}" data-candidate="${esc(c.candidate_hash)}" data-tested="${c.tested}">جزئیات آزمون</button><div class="evidence-detail" data-evidence-key="${esc(c.hash+':'+c.candidate_hash+':'+c.tested)}" hidden></div>`:''}<pre dir="ltr" data-hash="${c.candidate_hash}" data-name="${esc(c.export_name)}" data-revision="${esc(c.id+':'+c.candidate_hash+':'+c.export_name)}" hidden></pre></article>`}).join(''):empty(diagnostics?'ورودی مجازی در این صفحه نیست':'هنوز کانفیگ تأییدشده‌ای در این صفحه نیست','وضعیت دریافت و آزمون هر منبع در بخش Input نمایش داده می‌شود.','output');
 for(const d of host.querySelectorAll('[data-evidence-key]')){const v=evidenceCache.get(d.dataset.evidenceKey);if(v){d.innerHTML=v.html;d.hidden=v.hidden}}
 for(const p of host.querySelectorAll('pre')){const v=cached.get(p.dataset.revision);if(v){p.textContent=v.text;p.hidden=v.hidden}}
 }catch(e){$('#feature-status').textContent=e.message+' تلاش مجدد خودکار انجام می‌شود.';return false}finally{busy=false}}
 $('#copy-jsonl').addEventListener('click',async()=>{if(!url)return;try{await navigator.clipboard.writeText(url);toast('لینک خروجی کپی شد.')}catch{toast('کپی انجام نشد؛ لینک را انتخاب کنید.')}});
 $('#copy-single').addEventListener('click',async()=>{if(!singleURL)return;try{await navigator.clipboard.writeText(singleURL);toast('لینک تک‌کانفیگ کپی شد.')}catch{toast('کپی انجام نشد؛ لینک را انتخاب کنید.')}});
 $('#conversion-prev').addEventListener('click',()=>{if(page>0){page--;signature='';refresh()}});$('#conversion-next').addEventListener('click',()=>{page++;signature='';refresh()});
 $('#output-list').addEventListener('click',async e=>{
 const b=e.target.closest('[data-evidence]');if(!b)return;
 b.disabled=true;
 try{
  const hash=b.dataset.evidence,candidate=b.dataset.candidate,tested=b.dataset.tested;
  const data=await api('/api/conversion/evidence/'+encodeURIComponent(hash));
  const current=$('#output-list').querySelector('[data-evidence="'+CSS.escape(hash)+'"]');
  if(!current||current.dataset.candidate!==candidate||current.dataset.tested!==tested||data.record_tested!==Number(tested)||data.raw_sha256!==hash||data.candidate_sha256!==candidate)throw new Error('نتیجهٔ این ردیف تغییر کرده است؛ دوباره جزئیات را باز کنید.');
  const detail=current.nextElementSibling;
  detail.innerHTML='<p class="hint">این نتایج مربوط به همین نسخهٔ خروجی و زمان آزمون است؛ موفقیت یک مرحله جای مراحل دیگر را نمی‌گیرد.</p><div class="source-data">'+evidenceRows(data).map(r=>'<div><span>'+esc(r.label)+'</span><strong>'+esc(r.status)+'</strong></div>').join('')+'</div>';
  detail.hidden=false;
 }catch(error){toast(error.message)}finally{b.disabled=false}
 });
 $('#output-list').addEventListener('click',async e=>{
  const b=e.target.closest('[data-view],[data-copy]');if(!b)return;
  b.disabled=true;
  try{
   const pre=b.closest('article').querySelector('pre');
   if(b.dataset.view&&!pre.hidden){pre.hidden=true;return}
   const id=b.dataset.view||b.dataset.copy;
   const {candidate,text}=await verifiedJSON('/output/json/'+encodeURIComponent(id)+(source?'?source='+encodeURIComponent(source):''));
   const current=$('#output-list').querySelector('[data-view="'+CSS.escape(id)+'"]')?.closest('article')?.querySelector('pre');
   if(!current||current.dataset.hash!==candidate||current.dataset.name!==JSON.parse(text).remarks)throw new Error('این خروجی تغییر کرده است؛ دوباره تلاش کنید.');
   if(b.dataset.copy){await navigator.clipboard.writeText(text);toast('JSON تک‌خطی کپی شد.')}
   else{current.textContent=text;current.hidden=false}
  }catch(error){toast(error.message)}finally{b.disabled=false}
 });
 async function refreshSources(force=false){
  if(sourceBusy||(!force&&(!$('#export-sources').open||Date.now()-sourceRefreshAt<5000)))return;
  sourceBusy=true;sourceRefreshAt=Date.now();
  const requestedPage=sourcePage,query=$('#export-source-search').value;
  try{
   const result=await api('/api/export/sources?'+new URLSearchParams({page:requestedPage,q:query}));
   if(requestedPage!==sourcePage||query!==$('#export-source-search').value){sourceRefreshAt=0;return}
   $('#export-source-page').textContent=fa.format(sourcePage+1);$('#export-source-prev').disabled=sourcePage===0;$('#export-source-next').disabled=!result.has_more;
   const sig=JSON.stringify(result.sources);if(sig===sourceSignature)return;sourceSignature=sig;
   $('#export-source-list').innerHTML=result.sources.length?result.sources.map(s=>`<article class="export-source-row" data-source="${esc(s.id)}"><div><strong>${esc(s.name)}</strong><span class="hint">${s.enabled?'فعال':'غیرفعال'} · ${fa.format(s.config_count)} ورودی یکتای موجود</span></div><div class="row-actions"><a class="button secondary" data-source-panel href="${esc(s.panel_url)}">مشاهده</a><a class="button secondary" data-source-all href="${esc(s.export_url)}">خروجی همه</a><a class="button secondary" data-source-single href="${esc(s.single_export_url)}">خروجی تکی</a></div></article>`).join(''):empty('منبعی پیدا نشد','لینک‌ها را در Input اضافه کنید.','input');
  }catch(e){toast(e.message)}finally{sourceBusy=false}
 }
 $('#export-sources').addEventListener('toggle',()=>{if($('#export-sources').open)refreshSources(true)});
 $('#export-source-search').addEventListener('input',()=>{clearTimeout(sourceTimer);sourceTimer=setTimeout(()=>{sourcePage=0;refreshSources(true)},250)});
 $('#export-source-prev').addEventListener('click',()=>{if(sourcePage>0){sourcePage--;refreshSources(true)}});
 $('#export-source-next').addEventListener('click',()=>{sourcePage++;refreshSources(true)});
 return {tasks:source?[refresh,refreshSources]:[refresh,refreshSources],render(){},filters(){return {}}};
}
