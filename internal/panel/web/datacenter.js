import {$,api,esc,fa,toast,dateTime} from './core.js';
export default function Datacenter(){
 const services={instagram:'اینستاگرام',telegram:'تلگرام',google:'گوگل',twitter:'توییتر',transfer:'انتقال داده'};
 const pendingLabels={awaiting_general:'در انتظار نتیجهٔ عمومی',general_not_passed:'بدون تأیید هسته یا اتصال عمومی',general_unavailable:'بدون مدرک معتبر اتصال عمومی',witness_missing:'بدون رسید معتبر مشاهدهٔ خروجی',witness_insufficient:'شاهدهای مستقل ناکافی',lookup_unresolved:'انتساب شبکه هنوز تأیید نشده',awaiting_lookup:'در انتظار طبقه‌بندی مشاهدهٔ خروجی'};
 function counts(values,labels){
  return Object.entries(labels).filter(([key])=>values?.[key]>0).map(([key,label])=>fa.format(values[key])+' '+label).join('، ');
 }
 function statusText(d){
  const summary=d.exit_summary||{};
  const reasons=counts(d.exit_pending_reasons,pendingLabels);
  let text=fa.format(d.total)+' کانفیگ یکتای مجاز در موجودی فعلی دیتاسنتر';
  if(d.input_coverage)text+='، '+fa.format(d.input_coverage.tested)+' نتیجهٔ فعلی آزمون هسته';
  text+='. ';
  text+='خروجی تونل در '+fa.format(summary.verified)+' ورودی تک‌شبکه‌ای، '+fa.format(summary.multi)+' چندشبکه‌ای و '+fa.format(summary.unknown)+' با شبکهٔ ناشناس ثبت شده است. ';
  text+=fa.format(summary.pending)+' ورودی هنوز انتساب معتبر به شبکهٔ خروجی ندارند.';
  if(reasons)text+=' '+reasons+'.';
  return text+' '+fa.format(d.pending)+' طبقه‌بندی مسیر ورودی در انتظار بررسی یا تازه‌سازی است.';
 }
 function renderGroups(id,groups){
  const grid = $(id);
  const visible = groups.filter(group => group.ready_count > 0);
  grid.parentElement.hidden = visible.length === 0;
  grid.innerHTML=visible.map(g=>{const c=g.coverage||{};const dc=id!=='#cdn-groups';const failed=dc?counts(g.route_failures,services):'';return `<article class="network-card"><h4 dir="auto">${esc(g.name)}</h4><p>${fa.format(g.ready_count)} خروجی قابل انتشار از ${fa.format(g.inventory_count)} ورودی فعلی</p>
${g.oldest_observed_at?`<p class="hint">زمان مشاهدهٔ خروجی‌های قابل انتشار · ${esc(dateTime(g.oldest_observed_at))}${g.newest_observed_at>g.oldest_observed_at?' تا '+esc(dateTime(g.newest_observed_at)):''}</p>`:''}
<p class="hint">آخرین آزمون عمومی · ${fa.format(c.tested||0)} آزمون هسته · ${fa.format(c.connection_passed||0)} اتصال موفق · ${fa.format(c.connection_failed_test||0)} اتصال ناموفق</p>
<p class="hint">وضعیت انتشار ورودی‌های فعلی · ${fa.format(g.ready_count)} آماده · ${fa.format(c.queued||0)} در صف · ${fa.format(c.running||0)} در حال آزمون · ${fa.format(g.route_pending||0)} در انتظار نتیجهٔ کامل سرویس‌ها · ${fa.format(g.route_insufficient||0)} ${dc?'با نتیجهٔ کامل و ناموفق سرویس یا انتقال':'آزمون سرویس‌ها ناکافی'} · ${fa.format(c.structural||0)} ایراد ساختار · ${fa.format(c.connection_failed||0)} رد اتصال عمومی · ${fa.format(c.policy_unavailable||0)} مقصد غیرعمومی · ${fa.format(c.dns_unresolved||0)} خطای DNS مقصد · ${fa.format(c.environment||0)} مانع محیط · ${fa.format(c.expired||0)} نیازمند بازآزمون</p>
${failed?`<p class="hint">تعداد رد در هر آزمون · ${failed}</p>`:''}
<p class="hint">${fa.format(g.historical_pending||0)} انتساب پیشین خارج از موجودی فعلی این گروه</p>${[['raw_url','همهٔ خام‌های سالم'],...(g.xray_ready?[['all_url',`همهٔ قالب‌های آزموده Xray (${fa.format(g.xray_ready)})`],['single_url','تکی چرخشی آزموده Xray']]:[]),...(g.native_ready?[['native_url',`همهٔ قالب‌های آزموده sing-box (${fa.format(g.native_ready)})`],['native_single_url','تکی چرخشی آزموده sing-box']]:[])].map(([key,label])=>`<div class="network-link"><a href="${esc(g[key])}" target="_blank" rel="noreferrer">${label}</a><button class="secondary" data-network-copy="${esc(g[key])}" aria-label="کپی لینک ${label} ${esc(g.name)}">کپی لینک</button></div>`).join('')}</article>`}).join('');
  return visible.length;
 }
 document.addEventListener('click',async e=>{const b=e.target.closest('[data-network-copy]');if(!b)return;try{await navigator.clipboard.writeText(b.dataset.networkCopy);toast('لینک کپی شد')}catch{toast('کپی خودکار در دسترس نیست؛ لینک را با نگه‌داشتن روی آن کپی کنید.')}});
 async function refresh(){try{
  const d=await api('/api/datacenter');
  const datacenterCount = renderGroups('#datacenter-groups', d.datacenters);
  const cdnCount = renderGroups('#cdn-groups', d.cdns);
  const ipv6Count = renderGroups('#ipv6-group', [d.ipv6, d.ipv6_exit]);
  $('#network-empty').hidden = datacenterCount + cdnCount + ipv6Count > 0;
  const ingress=d.ingress_coverage;
  $('#network-ingress').textContent=ingress?
    'ورودی لینک‌های فعال · '+fa.format(ingress.total)+' کانفیگ یکتا · '+fa.format(ingress.assessed)+' بررسی‌شده · '+fa.format(ingress.pending)+' در انتظار اولین بررسی · '+fa.format(ingress.excluded)+' خارج از دامنهٔ بررسی. '+fa.format(ingress.metadata_pending)+' مورد از بررسی‌شده‌ها در انتظار اطلاعات شبکه است.'+
    (Number.isInteger(ingress.recent_first_assessments)?' در پنج دقیقهٔ اخیر، بررسی اولیهٔ '+fa.format(ingress.recent_first_assessments)+' ورودی یکتا از موجودی فعلی و نگهداری‌شده ثبت شده است.':'')+
    (ingress.unsupported?' آدرس ورودی '+fa.format(ingress.unsupported)+' کانفیگ از قالب آن قابل استخراج نبود.':'')+
    ((ingress.retained_assessed||ingress.retained_pending)?' از ورودی‌هایی که دیگر در فهرست فعلی لینک‌ها نیستند، '+fa.format(ingress.retained_assessed||0)+' مورد بررسی‌شده و '+fa.format(ingress.retained_pending||0)+' مورد در انتظار اولین بررسی تا پایان زمان نگهداری ثبت شده است.':''):'';
  $('#network-status').textContent=statusText(d);const stale=Object.entries(d.feeds).filter(([,v])=>v.expires<=d.now).map(([k])=>k);$('#network-feeds').textContent=stale.length?'منبع تشخیص در انتظار تازه‌سازی: '+stale.join('، '):'فهرست‌های پیشوند شبکه به‌روز هستند.'}catch(e){$('#network-status').textContent=e.message+'؛ تلاش مجدد خودکار.';return false}}
 return {tasks:[refresh],render(){},filters(){return {}}};
}
