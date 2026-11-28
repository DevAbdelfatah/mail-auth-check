'use strict';
const D=/*DICT*/;const CFG=/*CFG*/;
/*LIB*/
const $=s=>document.querySelector(s);
const T=(k,...a)=>(D[k]||k).replace(/\{(\d+)\}/g,(m,i)=>a[i]??'');
const FT=(id,args)=>{const f=D.f[id];const fill=s=>s.replace(/\{(\d+)\}/g,(m,i)=>(args||[])[i]??'');return{t:fill(f.t),d:fill(f.d)}};
const r=document.documentElement;
try{localStorage.setItem('dev-lang',CFG.lang);r.dataset.theme=localStorage.getItem('dev-theme')||(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark')}catch(x){}
$('#yr').textContent=new Date().getFullYear();
$('#tb').onclick=()=>{const t=r.dataset.theme==='dark'?'light':'dark';r.dataset.theme=t;try{localStorage.setItem('dev-theme',t)}catch(x){}};
$('#lb').onclick=()=>{try{localStorage.setItem('dev-lang',CFG.lang==='ar'?'en':'ar')}catch(x){}location.href=CFG.other||'./'};
let tt;function toast(m){const t=$('#toast');t.textContent=m;t.classList.remove('hidden');clearTimeout(tt);tt=setTimeout(()=>t.classList.add('hidden'),2200)}
function el(tag,cls,txt){const e=document.createElement(tag);if(cls)e.className=cls;if(txt!=null)e.textContent=txt;return e}

/* DNS over HTTPS (Cloudflare JSON API, Google as fallback) */
async function doh(name,type){
  const urls=['https://cloudflare-dns.com/dns-query?name='+encodeURIComponent(name)+'&type='+type,'https://dns.google/resolve?name='+encodeURIComponent(name)+'&type='+type];
  let lastErr;
  for(const u of urls){
    try{const res=await fetch(u,{headers:{accept:'application/dns-json'}});if(!res.ok)throw Error('http '+res.status);const j=await res.json();
      if(j.Status===0||j.Status===3)return j.Answer||[];throw Error('dns status '+j.Status)}catch(e){lastErr=e}
  }
  throw lastErr;
}
const resolvers={
  txt:async n=>(await doh(n,'TXT')).filter(a=>a.type===16).map(a=>MailAuth.txtValue(a.data)),
  mx:async n=>(await doh(n,'MX')).filter(a=>a.type===15).map(a=>{const p=String(a.data).split(' ');return{priority:+p[0],exchange:(p[1]||'').replace(/\.$/,'')||'.'}})
};
let last=null;
function section(title,rec,issues,extra){
  const s=el('div','sec');const h=el('h3','',title);s.append(h);
  if(extra)s.append(el('p','hint',extra));
  if(rec!==undefined){s.append(el('div','rec',rec||T('none')))}
  for(const i of issues){const t=FT(i.id,i.args);const row=el('div','f '+i.level);row.append(el('span','dot'));const c=el('div');c.append(el('b','',t.t),el('span','',t.d));row.append(c);s.append(row)}
  return s;
}
function render(r){
  last=r;
  const c=r.score>=75?'var(--accent)':r.score>=40?'var(--amber)':'var(--red)';
  $('#gr').textContent=r.grade;$('#sc').textContent=r.score+' '+T('of');$('#dn').textContent=r.domain;
  $('#ring').style.setProperty('--s',r.score*3.6+'deg');$('#ring').style.setProperty('--c',c);
  const box=$('#secs');box.replaceChildren();
  box.append(section(T('secSpf'),r.spf.record,r.spf.issues,T('lookups')+': \u2066'+r.spf.lookups+' / 10\u2069'));
  box.append(section(T('secDmarc'),r.dmarc.record,r.dmarc.issues));
  if(r.dkim)box.append(section(T('secDkim')+' ('+r.dkim.selector+')',r.dkim.record,r.dkim.issues));
  box.append(section(T('secMx'),r.mx.hosts.map(h=>h.priority+' '+h.exchange).join('\n'),r.mx.issues));
  $('#res').classList.remove('hidden');$('#res').scrollIntoView({behavior:'smooth',block:'start'});
}
function reportText(r){
  const lines=['Mail Auth Check',r.domain+'  '+r.grade+' ('+r.score+'/100)',''];
  const add=(name,rec,issues)=>{lines.push('== '+name+' ==');if(rec)lines.push(rec);for(const i of issues){const t=FT(i.id,i.args);lines.push('- '+t.t+': '+t.d)}lines.push('')};
  add('SPF',r.spf.record,r.spf.issues);add('DMARC',r.dmarc.record,r.dmarc.issues);if(r.dkim)add('DKIM '+r.dkim.selector,r.dkim.record,r.dkim.issues);add('MX',r.mx.hosts.map(h=>h.priority+' '+h.exchange).join(', '),r.mx.issues);
  return lines.join('\n');
}
function showErr(m){const e=$('#err');e.textContent=m;e.classList.remove('hidden')}
$('#f').addEventListener('submit',async ev=>{
  ev.preventDefault();$('#err').classList.add('hidden');
  const b=$('#go');b.disabled=true;b.textContent=T('busy')+'...';
  try{render(await MailAuth.analyze($('#d').value,{selector:$('#s').value},resolvers))}
  catch(e){showErr(e.code==='invalid_domain'?T('e_invalid'):e.code==='invalid_selector'?T('e_sel'):T('e_net'))}
  finally{b.disabled=false;b.textContent=T('go')}
});
document.querySelectorAll('[data-d]').forEach(b=>b.onclick=()=>{$('#d').value=b.dataset.d;$('#d').focus()});
$('#cp').onclick=async()=>{if(!last)return;try{await navigator.clipboard.writeText(reportText(last));toast(T('copied'))}catch(x){toast(T('copyfail'))}};
$('#js').onclick=()=>{if(!last)return;const a=el('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(last,null,2)],{type:'application/json'}));a.download='mail-auth-'+last.domain+'.json';document.body.append(a);a.click();a.remove()};
$('#nw').onclick=()=>{$('#d').value='';$('#s').value='';$('#res').classList.add('hidden');scrollTo({top:0,behavior:'smooth'});$('#d').focus()};
