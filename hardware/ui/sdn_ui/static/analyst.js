'use strict';
// AI Analyst page: Walker's B1 analyst. Shows his saved runs (by hand or from this page) and runs it on request.
// The analyst only reads the controller and asks the LLM; it never changes the network.
const config=JSON.parse(document.getElementById('app-config').textContent);
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let walker=null,walkerRun='',job=null,lastText='',lastError='',busy=false,wasRunning=false;
const badge=(text,color='')=>`<span class="badge ${color}">${esc(text)}</span>`;
const title=s=>String(s).replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
const clock=t=>t?new Date(t*1000).toLocaleTimeString():'';
const sevColor=v=>({critical:'red',high:'red',warning:'amber',medium:'amber',low:'blue',info:'blue',normal:'green',healthy:'green',ok:'green',good:'green'})[String(v).toLowerCase()]||'';
const runLabel=n=>{const m=/^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})-?(.*)$/.exec(n);return m?`${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]}${m[7]?' · '+m[7]:''}`:n;};
async function api(path,values){
 const options=values?{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':config.csrf},body:new URLSearchParams(values)}:{};
 const r=await fetch(path,options);if(r.status===401){location.href='/login';throw Error('Sign in to continue');}
 const result=await r.json();if(!r.ok)throw Error(result.error||'Request failed');return result;
}
const userBusy=()=>{const el=document.activeElement;return !!el&&!!el.closest&&!!el.closest('#page')&&el.tagName==='SELECT';};
async function load(force=false){
 try{
  const [w,j]=await Promise.all([api('/api/ai/walker'+(walkerRun?'?run='+encodeURIComponent(walkerRun):'')).catch(e=>({available:false,message:e.message})),api('/api/ai/walker/run')]);
  // When a page-started run ends, jump to the newest report.
  if(wasRunning&&j.state!=='running'){walkerRun='';wasRunning=false;return load(true);}
  wasRunning=j.state==='running';
  const text=JSON.stringify([w,j]);$('connection-status').textContent=j.state==='running'?'Analysis running':'Analyst ready';
  if(!force&&text===lastText)return;walker=w;job=j;lastText=text;if(!force&&userBusy())return;draw();
 }catch(e){lastError=e.message;draw();}
}
async function run(){
 if(busy)return;busy=true;lastError='';
 try{job=await api('/api/ai/walker/run',{start:'1'});wasRunning=true;draw();}catch(e){lastError=e.message;draw();}finally{busy=false;}
}
function runPanel(){
 const j=job||{},running=j.state==='running',last=j.last;
 const lastText=last?`Last run from this page: ${last.run?esc(runLabel(last.run)):'no run folder'} · ${last.report&&!last.error&&last.exit_code===0?'finished':'did not produce a report'}${last.error?' · '+esc(last.error):''} · ended ${esc(clock(last.finished))}`:'No run started from this page yet.';
 return `<section class="panel section-gap"><div class="panel-header"><h2>Run the analyst</h2>${badge(running?'RUNNING':'READY',running?'amber':'green')}</div><div class="panel-body">
 <p>Collects the live network from the controller (switches, flow tables, port rates, links, DHCP leases), sends it to the LLM, checks the answer in code and saves the report. It only reads the network; nothing is changed.</p>
 <div class="ai-action"><button class="button primary" id="run-analysis" ${running||busy?'disabled':''}>${running?'Running… '+esc(j.seconds||0)+' s':'Run analysis'}</button>
 <span class="ai-time">${running?'Started by '+esc(j.by||'')+' · usually 1–2 minutes (limit '+esc(j.timeout)+' s)':'Makes one bounded LLM request (up to 4 if an answer is rejected).'}</span></div>
 <p class="ai-note">${lastText}</p></div></section>`;
}
function walkerPanel(){
 const w=walker||{},a=w.anomalies||[];
 const pick=(w.runs||[]).length?`<div class="form-field"><label for="walker-run">Saved run</label><select id="walker-run"><option value="" ${walkerRun?'':'selected'}>Newest${w.runs?' ('+esc(runLabel(w.runs[0]))+')':''}</option>${w.runs.map(n=>`<option value="${esc(n)}" ${n===walkerRun?'selected':''}>${esc(runLabel(n))}</option>`).join('')}</select><small>${esc(w.run_count||0)} saved runs (by hand, and "ui" runs started from this page).</small></div>`:'';
 const body=!w.available?`<p class="ai-note">${esc(w.message||'Loading…')}</p>`:`<p class="ai-note">Run ${esc(runLabel(w.run))} · collected ${esc(w.collected_at)} · model ${esc(w.model)} · ${a.length} ${a.length===1?'anomaly':'anomalies'} · read only, nothing executed</p>
 <p>${esc(w.summary)}</p>
 <div class="ai-cards">${a.map((x,i)=>`<article class="panel ai-card"><div class="ai-card-top"><h3>${esc(title(x.type||'anomaly'))}</h3>${badge(String(x.severity||'?').toUpperCase(),sevColor(x.severity))}</div>
 <p><strong>${esc(x.device)}</strong></p><p>${esc(x.description)}</p>
 ${x.evidence.length?`<details class="ai-json" data-key="walker-${esc(w.run)}-${i}"><summary>Evidence (${x.evidence.length})</summary><ul>${x.evidence.map(e=>`<li>${esc(e)}</li>`).join('')}</ul></details>`:''}
 ${x.recommended_action?`<p class="ai-note">Recommended (not executed): ${esc(x.recommended_action)}</p>`:''}</article>`).join('')||'<div class="panel ai-empty">No anomalies in this run.</div>'}</div>
 <p class="ai-note">File: ${esc(w.file)}</p>`;
 return `<section class="panel section-gap"><div class="panel-header"><h2>Network analysis · Walker's B1 analyst</h2>${w.available?badge(String(w.health||'?').toUpperCase(),sevColor(w.health)):badge('NO REPORT')}</div><div class="panel-body">${pick}${body}</div></section>`;
}
function draw(){
 const page=$('page'),open=[...page.querySelectorAll('details[data-key][open]')].map(d=>d.dataset.key);
 page.innerHTML=`<div class="page-heading"><div><h1>AI Analyst</h1><p>Walker's B1 analyst: live network state, analysed by the LLM, checked in code.</p></div>${badge('READ ONLY','green')}</div>
 ${lastError?`<div class="inline-error" role="alert">${esc(lastError)}</div>`:''}
 ${runPanel()}${walkerPanel()}`;
 open.forEach(k=>{const d=page.querySelector(`details[data-key="${CSS.escape(k)}"]`);if(d)d.open=true;});
 if($('run-analysis'))$('run-analysis').addEventListener('click',run);
 if($('walker-run'))$('walker-run').addEventListener('change',()=>{walkerRun=$('walker-run').value;$('walker-run').blur();load(true);});
}
$('username').textContent=config.username;$('breadcrumb').textContent='AI Analyst';$('workspace-tag').textContent=config.workspace==='hub'?'SDN Lab · AI operations':'AI operations';$('footer-workspace').textContent="Walker's B1 analyst";
$('primary-nav').innerHTML=config.workspace==='hub'?'<p class="nav-label">NETWORK</p><a class="nav-link" href="/#/trace">Trace explorer</a><a class="nav-link" href="/#/topology">Live topology</a><a class="nav-link" href="/#/inventory">NSOT inventory</a><p class="nav-label">SERVICES</p><a class="nav-link" href="/#/dhcp">DHCP</a><a class="nav-link" href="/#/dns">DNS filter</a><p class="nav-label">MONITORING</p><a class="nav-link" href="/#/events">Port events</a><a class="nav-link" href="/monitoring/">Dashboards</a><p class="nav-label">AI &amp; DEVOPS</p><a class="nav-link" href="/ai">AI actions</a><a class="nav-link active" href="/analyst">AI Analyst</a><a class="nav-link" href="/autopilot">Autopilot</a><a class="nav-link" href="/#/pipeline">DevOps pipeline</a><a class="nav-link" href="/#/ask">Ask for a change</a><a class="nav-link" href="/#/changes">Change history</a><a class="nav-link" href="/#/logs">Logs</a>':'<p class="nav-label">NETWORK</p><a class="nav-link" href="/">Trace explorer</a><a class="nav-link" href="/#/inventory">NSOT inventory</a><p class="nav-label">AI OPERATIONS</p><a class="nav-link" href="/ai">AI actions</a><a class="nav-link active" href="/analyst">AI Analyst</a><a class="nav-link" href="https://sdn.dhcp.win/monitoring/">Monitoring</a>';
$('workspace-links').innerHTML=Object.entries(config.workspaces).map(([k,v])=>`<a class="nav-link " href="https://${esc(v.host)}">${esc(v.name)}</a>`).join('');if(config.workspace==='hub')document.querySelector('.team-nav').hidden=true;
$('logout').addEventListener('click',async()=>{await fetch('/logout',{method:'POST',headers:{'X-CSRF-Token':config.csrf}});location.href='/login';});$('refresh').addEventListener('click',()=>load(true));
$('menu-button').addEventListener('click',()=>$('sidebar').classList.toggle('open'));
load(true);setInterval(()=>{if(!busy)load();},3000);
