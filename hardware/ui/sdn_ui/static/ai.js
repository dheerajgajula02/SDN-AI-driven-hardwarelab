'use strict';
const config=JSON.parse(document.getElementById('app-config').textContent);
const $=id=>document.getElementById(id);
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let data=null,busy=false,lastError='',dirty=false,scenario='admin_disabled_data_port',lastText='',stale=false,walker=null,walkerRun='';
const badge=(text,color='')=>`<span class="badge ${color}">${esc(text)}</span>`;
const time=t=>new Date(t*1000).toLocaleTimeString();
const title=s=>s.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
async function api(path,values){
 const options=values?{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded','X-CSRF-Token':config.csrf},body:new URLSearchParams(values)}:{};
 const r=await fetch(path,options);if(r.status===401){location.href='/login';throw Error('Sign in to continue');}
 const result=await r.json();if(!r.ok)throw Error(result.error||'Request failed');return result;
}
async function act(path,values){if(busy)return;busy=true;lastError='';try{await api(path,values);dirty=false;await load(true);}catch(e){lastError=e.message;dirty=false;render();}finally{busy=false;}}
// A timer must not redraw under the user: an open dropdown stays open, and unchanged data is not redrawn at all.
const userBusy=()=>{const el=document.activeElement;return !!el&&!!el.closest&&!!el.closest('#page')&&el.tagName==='SELECT';};
async function load(force=false){try{const next=await api('/api/ai/status'),w=null,text=JSON.stringify(next);$('connection-status').textContent='Simulation ready';
 if(!force&&text===lastText&&!stale)return;data=next;walker=w;lastText=text;if(!force&&userBusy()){stale=true;return;}stale=false;render();}catch(e){lastError=e.message;render();}}
// Open JSON boxes and their scroll positions (and the history list's) are kept through every redraw.
function render(){const page=$('page'),open=[...page.querySelectorAll('details[data-key][open]')].map(d=>d.dataset.key),scroll=[...page.querySelectorAll('[data-scroll]')].map(el=>[el.dataset.scroll,el.scrollTop]);
 draw();
 open.forEach(k=>{const d=page.querySelector(`details[data-key="${CSS.escape(k)}"]`);if(d)d.open=true;});scroll.forEach(([k,top])=>{const el=page.querySelector(`[data-scroll="${CSS.escape(k)}"]`);if(el)el.scrollTop=top;});}
function draw(){
 if(!data){$('page').innerHTML=`<p>${esc(lastError||'Loading AI workflow…')}</p>`;return;}
 const s=data.settings,active=data.jobs.some(j=>['selecting','simulating','approved','ready_auto'].includes(j.status));
 $('page').innerHTML=`<div class="page-heading"><div><h1>AI actions</h1><p>Choose how recommendations are selected and approved.</p></div>${badge('SIMULATION ONLY','amber')}</div>
 <div class="ai-banner"><div><strong>Device execution is disabled</strong><p>Test model selection, approvals and MCP calls using saved scenarios. No ports, flows or device configuration can change.</p></div>${badge('0 device actions','green')}</div>
 ${lastError?`<div class="inline-error" role="alert">${esc(lastError)}</div>`:''}
 <section class="panel section-gap"><div class="panel-header"><h2>Response mode</h2>${badge(s.mode==='hitl'?'HUMAN IN THE LOOP':'AUTO',s.mode==='hitl'?'blue':'amber')}</div><div class="panel-body"><form id="mode-form" class="ai-controls">
 <div><label class="ai-mode"><input type="checkbox" id="hitl" ${s.mode==='hitl'?'checked':''}> Human in the loop</label><p class="ai-note">On: wait for your approval. Off: automatically simulate the selected action.</p></div>
 <div class="form-field"><label for="auto-selector">AUTO action selector</label><select id="auto-selector" ${s.mode==='hitl'?'disabled':''}><option value="jev" ${s.mode==='hitl'||s.auto_selector==='jev'?'selected':''}>Jev</option><option value="mcp" ${s.mode==='auto'&&s.auto_selector==='mcp'?'selected':''}>MCP · DeepSeek / Muse fallback</option></select><small id="selector-note">${s.mode==='hitl'?'HITL is fixed to Jev; MCP is unavailable.':'AUTO can use Jev or the local MCP simulation tools.'}</small></div>
 <button class="button primary" type="submit" id="save-mode">Save mode</button></form><p class="ai-note">Current selector: <strong id="effective-selector">${s.effective_selector==='jev'?'Jev':'MCP · DeepSeek / Muse fallback'}</strong>. Changing mode cancels old pending proposals. B2 intents always require confirmation.</p></div></section>
 <section class="panel section-gap"><div class="panel-header"><h2>Test a saved scenario</h2>${badge(active?'SELECTING / SIMULATING':'READY',active?'amber':'green')}</div><div class="panel-body"><form id="scenario-form" class="ai-scenario"><div class="form-field"><label for="scenario">Scenario</label><select id="scenario">${data.scenarios.map(v=>`<option value="${esc(v.id)}" ${v.id===scenario?'selected':''}>${esc(v.name)}</option>`).join('')}</select><small>Historical copied test evidence; this is not a current hardware fault.</small></div><button class="button primary" id="select-action" ${active?'disabled':''}>${active?'Working…':'Select action'}</button></form><p class="ai-note">This button makes a bounded model request. An approval never starts another inference call.</p></div></section>
 <div class="ai-grid section-gap"><section><div class="panel-header"><h2>Proposals & results</h2></div><div class="ai-cards">${data.jobs.length?data.jobs.map(card).join(''):'<div class="panel ai-empty">No proposals yet. Select a saved scenario to test the workflow.</div>'}</div></section><section class="panel"><div class="panel-header"><h2>Action history</h2></div><div class="ai-history" data-scroll="history">${data.events.map(e=>`<div class="ai-history-item"><strong>${esc(title(e.event))}</strong><p class="ai-note">${esc(e.actor)} · ${time(e.at)}</p></div>`).join('')||'<div class="ai-empty">History will appear here.</div>'}</div></section></div>`;
 $('hitl').addEventListener('change',()=>{const hitl=$('hitl').checked;dirty=true;$('auto-selector').disabled=hitl;$('auto-selector').value=hitl?'jev':s.auto_selector;$('selector-note').textContent=hitl?'HITL is fixed to Jev; MCP is unavailable.':'AUTO can use Jev or MCP.';});
 $('mode-form').addEventListener('submit',e=>{e.preventDefault();act('/api/ai/settings',{mode:$('hitl').checked?'hitl':'auto',auto_selector:$('hitl').checked?s.auto_selector:$('auto-selector').value,revision:s.revision});});
 $('auto-selector').addEventListener('change',()=>{dirty=true;});
 $('scenario').addEventListener('change',()=>{scenario=$('scenario').value;});
 $('scenario-form').addEventListener('submit',e=>{e.preventDefault();act('/api/ai/select',{case:$('scenario').value});});
 document.querySelectorAll('[data-decision]').forEach(button=>button.addEventListener('click',()=>act('/api/ai/decision',{id:button.dataset.id,plan_sha256:button.dataset.hash,decision:button.dataset.decision})));
}
// Walker's B1 analyst moved to its own page: /analyst (static/analyst.js).
function card(j){
 const pending=j.status==='pending_approval',done=j.status==='simulated',plan=j.plan;
 return `<article class="panel ai-card" data-job="${j.id}"><div class="ai-card-top"><h3>${esc(data.scenarios.find(v=>v.id===j.case)?.name||j.case)}</h3>${badge(title(j.status),pending?'amber':done?'green':'')}</div>
 <p>${esc(j.mode==='hitl'?'HITL':'AUTO')} · ${esc(j.selector==='jev'?'Jev':'MCP')} ${j.model?`· ${esc(j.model.name)}`:''}</p><span class="ai-time">${time(j.created)} · Historical scenario · Simulation only</span>
 ${plan?`<p><strong>${esc(title(plan.action_type))}</strong> · ${esc(plan.target.device||'Evidence review')}${plan.target.interface?' / '+esc(plan.target.interface):''}</p><p class="ai-note">${j.model.confidence!==null?'Reported confidence: '+esc(j.model.confidence)+' · ':''}Capture: ${esc(j.source?.captured_at||'saved snapshot')}</p><details class="ai-json" data-key="${esc(j.id)}"><summary>View action JSON</summary><pre class="ai-code" data-scroll="code-${esc(j.id)}">${esc(JSON.stringify(plan,null,2))}</pre></details>`:''}
 ${j.error?`<p class="ai-error">${esc(j.error)}</p>`:''}
 ${pending?`<div class="ai-action"><button class="button primary" data-decision="approve" data-id="${j.id}" data-hash="${j.plan_sha256}">Yes, simulate action</button><button class="button" data-decision="reject" data-id="${j.id}" data-hash="${j.plan_sha256}">Reject</button><span class="ai-time">Expires ${time(j.expires)}</span></div>`:''}
 ${done?`<p>${esc(j.receipt.result)}</p><p class="ai-note">Transport: ${esc(j.receipt.transport)} · Device action executed: <strong>false</strong></p>`:''}</article>`;
}
$('username').textContent=config.username;$('breadcrumb').textContent='AI actions';$('workspace-tag').textContent=config.workspace==='hub'?'SDN Lab · AI operations':'AI operations';$('footer-workspace').textContent='AI approval workflow';
$('primary-nav').innerHTML=config.workspace==='hub'?'<p class="nav-label">NETWORK</p><a class="nav-link" href="/#/trace">Trace explorer</a><a class="nav-link" href="/#/topology">Live topology</a><a class="nav-link" href="/#/inventory">NSOT inventory</a><p class="nav-label">SERVICES</p><a class="nav-link" href="/#/dhcp">DHCP</a><a class="nav-link" href="/#/dns">DNS filter</a><p class="nav-label">MONITORING</p><a class="nav-link" href="/#/events">Port events</a><a class="nav-link" href="/monitoring/">Dashboards</a><p class="nav-label">AI &amp; DEVOPS</p><a class="nav-link active" href="/ai">AI actions</a><a class="nav-link" href="/analyst">AI Analyst</a><a class="nav-link" href="/autopilot">Autopilot</a><a class="nav-link" href="/#/pipeline">DevOps pipeline</a><a class="nav-link" href="/#/ask">Ask for a change</a><a class="nav-link" href="/#/changes">Change history</a><a class="nav-link" href="/#/logs">Logs</a>':'<p class="nav-label">NETWORK</p><a class="nav-link" href="/">Trace explorer</a><a class="nav-link" href="/#/inventory">NSOT inventory</a><p class="nav-label">AI OPERATIONS</p><a class="nav-link active" href="/ai">AI actions</a><a class="nav-link" href="/analyst">AI Analyst</a><a class="nav-link" href="https://sdn.dhcp.win/monitoring/">Monitoring</a>';
$('workspace-links').innerHTML=Object.entries(config.workspaces).map(([k,v])=>`<a class="nav-link " href="https://${esc(v.host)}">${esc(v.name)}</a>`).join('');if(config.workspace==='hub')document.querySelector('.team-nav').hidden=true;
$('logout').addEventListener('click',async()=>{await fetch('/logout',{method:'POST',headers:{'X-CSRF-Token':config.csrf}});location.href='/login';});$('refresh').addEventListener('click',()=>load(true));
$('menu-button').addEventListener('click',()=>$('sidebar').classList.toggle('open'));
load();setInterval(()=>{if(!busy&&!dirty)load();},2500);
