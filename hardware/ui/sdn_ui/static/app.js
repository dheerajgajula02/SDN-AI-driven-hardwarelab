'use strict';
const config = JSON.parse(document.getElementById('app-config').textContent);
const features = config.features || [];
const has = (feature) => features.includes(feature);
const isTrace = has('trace');
const combined = config.workspace === 'hub';
const initialParams = new URLSearchParams(location.search);
const state = {inventory:null,topology:null,status:null,result:null,error:null,source:initialParams.get('src')||'ovs1',destination:initialParams.get('dst')||'1.1.1.1',search:'',packet:initialParams.has('in_port')?{in_port:initialParams.get('in_port')}:{},packetOpen:initialParams.has('in_port'),busy:false,loading:false,live:true,inspector:null,zoom:1};
state.dns=null;state.dnsError=null;state.pipeline=null;state.pipelineError=null;state.changes=null;state.changesError=null;
const $ = (id) => document.getElementById(id);
const escapeHTML = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icons = {
  grid:'M3 3h7v7H3zm11 0h7v7h-7zM3 14h7v7H3zm11 0h7v7h-7z',
  path:'M6 5a2 2 0 1 0 0 .01M18 19a2 2 0 1 0 0 .01M6 7v7a3 3 0 0 0 3 3h6M18 17V8a3 3 0 0 0-3-3h-5',
  network:'M8 4h8v6H8zM3 17h6v4H3zm12 0h6v4h-6zM12 10v4M6 17v-3h12v3',
  server:'M3 4h18v6H3zm0 10h18v6H3zM6 7h1m3 0h1m-5 10h1m3 0h1',
  events:'M3 12h4l3-7 4 14 3-7h4',
  shield:'M12 3l8 3v6c0 4-5 8-8 9-3-1-8-5-8-9V6zM8 12l3 3 5-6',
  download:'M12 3v12m-4-4 4 4 4-4M4 16v5h16v-5',
  info:'M12 8h.01M11 11h1v6m0-14a9 9 0 1 0 .01 0',
  copy:'M8 8h12v13H8zM16 8V3H3v13h5',
  arrow:'M4 12h16m-6-6 6 6-6 6',
  plus:'M12 4v16M4 12h16',
  globe:'M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18m0 0a9 9 0 1 0 .01 0',
  flow:'M4 5h6v5H4zm10 9h6v5h-6zM7 10v3a3 3 0 0 0 3 3h4',
  chart:'M4 20V11m6 9V5m6 15v-7m4 7H3',
  history:'M3 12a9 9 0 1 0 3-6.7M3 4v4h4M12 7v5l3 2',
};
const icon = (name) => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[name] || icons.server}"></path></svg>`;
const names = {ovs1:'OVS 1',ovs2:'OVS 2',arista1:'Arista 1',arista2:'Arista 2',hp1:'HP 1',internet_router:'Gateway',host1:'Host 1',host2:'Host 2',wan:'WAN boundary'};
const label = (name) => names[name] || name;
const formatTime = (timestamp) => timestamp ? new Date(timestamp*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'}) : 'Not collected';
const badge = (text,color='') => `<span class="badge ${color}">${escapeHTML(text)}</span>`;
const view = () => (location.hash.replace(/^#\/?/,'') || (isTrace ? 'trace':'overview')).split('?')[0];

function initShell(){
  document.title = combined ? 'SDN Lab' : `${isTrace ? 'SDN Trace':config.info.name} · SDN Lab`;
  $('workspace-tag').innerHTML = `<span class="workspace-initial">${config.info.name.slice(0,1)}</span>${escapeHTML(config.info.name)} ${badge(isTrace?'Trace':'Workspace')}`;
  $('username').textContent = config.username;
  $('breadcrumb').textContent = config.info.name;
  $('footer-workspace').textContent = config.info.app;
  $('primary-nav').innerHTML = isTrace ? `<p class="nav-label">NETWORK</p>${nav('trace','path','Trace explorer')}${nav('topology','network','Live topology')}${nav('inventory','server','NSOT inventory')}<p class="nav-label">MONITORING</p>${nav('events','events','Port events')}${nav('dns','shield','DNS policy')}` : `<p class="nav-label">WORKSPACE</p>${nav('overview','grid','Overview')}`;
  if(isTrace)$('primary-nav').insertAdjacentHTML('beforeend',`<p class="nav-label">AI OPERATIONS</p><a class="nav-link" href="/ai">${icon('shield')}AI actions</a><a class="nav-link" href="/analyst">${icon('chart')}AI Analyst</a><a class="nav-link" href="/autopilot">${icon('flow')}Autopilot</a>`);
  if(combined){$('primary-nav').innerHTML=combinedNav();$('workspace-tag').innerHTML=`<span class="workspace-initial">S</span>SDN Lab ${badge('Team')}`;document.querySelector('.team-nav').hidden=true;}
  $('workspace-links').innerHTML = Object.entries(config.workspaces).map(([key,w]) => `<a class="nav-link ${key===config.workspace?'active':''}" href="${workspaceURL(w)}"><span class="workspace-initial">${w.name.slice(0,1)}</span>${escapeHTML(w.name)}</a>`).join('');
  $('logout').addEventListener('click',async()=>{await fetch('/logout',{method:'POST',headers:{'X-CSRF-Token':config.csrf}});location.href='/login';});
  $('refresh').addEventListener('click',()=>load(true));
  const closeMenu=()=>{$('sidebar').classList.remove('open');$('menu-button').setAttribute('aria-expanded','false');};
  $('menu-button').addEventListener('click',()=>{const open=$('sidebar').classList.toggle('open');$('menu-button').setAttribute('aria-expanded',String(open));});
  const closeButton=document.createElement('button');closeButton.type='button';closeButton.className='icon-button mobile-nav-close';closeButton.setAttribute('aria-label','Close navigation');closeButton.textContent='✕';closeButton.addEventListener('click',closeMenu);$('sidebar').appendChild(closeButton);
  $('primary-nav').addEventListener('click',event=>{if(event.target.closest('a'))closeMenu();});
  document.addEventListener('keydown',event=>{if(event.key==='Escape')closeMenu();});
  document.addEventListener('click',event=>{if($('sidebar').classList.contains('open')&&!$('sidebar').contains(event.target)&&!$('menu-button').contains(event.target))closeMenu();});
  window.addEventListener('hashchange',()=>{state.inspector=null;state.zoom=1;render();if(view()==='dns')loadDns();if(view()==='pipeline')loadPipeline();if(onChanges())loadChanges(true,true);window.scrollTo(0,0);$('sidebar').classList.remove('open');$('menu-button').setAttribute('aria-expanded','false');});
  document.addEventListener('click',event=>{const button=event.target.closest('[data-action]');if(!button)return;const action=button.dataset.action;
    if(action==='trace')runTrace();
    if(action==='download')downloadResult();
    if(action==='copy')copyRequest();
    if(action==='retry')load(true);
    if(action==='close-inspector'){state.inspector=null;renderGraph();}
    if(action==='zoom-in'||action==='zoom-out'||action==='zoom-reset'){state.zoom=action==='zoom-reset'?1:Math.min(2.2,Math.max(.75,state.zoom+(action==='zoom-in'?.2:-.2)));applyZoom();}
  });
}
function nav(key,name,text){return `<a class="nav-link" data-view="${key}" href="#/${key}">${icon(name)}${text}</a>`;}
function workspaceURL(workspace){return config.development ? `http://127.0.0.1:${workspace.port}` : `https://${workspace.host}`;}
async function api(path,exactCookies=false){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),9000);try{const response=await fetch(path,{headers:{Accept:'application/json'},signal:controller.signal});if(response.status===401){location.href='/login';throw new Error('Sign in to continue');}const data=exactCookies?JSON.parse((await response.text()).replace(/"cookie":\s*(\d{16,})/g,'"cookie":"$1"')):await response.json();if(!response.ok)throw new Error(data.error||'The request could not be completed');return data;}catch(error){if(error.name==='AbortError')throw new Error('Live data timed out. Try refreshing shortly.');throw error;}finally{clearTimeout(timer);}}
function graphFingerprint(topology){return JSON.stringify((topology?.links||[]).map(e=>[e.a,e.b,e.health]));}
async function load(manual=false){
  if(!isTrace){render();$('connection-status').innerHTML='<span class="status-dot"></span> Workspace ready';return;}
  if(view()==='pipeline'&&has('pipeline'))loadPipeline();
  if(onChanges())loadChanges(true,manual===true);
  if(state.loading)return;state.loading=true;$('refresh').disabled=true;
  const previous=graphFingerprint(state.topology);
  try{
    if(!state.inventory){state.inventory=await api('/api/inventory');render();}
    const results=await Promise.all([api('/api/topology'),api('/api/status')]);state.topology=results[0];state.status=results[1];state.error=null;
    const connected=Object.values(state.topology.snapshot.switches).filter(s=>s.connected).length;
    if(view()!=='dhcp')$('connection-status').innerHTML=`<span class="status-dot ${connected<5?'bad':''}"></span> ${connected}/5 switches connected`;
    if(view()==='dns')await loadDns(false);
    if(!onChanges()&&(manual===true||!userBusy()))render();
    if(state.result&&previous!==graphFingerprint(state.topology))await runTrace(true);
    else if(manual&&state.result)await runTrace(true);
  }catch(error){state.error=error.message;$('connection-status').innerHTML='<span class="status-dot bad"></span> Live data unavailable';render();}
  finally{state.loading=false;$('refresh').disabled=false;}
}
function heading(title,description,actions=''){return `<div class="page-heading"><div><h1>${title}</h1><p>${description}</p></div>${actions?`<div class="heading-actions">${actions}</div>`:''}</div>`;}
function metrics(){
  const switches=Object.values(state.topology?.snapshot.switches||{}),up=switches.filter(s=>s.connected).length;
  const links=state.topology?.links||[],healthy=links.filter(e=>e.health==='up').length;
  const gateway=state.topology?.snapshot.router||{};
  const routeUp=gateway.interfaces?.['GigabitEthernet0/1']?.up;
  return `<div class="metrics"><div class="metric"><div class="metric-label">${icon('server')} Connected switches</div><div class="metric-value">${up}<small>/ ${switches.length||5}</small></div><div class="metric-caption">OpenFlow datapaths</div></div><div class="metric"><div class="metric-label">${icon('network')} Available links</div><div class="metric-value">${healthy}<small>/ ${links.length||6}</small></div><div class="metric-caption">Both endpoints report Up</div></div><div class="metric"><div class="metric-label">${icon('globe')} Router WAN</div><div class="metric-value ${routeUp?'good':''}">${routeUp?'Up':!state.topology||gateway.error?'Unknown':'Down'}</div><div class="metric-caption">Interface status · not an Internet test</div></div><div class="metric"><div class="metric-label">${icon('shield')} Operation mode</div><div class="metric-value">Read only</div><div class="metric-caption">No forwarding rules changed</div></div></div>`;
}
// Open <details> (by id) and scrolled boxes ([data-scroll]) stay as they were when the page is redrawn.
function snapshotPage(){const page=$('page');return{open:[...page.querySelectorAll('details[id][open]')].map(d=>d.id),scroll:[...page.querySelectorAll('[data-scroll]')].map(el=>[el.dataset.scroll,el.scrollTop,el.scrollLeft])};}
function restorePage(keep){keep.open.forEach(id=>{const d=document.getElementById(id);if(d)d.open=true;});keep.scroll.forEach(([key,top,left])=>{const el=document.querySelector(`#page [data-scroll="${CSS.escape(key)}"]`);if(el){el.scrollTop=top;el.scrollLeft=left;}});}
function render(){const keep=snapshotPage();renderView();restorePage(keep);}
function renderView(){
  const focused=document.activeElement?.id;
  const selection=document.activeElement?.tagName==='INPUT'&&typeof document.activeElement.selectionStart==='number'?[document.activeElement.selectionStart,document.activeElement.selectionEnd]:null;
  document.querySelectorAll('[data-view]').forEach(a=>a.classList.toggle('active',a.dataset.view===view()));
  if(!isTrace){renderPlaceholder();return;}
  if(view()==='dhcp'&&has('dhcp')&&window.dhcpRender){window.dhcpRender();return;}
  if(view()==='pipeline'&&has('pipeline')){$('page').innerHTML=pipelinePage();return;}
  if(onChanges()){const keep=snapshotPage();const typing=document.activeElement?.id==='ask-input'?[document.activeElement.selectionStart,document.activeElement.selectionEnd]:null;$('page').innerHTML=changesPage();restorePage(keep);
    document.querySelectorAll('[data-rule]').forEach(box=>box.addEventListener('change',event=>setRule(box.dataset.rule,event.target.checked)));
    $('ask-input')?.addEventListener('input',event=>state.askText=event.target.value);
    $('ask-input')?.addEventListener('keydown',event=>{if(event.key==='Enter'&&(event.ctrlKey||event.metaKey))$('ask-form').requestSubmit();});
    $('ask-form')?.addEventListener('submit',submitChange);
    $('approve-apply')?.addEventListener('click',event=>decide('apply',event.currentTarget.dataset.id));
    $('approve-discard')?.addEventListener('click',event=>decide('discard',event.currentTarget.dataset.id));
    document.querySelectorAll('#page [data-log-filter]').forEach(b=>b.addEventListener('click',()=>{state.logFilter=b.dataset.logFilter;render();}));
    document.querySelectorAll('#page [data-fp]').forEach(b=>b.addEventListener('click',()=>{state.fpEditing=b.dataset.fp;state.fpNote='';render();$('fp-note')?.focus();}));
    document.querySelectorAll('#page [data-unfp]').forEach(b=>b.addEventListener('click',()=>markFalsePositive(b.dataset.unfp,false)));
    $('fp-note')?.addEventListener('input',event=>state.fpNote=event.target.value);
    $('fp-cancel')?.addEventListener('click',()=>{state.fpEditing=null;state.fpNote='';render();});
    $('fp-save')?.addEventListener('click',event=>markFalsePositive(event.currentTarget.dataset.id,true,state.fpNote||''));
    document.querySelectorAll('#page [data-example]').forEach(b=>b.addEventListener('click',()=>{state.askText=b.dataset.example;const box=$('ask-input');if(box){box.value=b.dataset.example;box.focus();}else location.hash='#/ask';}));
    if(typing&&$('ask-input')&&!$('ask-input').disabled){$('ask-input').focus();$('ask-input').setSelectionRange(typing[0],typing[1]);}
    return;}
  const error=state.error?`<div class="inline-error" role="alert">${escapeHTML(state.error)} <button class="text-button" data-action="retry">Try again</button></div>`:'';
  if(!state.inventory){$('page').innerHTML=error||'<div class="loading-state">Reading the physical inventory and live link state…</div>';return;}
  const selected=view();
  if(selected==='inventory')$('page').innerHTML=error+inventoryPage();
  else if(selected==='events')$('page').innerHTML=error+eventsPage();
  else if(selected==='dns')$('page').innerHTML=error+dnsPage();
  else if(selected==='topology')$('page').innerHTML=error+heading('Live topology','The physical data network, with status from both ends of every link.')+metrics()+graphPanel()+deviceTable();
  else $('page').innerHTML=error+tracePage();
  if(selected==='trace'||selected==='topology'||!['inventory','events'].includes(selected))renderGraph();
  $('source')?.addEventListener('change',event=>{state.source=event.target.value;delete state.packet.in_port;render();});
  $('destination')?.addEventListener('input',event=>state.destination=event.target.value);
  $('trace-form')?.addEventListener('submit',event=>{event.preventDefault();runTrace();});
  $('packet-details')?.addEventListener('toggle',event=>state.packetOpen=event.target.open);
  document.querySelectorAll('[data-packet-field]').forEach(input=>input.addEventListener('input',()=>{const key=input.dataset.packetField;if(input.value.trim())state.packet[key]=input.value.trim();else delete state.packet[key];}));
  $('live-refresh')?.addEventListener('change',event=>state.live=event.target.checked);
  if($('inventory-search')){$('inventory-search').value=state.search;document.querySelectorAll('[data-search]').forEach(row=>row.hidden=!row.dataset.search.includes(state.search.toLowerCase()));}
  $('inventory-search')?.addEventListener('input',event=>{state.search=event.target.value;document.querySelectorAll('[data-search]').forEach(row=>row.hidden=!row.dataset.search.includes(state.search.toLowerCase()));});
  if(state.busy)$('run-trace')?.setAttribute('disabled','');
  if((['source','destination','inventory-search'].includes(focused)||focused?.startsWith('packet-'))&&$(focused)){$(focused).focus({preventScroll:true});if(selection)$(focused).setSelectionRange(...selection);}
}
function tracePage(){
  const actions=`<a class="button" href="/?src=host1&amp;dst=8.8.8.8&amp;trace=1">Run ICMP example</a><button class="button" data-action="copy">${icon('copy')}<span>Copy API request</span></button>`;
  const options=Object.keys(state.inventory.switches).map(n=>`<option value="${escapeHTML(n)}" ${n===state.source?'selected':''}>${label(n)} · ${n}</option>`).join('')+Object.keys(state.inventory.hosts).map(n=>`<option value="${escapeHTML(n)}" ${n===state.source?'selected':''}>${label(n)} · ${state.inventory.hosts[n].ip||'awaiting connection'}</option>`).join('');
  const destinations=[...Object.keys(state.inventory.switches),'router',...Object.keys(state.inventory.hosts),'1.1.1.1','8.8.8.8'];
  return heading('Trace explorer','Find an available path across the physical SDN network.',actions)+metrics()+`<section class="panel"><div class="panel-header"><h2>Trace a path</h2>${badge('BFS + router lookup','blue')}</div><div class="panel-body"><form id="trace-form" class="trace-form"><div class="form-field"><label for="source">Source</label><select id="source" name="source">${options}</select><small>Switch or a host recorded in NSOT</small></div><div class="trace-direction">${icon('arrow')}</div><div class="form-field"><label for="destination">Destination</label><input id="destination" name="destination" value="${escapeHTML(state.destination)}" list="destination-options" autocomplete="off" spellcheck="false" required><datalist id="destination-options">${destinations.map(n=>`<option value="${escapeHTML(n)}">${label(n)}</option>`).join('')}</datalist><small>Switch, router, host name, or IPv4 address</small></div><div class="trace-submit"><button class="button primary" id="run-trace" type="submit">${icon('path')} ${state.busy?'Tracing…':'Trace path'}</button></div></form><div class="form-note">${icon('info')} Calculated topology path. Installed forwarding and packet delivery are not verified.</div>${packetFields()}</div></section>${resultBanner()}${flowCheckPanel()}${graphPanel()}${state.result?hopTable():''}`;
}
function resultBanner(){
  if(!state.result)return '';
  const r=state.result,success=r.lab_path_complete;
  const title=r.status==='boundary_reached'?'Path found to the WAN boundary':r.status==='path_found'?'Lab path found':r.status==='router_local'?'Router destination reached':r.status==='no_verified_path'?'No verified path':r.status==='unresolved_host'?'Host details are pending':'Path could not be verified';
  return `<div class="result-bar ${success?'':'warning'}" role="status">${icon(success?'path':'info')}<div><div class="result-title">${title}</div><p><span class="mono">${escapeHTML(r.source)} → ${escapeHTML(r.destination)}</span> · ${escapeHTML(r.reason)}</p></div><div class="result-meta">${success?`${r.links.length} links · `:''}${formatTime(r.evaluated_at)}</div></div>`;
}
function packetFields(){
  const source=state.inventory.switches[state.source]||state.inventory.switches[state.inventory.hosts[state.source]?.attachment.switch];
  const ports=Object.entries(source?.openflow_ports||{}).map(([name,port])=>`<option value="${port}" ${String(state.packet.in_port)===String(port)?'selected':''}>${escapeHTML(name)} · ${port}</option>`).join('');
  const input=(id,key,title,placeholder)=>`<div class="form-field"><label for="${id}">${title}</label><input id="${id}" data-packet-field="${key}" value="${escapeHTML(state.packet[key]||'')}" placeholder="${placeholder}" autocomplete="off" spellcheck="false"></div>`;
  return `<details class="packet-details" id="packet-details" ${state.packetOpen?'open':''}><summary>Packet details for rule matching <span class="muted">· optional</span></summary><p>The check models an IPv4 ICMP packet. Unknown fields stay unknown; no packet is sent.</p><div class="packet-fields"><div class="form-field"><label for="packet-ingress">Source ingress</label><select id="packet-ingress" data-packet-field="in_port"><option value="">Unknown / host attachment</option>${ports}</select></div>${input('packet-src-ip','ipv4_src','Source IPv4','Unknown')}${input('packet-vlan','vlan_vid','VLAN','Unknown, untagged, or a VID')}${input('packet-src-mac','eth_src','Source MAC','Unknown')}${input('packet-dst-mac','eth_dst','Destination MAC','Use NSOT gateway / host MAC')}</div></details>`;
}
function flowCheckPanel(){
  const check=state.result?.flow_validation;if(!check)return '';
  const issue=check.first_issue;
  const titles={matches:'Flow rules agree with the calculated path',drop:`Installed rules drop at ${label(issue?.switch||'the first switch')}`,different_output:`Installed output differs at ${label(issue?.switch||'a switch')}`,unverified:'More information is needed to verify the rules',no_calculated_path:'No calculated path to cross-check'};
  const color=check.status==='matches'?'green':check.status==='drop'||check.status==='different_output'?'red':'amber';
  const statuses={matches:'Matches BFS',drop:'Drop',different_output:'Different output',unverified:'Unverified',not_reached:'Not reached',route_lookup_only:'Route found',endpoint_reached:'Switch endpoint'};
  const output=(name,port)=>{if(port===null||port===undefined)return '—';const interfaceName=Object.entries(state.inventory.switches[name]?.openflow_ports||{}).find(([k,p])=>p===port)?.[0];return `${interfaceName||'Port'} ${port}`;};
  const rh=(state.result.hops||[]).find(x=>x.kind==='router'),routeText=rh?.route?`Routing table: ${rh.route.prefix} (${rh.route.protocol}) → next hop ${rh.route.next_hop} via ${rh.route.interface}`:rh&&!rh.out_interface?`Local destination: the router's own address on ${rh.in_interface}`:'Not an OpenFlow switch';
  const rows=check.hops.map(h=>{const pipeline=h.pipeline,steps=pipeline?.steps||[],isRouter=h.kind==='router';const rules=steps.map(s=>`Table ${s.table_id}: ${s.matched_rule?`priority ${s.matched_rule.priority}, cookie ${cookieText(s.matched_rule.cookie)}`:'implicit miss / drop'}`).join(' → ');return `<tr><td><strong>${label(h.name)}</strong>${!h.reachable_by_validated_prefix?'<span class="subcell">Earlier hop was not validated</span>':''}</td><td class="mono">${escapeHTML(isRouter?(rh?.out_interface||'Local'):output(h.name,h.expected_output))}</td><td class="mono">${escapeHTML(isRouter?(rh?.route?.interface||(rh&&!rh.out_interface?'Local':'—')):output(h.name,h.actual_output))}</td><td>${badge(statuses[h.status]||h.status,h.status==='matches'||h.status==='route_lookup_only'?'green':h.status==='drop'||h.status==='different_output'?'red':h.status==='unverified'?'amber':'')}</td><td>${escapeHTML(rules||(isRouter?routeText:h.reason))}${pipeline?.missing_fields?.length?`<span class="subcell">Needed: ${escapeHTML(pipeline.missing_fields.join(', '))}</span>`:''}${h.status==='not_reached'&&h.local_assessment?`<span class="subcell">Conditional local assessment: ${escapeHTML(h.local_assessment)}</span>`:''}</td></tr>`;}).join('');
  const description=issue?`${issue.reason}${issue.missing_fields?.length?' Needed: '+issue.missing_fields.join(', '):''}`:check.reason;
  return `<section class="panel flow-check section-gap" id="flow-check"><div class="panel-header"><div><h2>Flow-rule cross-check</h2><p class="panel-subtitle">Installed OpenFlow tables compared with the existing BFS path</p></div>${badge(check.status==='matches'?'RULES AGREE':check.status==='drop'?'DROP':check.status==='different_output'?'MISMATCH':'UNVERIFIED',color)}</div><div class="flow-summary"><strong>${escapeHTML(titles[check.status]||check.status)}</strong><p>${escapeHTML(description||'')}</p><small>Rule-table model only. Packet delivery is not verified.</small></div>${rows?`<div class="table-wrap"><table><thead><tr><th>Device</th><th>Expected · BFS</th><th>Rule output</th><th>Result</th><th>Matched pipeline</th></tr></thead><tbody>${rows}</tbody></table></div>`:''}<details class="json-details"><summary>View packet model, matched rules and actions</summary><pre>${escapeHTML(JSON.stringify(check,null,2))}</pre></details></section>`;
}
// Rule cookies as exact hex plus the application that owns the cookie range.
const COOKIE_OWNERS=[[32n,0x444A4757n,'gateway app'],[32n,0x444A444En,'DNS app'],[32n,0x444A5742n,'web rules'],[48n,0x4149n,'B2 change'],[48n,0x4150n,'autopilot']];
function cookieText(c){if(c===null||c===undefined)return '—';let v;try{v=BigInt(c);}catch(e){return String(c);}const owner=v===0n?'switch default':(v===0x40n||v===0x41n)?'DHCP app':(COOKIE_OWNERS.find(([shift,prefix])=>(v>>shift)===prefix)||[])[2];return `0x${v.toString(16)}${owner?` (${owner})`:''}`;}
function graphPanel(){return `<section class="panel graph-panel"><div class="panel-header"><div><h2>Physical topology</h2><p class="panel-subtitle">Select a device to inspect its inventory.</p></div><div class="panel-header-right"><label class="live-toggle"><input id="live-refresh" type="checkbox" ${state.live?'checked':''}> Live refresh</label>${badge('DATA PLANE')}</div></div><div class="graph-toolbar"><div class="legend"><span><i class="legend-line active"></i> Calculated path</span><span><i class="legend-line"></i> Available</span><span><i class="legend-line standby"></i> Standby</span><span><i class="legend-line down"></i> Down</span></div><div class="graph-controls"><button class="icon-button" data-action="zoom-out" aria-label="Zoom out">−</button><button class="icon-button" data-action="zoom-reset" aria-label="Reset zoom">⌾</button><button class="icon-button" data-action="zoom-in" aria-label="Zoom in">+</button></div></div><div class="graph-scroll"><svg class="topology-svg" id="topology-svg" viewBox="0 0 1330 450" role="img" aria-label="Physical SDN topology and current calculated path"></svg></div><div id="node-inspector"></div><div class="graph-foot"><span>Updated ${formatTime(state.topology?.snapshot.finished_at)} · management interfaces excluded</span><span>Auto refresh every 8s</span></div></section>`;}
function svgElement(name,attributes={},text){const e=document.createElementNS('http://www.w3.org/2000/svg',name);for(const [k,v]of Object.entries(attributes))e.setAttribute(k,String(v));if(text!==undefined)e.textContent=text;return e;}
function renderGraph(){
  const svg=$('topology-svg');if(!svg||!state.inventory)return;
  svg.replaceChildren();
  const positions={host1:[100,235],host2:[545,405],ovs1:[300,235],arista1:[490,100],hp1:[745,100],ovs2:[745,330],arista2:[970,330],internet_router:[1190,330],wan:[1190,100]};
  for(const n of ['host1','host2'])if(!state.inventory.hosts[n]?.attachment)delete positions[n];
  const route=state.result?.links||[];
  const key=(a,b)=>[a,b].sort().join('|');
  const highlighted=new Set(route.map(e=>key(e.a,e.b)));
  const edges=[...(state.topology?.links||[])];
  const hostNames=Object.keys(state.inventory.hosts).filter(n=>positions[n]);
  const portHealth=(sw,ifc)=>{const p=(state.topology?.snapshot.switches[sw]?.ports||[]).find(x=>x.name===ifc);return !p?'unknown':(p.config&1)||(p.state&1)?'down':'up';};
  for(const n of hostNames){const h=state.inventory.hosts[n];edges.push({a:n,b:h.attachment.switch,a_interface:'',b_interface:h.attachment.interface,health:portHealth(h.attachment.switch,h.attachment.interface),standby:false,host:true});}
  const r0=state.result,endpointHosts=new Set();
  if(r0&&(r0.hops||[]).length)for(const n of hostNames){const h=state.inventory.hosts[n];if([r0.source,r0.destination].some(v=>v===n||(h.ip&&v===h.ip)))endpointHosts.add(n);}
  edges.push({a:state.inventory.router.name,b:'wan',a_interface:state.inventory.router.wan_interface,b_interface:'WAN',health:state.topology?.snapshot.router.interfaces?.[state.inventory.router.wan_interface]?.up?'up':'unknown'});
  for(const edge of edges){
    const a=positions[edge.a],b=positions[edge.b];if(!a||!b)continue;
    const active=highlighted.has(key(edge.a,edge.b))||(edge.b==='wan'&&state.result?.status==='boundary_reached')||(edge.host&&endpointHosts.has(edge.a));
    const classes=['graph-link',edge.standby?'standby':'',edge.health,active?'highlight flow':''].filter(Boolean).join(' ');
    const line=svgElement('line',{x1:a[0],y1:a[1],x2:b[0],y2:b[1],class:classes});
    line.appendChild(svgElement('title',{},`${edge.a} ${edge.a_interface} ↔ ${edge.b} ${edge.b_interface}: ${edge.health}`));svg.appendChild(line);
    let text=edge.b==='wan'?'Upstream untraced':edge.host?edge.b_interface:`${edge.a_interface.replace('Ethernet','Et')} ↔ ${edge.b_interface.replace('Ethernet','Et')}`;
    const x=(a[0]+b[0])/2+(a[0]===b[0]?15:0),y=(a[1]+b[1])/2-10;
    svg.appendChild(svgElement('text',{x,y,'text-anchor':a[0]===b[0]?'start':'middle',class:'link-label'+(active?' highlight':'')},text));
  }
  const selected=new Set(state.result?.nodes||[]);if(state.result?.status==='boundary_reached')selected.add('wan');endpointHosts.forEach(n=>selected.add(n));
  for(const [name,position]of Object.entries(positions)){
    const sw=state.inventory.switches[name],isRouter=name===state.inventory.router.name,hostInfo=state.inventory.hosts[name],pending=!!hostInfo&&!hostInfo.ip;
    const connected=sw?state.topology?.snapshot.switches[name]?.connected:isRouter?!state.topology?.snapshot.router.error:!pending;
    const group=svgElement('g',{class:`node ${selected.has(name)?'active':''} ${pending?'pending':''}`,transform:`translate(${position[0]-65},${position[1]-31})`,tabindex:'0',role:'button','aria-label':`Inspect ${label(name)}`});
    group.appendChild(svgElement('rect',{x:0,y:0,width:130,height:62,rx:8}));
    group.appendChild(svgElement('circle',{cx:118,cy:12,r:3,class:`node-led ${pending?'pending':connected?'':'down'}`}));
    group.appendChild(svgElement('path',{d:sw?'M13 15h17v6H13zm0 9h17v6H13zM16 18h1m3 0h1m-5 9h1m3 0h1':isRouter||name==='wan'?'M13 22h19m-5-5 5 5-5 5M18 15v14':'M13 14h20v14H13zm10 14v5m-6 0h12',class:'node-icon'}));
    group.appendChild(svgElement('text',{x:41,y:25,class:'node-label'},label(name)));
    const detail=sw?'OpenFlow 1.3':isRouter?state.inventory.router.lan_ip:name==='wan'?'External boundary':pending?'Not connected':hostInfo?.ip||'';
    group.appendChild(svgElement('text',{x:13,y:47,class:'node-detail'},detail));
    group.addEventListener('click',()=>{state.inspector=name;renderInspector();});
    group.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();state.inspector=name;renderInspector();}});
    svg.appendChild(group);
  }
  renderInspector();applyZoom();
}
function applyZoom(){const svg=$('topology-svg');if(!svg)return;const width=1330/state.zoom,height=450/state.zoom;svg.setAttribute('viewBox',`${(1330-width)/2} ${(450-height)/2} ${width} ${height}`);}
function renderInspector(){
  const target=$('node-inspector');if(!target)return;if(!state.inspector){target.innerHTML='';return;}
  const name=state.inspector,sw=state.inventory.switches[name],r=state.inventory.router;
  const fields=sw?{'Management IP':sw.mgmt_ip,'DPID':sw.dpid,'Data interfaces':sw.data_interfaces.join(', ')}:name===r.name?{'LAN interface':`${r.data_interface} · ${r.lan_ip}`,'WAN interface':`${r.wan_interface} · ${r.wan_ip}`,'Management IP':r.mgmt_ip}:state.inventory.hosts[name]?{'Attachment':`${state.inventory.hosts[name].attachment.switch} / ${state.inventory.hosts[name].attachment.interface}`,'IP address':state.inventory.hosts[name].ip||'Pending','MAC':state.inventory.hosts[name].mac||'Pending'}:{'Boundary':'Upstream devices are not traced','Reachability':'Not tested'};
  target.innerHTML=`<div class="inspector"><div class="inspector-top"><h3>${label(name)}</h3><button class="text-button" data-action="close-inspector" aria-label="Close device details">✕</button></div><div class="inspector-grid">${Object.entries(fields).map(([k,v])=>`<span>${escapeHTML(k)}<strong>${escapeHTML(v)}</strong></span>`).join('')}</div></div>`;
}
async function runTrace(quiet=false){
  if(state.busy)return;
  if($('source'))state.source=$('source').value;
  if($('destination'))state.destination=$('destination').value.trim();
  if(!state.destination){$('destination')?.focus();return;}
  state.busy=true;state.error=null;
  const button=$('run-trace');if(button){button.disabled=true;button.textContent='Tracing…';}
  try{const params=new URLSearchParams({src:state.source,dst:state.destination});if(Object.keys(state.packet).length)params.set('packet',JSON.stringify(state.packet));state.result=await api('/api/trace?'+params,true);state.inspector=null;}
  catch(error){state.error=error.message;state.result=null;}
  finally{state.busy=false;render();if(!quiet&&state.error)toast(state.error);}
}
function hopTable(){
  const r=state.result,rows=r.hops||[];
  const header=`<div class="panel-header"><div><h2>Hop details</h2><p class="panel-subtitle">${rows.length} observed inventory nodes · calculated forwarding candidate</p></div><button class="button small" data-action="download">${icon('download')} Export JSON</button></div>`;
  const table=rows.length?`<div class="table-wrap"><table><thead><tr><th>Hop</th><th>Device</th><th>DPID / role</th><th>Ingress</th><th>Egress</th></tr></thead><tbody>${rows.map((h,i)=>`<tr><td><span class="hop-index">${i+1}</span></td><td><span class="device-cell">${icon(h.kind==='router'?'globe':'server')}<strong>${label(h.name)}</strong></span></td><td class="mono">${h.kind==='switch'?escapeHTML(h.dpid):'Layer 3 gateway'}</td><td>${escapeHTML(h.in_interface||'Source')} ${h.in_port!==undefined&&h.in_port!==null?`<span class="subcell">OpenFlow port ${h.in_port}</span>`:''}</td><td>${escapeHTML(h.out_interface||(h.kind==='router'?'Local destination':'Destination'))} ${h.out_port!==undefined&&h.out_port!==null?`<span class="subcell">OpenFlow port ${h.out_port}</span>`:''}</td></tr>`).join('')}</tbody></table></div>`:`<div class="empty-state">${icon('path')}<h2>No path to display</h2><p>${escapeHTML(r.reason)}</p></div>`;
  const router=rows.find(h=>h.kind==='router'&&h.route);
  const gateway=router?`<div class="gateway-strip"><span>Selected route<strong>${escapeHTML(router.route.prefix)}</strong></span><span>Next hop<strong>${escapeHTML(router.route.next_hop||'Directly connected')}</strong></span><span>Router output<strong>${escapeHTML(router.out_interface||'Local address')}</strong></span><span>Upstream delivery<strong>Unverified</strong></span></div>`:'';
  return `<section class="panel section-gap">${header}${table}${gateway}<details class="json-details"><summary>View controller JSON response</summary><pre>${escapeHTML(JSON.stringify(r,null,2))}</pre></details></section>`;
}
function deviceRows(){return Object.entries(state.inventory.switches).map(([name,sw])=>{const connected=state.topology?.snapshot.switches[name]?.connected;return `<tr data-search="${escapeHTML([name,sw.mgmt_ip,sw.dpid,...sw.data_interfaces].join(' ').toLowerCase())}"><td><span class="device-cell">${icon('server')}<strong>${label(name)}</strong></span></td><td>${escapeHTML(sw.driver==='ovs'?'Open vSwitch':sw.driver==='eos'?'Arista EOS':'HPE OpenFlow')}</td><td class="mono">${escapeHTML(sw.dpid)}</td><td class="mono">${escapeHTML(sw.mgmt_ip)}</td><td class="mono">${escapeHTML(sw.data_interfaces.join(', '))}</td><td>${badge(connected?'Connected':'Unavailable',connected?'green':'amber')}</td></tr>`;}).join('');}
function deviceTable(search=false){return `<section class="panel section-gap"><div class="panel-header"><h2>Switch inventory</h2>${search?'<input class="search-input" id="inventory-search" type="search" placeholder="Filter by name, IP, or DPID" aria-label="Filter device inventory">':badge('5 SWITCHES')}</div><div class="table-wrap"><table><thead><tr><th>Device</th><th>Platform</th><th>Datapath ID</th><th>Management IP</th><th>Data interfaces</th><th>Controller</th></tr></thead><tbody>${deviceRows()}</tbody></table></div></section>`;}
function inventoryPage(){
  const n=state.inventory,r=n.router;
  return heading('NSOT inventory','The shared map of devices, interfaces, and physical connections.')+metrics()+deviceTable(true)+`<section class="panel"><div class="panel-header"><h2>Gateway and controller</h2>${badge('PHYSICAL LAB')}</div><div class="table-wrap"><table><thead><tr><th>Device</th><th>Management IP</th><th>Data / service interfaces</th><th>Attachment</th></tr></thead><tbody><tr><td>Internet router</td><td class="mono">${escapeHTML(r.mgmt_ip)}</td><td class="mono">${escapeHTML(r.data_interface)} · ${escapeHTML(r.lan_ip)}<span class="subcell">${escapeHTML(r.wan_interface)} · ${escapeHTML(r.wan_ip)}</span></td><td>${label(r.attachment.switch)} · ${escapeHTML(r.attachment.interface)}</td></tr><tr><td>Ryu controller</td><td class="mono">${escapeHTML(n.controller.ip)}</td><td>OpenFlow ${n.controller.openflow_version}<span class="subcell">OpenFlow ${n.controller.openflow_port} · REST ${n.controller.rest_port}</span></td><td>Management network</td></tr>${Object.entries(n.hosts).map(([name,h])=>`<tr><td>${label(name)}</td><td>—</td><td class="mono">${h.ip?escapeHTML(h.ip):'Pending'}<span class="subcell">${h.mac?escapeHTML(h.mac):'No physical host connected'}</span></td><td>${label(h.attachment.switch)} · ${escapeHTML(h.attachment.interface)}</td></tr>`).join('')}</tbody></table></div></section><section class="panel"><div class="panel-header"><h2>Protected traffic requirements</h2>${badge('NOT INSTALLED','amber')}</div><div class="table-wrap"><table><thead><tr><th>Traffic</th><th>Ports</th><th>Requirement</th></tr></thead><tbody><tr><td>Management</td><td class="mono">22 · 6653 · 8080</td><td>Management interfaces stay outside the OpenFlow data graph.</td></tr><tr><td>DNS</td><td class="mono">TCP / UDP 53</td><td>Future forwarding policies must preserve request and reply traffic.</td></tr><tr><td>DHCP</td><td class="mono">UDP 67 / 68</td><td>Future forwarding policies must preserve lease traffic.</td></tr></tbody></table></div><details class="json-details"><summary>View inventory JSON</summary><pre>${escapeHTML(JSON.stringify(n,null,2))}</pre></details></section>`;
}
function eventsPage(){
  const events=[...(state.status?.port_events||[])].reverse();
  // JS cannot exactly represent the HP DPID as a Number. Resolve that identifier by
  // comparing the same Number representation supplied by JSON, without using it in requests.
  const resolveDpid=dp=>Object.entries(state.inventory.switches).find(([name,sw])=>Number(BigInt('0x'+sw.dpid))===dp)?.[0]||String(dp);
  return heading('Port events','Port-change notifications received by the Ryu trace application.')+`<section class="panel"><div class="panel-header"><div><h2>Recent controller events</h2><p class="panel-subtitle">Latest 64 notifications · times shown in your local timezone</p></div>${badge(`${events.length} EVENTS`,events.length?'blue':'')}</div>${events.length?`<div class="table-wrap"><table><thead><tr><th>Time</th><th>Switch</th><th>Port</th><th>Change</th><th>Reported state</th><th>Config / state</th></tr></thead><tbody>${events.map(e=>{const sw=resolveDpid(e.dpid),down=(e.config&1)||(e.state&1),interfaceName=Object.entries(state.inventory.switches[sw]?.openflow_ports||{}).find(([k,p])=>p===e.port)?.[0]||e.port;return `<tr><td class="mono">${formatTime(e.observed_at)}</td><td>${label(sw)}</td><td class="mono">${escapeHTML(interfaceName)}</td><td>${['Added','Deleted','Modified'][e.reason]||'Changed'}</td><td>${badge(down?'Down':'Up',down?'red':'green')}</td><td class="mono">${e.config} / ${e.state}</td></tr>`;}).join('')}</tbody></table></div>`:`<div class="empty-state">${icon('events')}<h2>No notifications yet</h2><p>Port changes will appear here when the switches report them to Ryu.</p></div>`}</section><section class="panel note-panel">${icon('info')}<div><h3>One endpoint reporting Down is enough.</h3><p>The path calculator checks both ends of a connection. A peer that still reports Up does not make a disabled link available.</p></div></section>`;
}
async function loadDns(redraw=true){
  try{state.dns=await api('/api/dns/status');state.dnsError=null;}
  catch(error){state.dnsError=error.message;}
  if(redraw&&view()==='dns')render();
}
function dnsPage(){
  const d=state.dns, c=d?.counts||{}, rows=[...(d?.recent||[])].reverse();
  const lead=heading('DNS policy','Domain verdicts from the configured service, with an HTTP block-page demo.');
  if(!d)return lead+`<section class="panel note-panel"><p>${escapeHTML(state.dnsError||'Reading DNS policy status…')}</p></section>`;
  const cards=[['Allowed',c.allowed||0],['Blocked',c.blocked||0],['Allowed without verdict',c.unavailable_allowed||0],['Block page',d.block_page_up?'Ready':'Unavailable']].map(([title,value])=>`<div class="metric"><div class="metric-label">${escapeHTML(title)}</div><div class="metric-value">${escapeHTML(value)}</div></div>`).join('');
  const blockedRows=(d.blocked_latest||[]).map(r=>`<tr><td class="mono">${escapeHTML(r.domain)}</td><td class="mono">${escapeHTML(r.host)}</td><td>${escapeHTML(r.reason)}</td><td class="mono">${formatTime(r.at)}</td></tr>`).join('');
  const blockedPanel=blockedRows?`<section class="panel"><div class="panel-header"><h2>Last blocked verdicts</h2></div><div class="table-wrap"><table><thead><tr><th>Domain</th><th>Host</th><th>Reason</th><th>Observed</th></tr></thead><tbody>${blockedRows}</tbody></table></div></section>`:'';
  const body=rows.length?`<div class="table-wrap"><table><thead><tr><th>Time</th><th>Domain</th><th>Host</th><th>Decision</th><th>Reason</th></tr></thead><tbody>${rows.map(r=>`<tr><td class="mono">${formatTime(r.at)}</td><td class="mono">${escapeHTML(r.domain)}</td><td class="mono">${escapeHTML(r.host)}</td><td>${badge(r.available?r.action:'Allowed · no verdict',r.action==='blocked'?'red':r.available?'green':'amber')}</td><td>${escapeHTML(r.reason)}</td></tr>`).join('')}</tbody></table></div>`:'<div class="empty-state"><h2>No DNS decisions yet</h2><p>DNS requests from a connected lab host will appear here.</p></div>';
  return lead+`<div class="metrics">${cards}</div><section class="panel note-panel">${icon('info')}<div><h3>HTTP block-page demonstration</h3><p>Blocked A answers point to ${escapeHTML(d.block_page.ip)}. Open an explicit HTTP URL to view the page. HTTPS cannot show this page without additional certificate setup. If the verdict service fails, the request is allowed and the missing verdict is recorded.</p></div></section>${blockedPanel}<section class="panel"><div class="panel-header"><h2>Recent DNS decisions</h2>${badge('UDP / 53')}</div>${body}</section>`;
}

async function loadPipeline(redraw=true){try{state.pipeline=await api('/api/pipeline/status');state.pipelineError=null;}catch(error){state.pipelineError=error.message;}if(redraw&&view()==='pipeline')render();}
const PIPELINE_STAGES=[{jenkins:'Unit tests',label:'Unit tests'},{jenkins:'Validate candidate against NSOT',label:'Validate against live NSOT',gate:'validate'},{jenkins:'Spin up virtual topology',label:'Virtual topology',gate:'deploy'},{jenkins:'Install NSOT + controller apps',label:'NSOT + controller apps',gate:'nsot'},{jenkins:'Baseline ping tests',label:'Baseline ping',gate:'baseline'},{jenkins:'Install candidate rule',label:'Install candidate',gate:'apply'},{jenkins:'Ping tests after change',label:'Ping tests',gate:'verify'},{jenkins:'Ready for B2 approval',label:'Ready for approval'}];
const gateStageLabel=(gate)=>(PIPELINE_STAGES.find(s=>s.gate===gate)||{}).label||gate;
const when=(iso)=>iso?new Date(iso).toLocaleString([],{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—';
const newTab=(href,text)=>`<a href="${escapeHTML(href)}" target="_blank" rel="noopener">${text}</a>`;
function pipelinePage(){
  const p=state.pipeline,g=p?.gate,n=p?.nsot,job=g?.job||'https://jenkins.dheerajgajula.com/job/sdn-hardware/job/flow-validation/';
  const top=heading('DevOps pipeline','Every proposed flow change runs through Jenkins on a virtual copy of the lab, built from the live NSOT, before it can go to hardware approval.',`<a class="button" href="${escapeHTML(job)}" target="_blank" rel="noopener">${icon('arrow')}<span>Open in Jenkins</span></a>`);
  if(!p)return top+(state.pipelineError?`<div class="inline-error" role="alert">${escapeHTML(state.pipelineError)}</div>`:'<div class="loading-state">Reading the pipeline status…</div>');
  const runs=g?.runs||[],now=(g?.running||[])[0],finished=runs.filter(r=>r.status==='finished'),last=finished[0],passed=finished.filter(r=>r.passed).length;
  const notice=state.pipelineError?`<div class="inline-error" role="alert">${escapeHTML(state.pipelineError)} Showing the last good data.</div>`:'';
  const metric=(label,value,caption,cls='')=>`<div class="metric"><div class="metric-label">${label}</div><div class="metric-value ${cls}">${value}</div><div class="metric-caption">${caption}</div></div>`;
  const row=`<div class="metrics">${metric(icon('flow')+' Pipeline',!g?'Unreachable':now?`Build #${now.build}`:g.in_queue?'Queued':'Idle',!g?'The gate API did not answer':now?escapeHTML(now.current_stage||'Running'):'No validation running',!g?'bad':'')}${metric(icon('shield')+' Last result',last?(last.passed?'Passed':'Failed'):'—',last?`#${last.build} · ${escapeHTML(when(last.started_at))}`:'No finished runs',last?(last.passed?'good':'bad'):'')}${metric(icon('grid')+' Recent runs',`${passed}<small>/ ${finished.length} passed</small>`,'A failure means the gate caught a change')}${metric(icon('server')+' Live NSOT',n?'Serving':'Unreachable',n?`sha ${escapeHTML(String(n.sha256).slice(0,12))} · changed ${escapeHTML(when(n.modified))}`:'Runs fail closed without it',n?'good':'bad')}</div>`;
  const shown=now||last;let mark=()=>'';
  if(now){const i=PIPELINE_STAGES.findIndex(s=>s.jenkins===now.current_stage);mark=(j)=>j<i?'done':j===i?'active':'';}
  else if(last&&last.passed)mark=()=>'done';
  else if(last){const i=PIPELINE_STAGES.findIndex(s=>s.gate===last.stopped_at);mark=(j)=>i<0?'':j<i?'done':j===i?'failed':'';}
  const strip=`<section class="panel section-gap"><div class="panel-header"><div><h2>How a change is tested</h2><p class="panel-subtitle">${shown?`${now?'Running now':'Latest run'}: build #${shown.build}${shown.candidate?.name?' · '+escapeHTML(shown.candidate.name):''}`:'No runs yet'}</p></div>${badge('SDN-HARDWARE / FLOW-VALIDATION','blue')}</div><ol class="stage-strip">${PIPELINE_STAGES.map((s,j)=>`<li class="stage ${mark(j)}">${escapeHTML(s.label)}</li>`).join('')}</ol></section>`;
  const rows=runs.map(r=>{const fail=(r.failed_checks||[])[0];
    const outcome=r.status==='running'?escapeHTML(r.current_stage||'Running'):r.passed?'All checks passed':fail?`${escapeHTML(gateStageLabel(fail.stage))}: ${escapeHTML(fail.check)}<span class="subcell">${escapeHTML(fail.detail||'')}</span>`:escapeHTML(r.reason||'Stopped before the gate report');
    const result=r.status==='running'?badge('Running','blue'):r.passed?badge('Passed','green'):badge('Failed','red');
    return `<tr><td class="mono">${newTab(r.links.build,'#'+r.build)}</td><td class="cell-wrap">${escapeHTML(r.candidate?.name||'—')}${r.candidate?`<span class="subcell">${r.candidate.flows?`${r.candidate.flows} flow${r.candidate.flows===1?'':'s'} to add`:''}${r.candidate.flows&&r.candidate.removes?' · ':''}${r.candidate.removes?`${r.candidate.removes} to remove`:''}</span>`:''}</td><td>${result}<span class="subcell">${escapeHTML(r.summary||'')}</span></td><td class="cell-wrap">${outcome}</td><td>${escapeHTML(when(r.started_at))}<span class="subcell">${r.duration_s!=null?Math.round(r.duration_s)+' s':''}</span></td><td>${newTab(r.links.console,'Console')}${r.status==='finished'?' · '+newTab(r.links.report,'Report'):''}</td></tr>`;}).join('');
  const table=`<section class="panel section-gap"><div class="panel-header"><div><h2>Recent validations</h2><p class="panel-subtitle">Newest first · links open in Jenkins</p></div>${badge(runs.length+' RUNS')}</div>${runs.length?`<div class="table-wrap"><table><thead><tr><th>Build</th><th>Candidate</th><th>Result</th><th>Outcome</th><th>Started</th><th>Logs</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<div class="empty-state"><h2>No validations yet</h2></div>'}</section>`;
  const submit=`<section class="panel section-gap"><div class="panel-header"><div><h2>Submit a change</h2><p class="panel-subtitle">Teammates and the AI analyst send candidate flows to the gate API over NetBird.</p></div>${badge('REST')}</div><div class="panel-body"><pre class="code-block">curl -X POST -H 'Content-Type: application/json' --data-binary @change.json ${escapeHTML(p.validate_api)}</pre><div class="form-note">${icon('info')} The reply says whether it passed, which checks failed, and links to the build. The pipeline itself never writes to the physical switches. The intent runner pushes a change to the hardware only after its run passes; see <a href="#/changes">Change history</a>.</div></div></section>`;
  return top+notice+row+strip+table+submit;
}
const CHANGE_VIEWS=['ask','changes','logs'];
const onChanges=()=>CHANGE_VIEWS.includes(view())&&has('changes');
// A timer must never redraw under the user: an open dropdown or a box being typed in stays as it is.
const userBusy=()=>{const el=document.activeElement;return !!el&&!!el.closest&&!!el.closest('#page')&&(el.tagName==='SELECT'||el.tagName==='TEXTAREA');};
async function loadChanges(redraw=true,force=false){
  let changed=true;
  try{const next=await api('/api/changes');if(view()==='logs')next.logs=await api('/api/logs');const text=JSON.stringify(next);changed=force||text!==state.changesText||!!state.changesError||state.changesStale;state.changes=next;state.changesText=text;state.changesError=null;}
  catch(error){state.changesError=error.message;}
  const running=!!state.changes?.running;
  if(state.wasRunning&&!running){const e=latestResult();if(e)toast(`Finished: ${(OUTCOMES[e.outcome]||[e.outcome])[0]}`);}
  state.wasRunning=running;
  clearTimeout(state.changesTimer);if(running&&onChanges())state.changesTimer=setTimeout(()=>loadChanges(),2500);
  if(redraw&&changed&&onChanges()){if(userBusy()&&!force)state.changesStale=true;else{state.changesStale=false;render();}}
}
const OUTCOMES={awaiting_approval:['Waiting for your Apply','blue'],expired:['Expired · not applied','amber'],stale:['Not applied · rules changed','amber'],installed:['Installed on switch','green'],removed:['Removed from switch','green'],blocked:['Stopped by pipeline','red'],tested_only:['Tested only · not pushed','blue'],no_change:['No change','amber'],rejected:['Rejected by policy rules','amber'],error:['Error','red'],inventory_change:['NSOT edit','blue']};
const POLICY_ROWS=[['intent','—','AI choice matches your words','A block when you asked to allow, an allow or removal when you asked to block, other hosts than you named, or the opposite direction'],['nsot','—','Validate against Walker\'s live snapshot','Switch, table, ingress port or addresses that differ from where Walker\'s analyst sees the hosts right now'],['known','1','Reject unknown hosts or devices','From Walker\'s live data: hosts it does not see (no DHCP lease), unknown or disconnected switches, and rules that are not on the switches'],['conflicts','2','Reject conflicts with existing policies','Checked live against every rule on every switch (Walker\'s snapshot): one covering the same traffic with a different action. Forwarding over an app\'s send-to-controller rule is not a conflict'],['protected','3','Reject requests that disrupt a protected flow','Anything matching the NSOT\'s protected flows: management (10.200.0.0/24, TCP 22/6653/8080), DHCP or DNS']];
const RUN_STEPS=[['collect','Read the network (Walker\'s analyst)'],['ai','AI picks a tool'],['policy','Policy rules'],['pipeline','DevOps pipeline (about a minute)'],['hardware','Push to the switches']];
const metricCard=(label,value,caption,cls='')=>`<div class="metric"><div class="metric-label">${label}</div><div class="metric-value ${cls}">${value}</div><div class="metric-caption">${caption}</div></div>`;
function latestResult(){const c=state.changes,last=c?.last_run;if(!c||!last)return null;return (c.history||[]).find(e=>e.request===last.request&&!e.kind&&e.at>=last.started_at.slice(0,19))||null;}
const APPROVAL_END={discarded:['Discarded · not applied',''],superseded:['Replaced by a newer request',''],expired:['Expired · not applied','amber'],stale:['Not applied · rules changed','amber']};
function approvalOf(e){const c=state.changes||{},h=c.history||[];if(c.pending?.id===e.id)return c.pending.expired?['Expired · not applied','amber','The 10 minutes to Apply ran out. Ask again.']:['Waiting for your Apply','blue','Passed the pipeline. Nothing is on the switches until you click Apply on the Ask page.'];
  const applied=h.find(x=>x.approval_of===e.id);if(applied)return applied.outcome==='installed'||applied.outcome==='removed'?['Applied','green',`Applied by ${applied.approved_by||'unknown'} · ${when(applied.at)}. See that entry for the switch read-back.`]:[(OUTCOMES[applied.outcome]||[applied.outcome])[0],'amber',applied.message||''];
  const end=h.find(x=>x.kind==='approval'&&x.of===e.id);if(end){const [t,col]=APPROVAL_END[end.outcome]||[end.outcome,''];return [t,col,`${end.message||''} (${end.by||'unknown'}, ${when(end.at)})`];}
  return ['Not applied','','Waited for Apply; nothing was written to the switches.'];}
function approvalPanel(c){const p=c.pending;if(!p||c.running)return '';
  const mins=Math.max(0,Math.round((new Date(p.expires_at).getTime()-Date.now())/60000));
  const lines=(p.switch_view||[]).map(v=>`${label(v.switch)} · ${v.rule}`);
  const what=[p.rules_to_add?`${p.rules_to_add} rule${p.rules_to_add===1?'':'s'} to add`:'',p.rules_to_remove?`${p.rules_to_remove} rule${p.rules_to_remove===1?'':'s'} to remove`:''].filter(Boolean).join(' · ');
  return `<section class="panel section-gap"><div class="panel-header"><div><h2>${p.expired?'Expired: ':'Waiting for your approval: '}“${escapeHTML(p.request)}”</h2><p class="panel-subtitle">Passed the DevOps pipeline ${p.jenkins_url?newTab(p.jenkins_url,'#'+p.build):'#'+escapeHTML(p.build)} · asked by ${escapeHTML(p.by||'unknown')} · ${escapeHTML(what)}. ${p.expired?'The 10 minutes ran out; ask again to apply it.':`Nothing is on the switches yet. Expires ${escapeHTML(when(p.expires_at))} (${mins} min).`}</p></div>${badge(p.expired?'EXPIRED':'NOT ON THE SWITCHES YET',p.expired?'amber':'blue')}</div><div class="gateway-strip change-strip"><span>${lines.length>1?`Switch rules (${lines.length})`:'Switch rule'}<strong>${lines.map(escapeHTML).join('<br>')||'—'}</strong></span></div><div class="panel-body ask-actions"><span class="form-note">${icon('info')} Apply re-reads the network and refuses if the B2 rules on the switches changed since the pipeline tested this change.</span><div class="ask-actions"><button type="button" class="button" id="approve-discard" data-id="${escapeHTML(p.id)}">${p.expired?'Clear':'Discard'}</button>${p.expired?'':`<button type="button" class="button primary" id="approve-apply" data-id="${escapeHTML(p.id)}">Apply to switches</button>`}</div></div></section>`;}
async function decide(action,id){document.querySelectorAll('#approve-apply,#approve-discard').forEach(b=>b.disabled=true);try{const response=await fetch('/api/changes/'+action,{method:'POST',headers:{'X-CSRF-Token':config.csrf,'Content-Type':'application/x-www-form-urlencoded'},body:'id='+encodeURIComponent(id)});if(response.status===401){location.href='/login';return;}const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||'That did not work');toast(action==='apply'?'Applying: writing to the switches and reading back.':'Discarded. Nothing was written to the switches.');}catch(error){toast(error.message);}await loadChanges(true,true);}
function rulesPanel(s){const off=new Set(s.rules_off||(s.allow_conflicts?['conflicts']:[]));
  const rows=POLICY_ROWS.map(([id,n,title,rejects])=>{const isOff=off.has(id);const state2=`<span class="state-cell"><label class="switch"><input id="rule-${id}" data-rule="${id}" type="checkbox" role="switch" aria-label="${escapeHTML(title)}" ${isOff?'':'checked'}><span class="switch-track"></span></label><span class="${isOff?'warn-text':''}">${isOff?'Off':'On'}</span></span>`;return `<tr><td class="hop-cell"><span class="hop-index">${n}</span></td><td class="cell-wrap"><strong class="rule-title">${escapeHTML(title)}</strong><span class="subcell rule-detail">${escapeHTML(rejects)}</span></td><td>${state2}</td></tr>`;}).join('');
  return `<section class="panel section-gap"><div class="panel-header"><div><h2>Policy rules</h2><p class="panel-subtitle">Checked by code, not the AI, before the DevOps pipeline. If a rule that is on fails, the request is rejected and nothing reaches the pipeline or the switches.</p></div>${badge(off.size?`${off.size} OF ${POLICY_ROWS.length} RULES OFF`:'ALL RULES ON',off.size?'amber':'green')}</div><div class="table-wrap"><table class="policy-table"><thead><tr><th>#</th><th>Rule</th><th>State</th></tr></thead><tbody>${rows}</tbody></table></div><div class="form-note rules-note">${icon('info')} Every rule can be turned off while you test; a rule that is off is skipped and shown as off in the run. The DevOps pipeline always runs.${s.changed_by?` Last changed by ${escapeHTML(s.changed_by)} · ${escapeHTML(when(s.changed_at))}.`:''}</div></section>`;}
async function setRule(rule,on){document.querySelectorAll('[data-rule]').forEach(b=>b.disabled=true);const title=(POLICY_ROWS.find(r=>r[0]===rule)||[])[2]||rule;try{const response=await fetch('/api/changes/settings',{method:'POST',headers:{'X-CSRF-Token':config.csrf,'Content-Type':'application/x-www-form-urlencoded'},body:'rule='+encodeURIComponent(rule)+'&enabled='+on});if(response.status===401){location.href='/login';return;}const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||'The setting could not be saved');toast(`${title}: ${on?'on':'off'}.`);}catch(error){toast(error.message);}await loadChanges(true,true);}
async function submitChange(event){event.preventDefault();const box=$('ask-input'),text=(box?.value||'').trim();if(!text){toast('Type the change you want first.');return;}
  $('ask-submit').disabled=true;box.disabled=true;
  try{const response=await fetch('/api/changes/run',{method:'POST',headers:{'X-CSRF-Token':config.csrf,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({request:text})});if(response.status===401){location.href='/login';return;}const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||'The change could not be started');state.askText='';toast('Started. Follow it below.');}
  catch(error){toast(error.message);}
  await loadChanges(true,true);}
function askPanel(c){const run=c.running,last=c.last_run;const busy=!!run;
  let status='';
  if(run){const at=RUN_STEPS.findIndex(([k])=>k===run.step),current=at<0?0:at;const secs=Math.max(0,Math.round((Date.now()-new Date(run.started_at).getTime())/1000));
    status=`<div class="run-status"><div class="result-title">Running: “${escapeHTML(run.request)}”</div><p>${secs}s · asked by ${escapeHTML(run.by||'unknown')}${run.step==='pipeline'?' · testing in the virtual lab':''}</p></div><ol class="stage-strip run-strip">${RUN_STEPS.map(([k,s],i)=>`<li class="stage ${i<current?'done':i===current?'active':''}">${escapeHTML(s)}</li>`).join('')}</ol>`;}
  else if(last&&last.finished){const e=latestResult();status=e?`<div class="result-heading">Result</div>${changeEntry(e,new Set(Object.keys(c.active||{})),true)}`:`<div class="inline-error ask-error">The run for “${escapeHTML(last.request)}” stopped without a result (exit ${escapeHTML(last.exit_code)}). The log is in /var/lib/sdn/b2/web-run.log on the controller.</div>`;}
  const examples=[...Object.values(c.active||{}).map(r=>r.undo+'.'),'Allow ping between host1 and host2.','Block host2 from pinging host1.'].slice(0,3);
  return `<section class="panel"><div class="panel-header"><div><h2>What do you want to change?</h2><p class="panel-subtitle">Plain words. If the policy rules and the pipeline pass, you get an Apply button; nothing reaches the real switches before you click it.</p></div>${badge(busy?'RUNNING':'NEEDS YOUR APPLY',busy?'blue':'amber')}</div><form id="ask-form" class="panel-body ask-form"><textarea id="ask-input" rows="2" maxlength="500" placeholder="e.g. Block host1 from pinging host2." ${busy?'disabled':''}>${escapeHTML(state.askText||'')}</textarea><div class="ask-actions"><div class="ask-examples"><span>Try:</span>${examples.map(x=>`<button type="button" class="chip" data-example="${escapeHTML(x)}" ${busy?'disabled':''}>${escapeHTML(x)}</button>`).join('')}</div><button class="button primary" id="ask-submit" type="submit" ${busy?'disabled':''}>${busy?'Running…':'Run'}</button></div></form>${status?`<div class="ask-status">${status}</div>`:''}</section>`;}
function activePanel(c){const active=Object.entries(c.active||{});
  const rows=active.map(([id,r])=>`<tr><td class="cell-wrap">“${escapeHTML(r.request)}”<span class="subcell mono">${escapeHTML(id)}</span></td><td class="cell-wrap">${label(r.switch_view?.switch)}<span class="subcell mono">${escapeHTML(r.switch_view?.rule||'')}</span></td><td>${escapeHTML(when(r.installed_at))}<span class="subcell">${r.jenkins_url?newTab(r.jenkins_url,'Pipeline #'+r.build):''}</span></td><td class="cell-wrap">“${escapeHTML(r.undo)}”<span class="subcell"><button type="button" class="text-button accent" data-example="${escapeHTML(r.undo+'.')}">Put in the box</button></span></td></tr>`).join('');
  return `<section class="panel section-gap"><div class="panel-header"><div><h2>Rules on the switches now</h2><p class="panel-subtitle">Added by this pipeline. To undo one, ask for its undo sentence; it goes through the pipeline too.</p></div>${badge(active.length+' ACTIVE',active.length?'green':'')}</div>${active.length?`<div class="table-wrap"><table><thead><tr><th>Request</th><th>Switch rule</th><th>Installed</th><th>To undo, ask</th></tr></thead><tbody>${rows}</tbody></table></div>`:`<div class="empty-state">${icon('flow')}<h2>No pipeline rules on the switches</h2><p>Rules appear here after a request passes the pipeline and is installed.</p></div>`}</section>`;}
const LOG_KINDS=[['false_positive','False positives','red','False positive'],['contradictory','Contradictory','amber','Contradictory'],['rule_broken','Rules broken','amber','Rule broken'],['pipeline','Pipeline failed','red','Pipeline failed'],['error','Errors','red','Error'],['ai_retry','AI picks caught','blue','AI pick caught'],['ai_declined','AI made no change','','AI made no change']];
// You reject a result: it is kept as a false positive (feedback.jsonl); the change history itself is never edited.
function fpControl(id,mark){
  if(state.fpEditing===id)return `<div class="fp-editor"><label for="fp-note">Why was this wrong? (optional)</label><textarea id="fp-note" maxlength="300" rows="2" placeholder="e.g. host1 to host2 should have been allowed">${escapeHTML(state.fpNote||'')}</textarea><div class="fp-buttons"><button type="button" class="button primary" id="fp-save" data-id="${escapeHTML(id)}">Mark as false positive</button><button type="button" class="text-button" id="fp-cancel">Cancel</button></div></div>`;
  if(mark?.false_positive)return `<div class="fp-mark">${badge('False positive','red')}<span>${escapeHTML(mark.note||'No reason given')} · ${escapeHTML(mark.by||'')} · ${escapeHTML(when(mark.at))}</span><button type="button" class="text-button" data-unfp="${escapeHTML(id)}">Take back</button></div>`;
  return `<button type="button" class="text-button accent" data-fp="${escapeHTML(id)}">Mark as false positive</button>`;}
async function markFalsePositive(id,flag,note=''){
  try{const response=await fetch('/api/logs/feedback',{method:'POST',headers:{'X-CSRF-Token':config.csrf,'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({id,false_positive:String(flag),note})});
    const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||'The mark could not be saved');
    state.fpEditing=null;state.fpNote='';toast(flag?'Marked as a false positive':'False-positive mark taken back');}
  catch(error){toast(error.message);}
  await loadChanges(true,true);}
function logsPage(){
  const top=heading('Logs','False positives you rejected, and every failure: contradictory rules, broken policy rules, DevOps pipeline failures, errors, and AI picks the checks caught.',`<a class="button" href="#/changes">${icon('history')}<span>Change history</span></a>`);
  const l=state.changes?.logs;
  if(!l)return top+(state.changesError?`<div class="inline-error" role="alert">${escapeHTML(state.changesError)}</div>`:'<div class="loading-state">Reading the logs…</div>');
  const n=l.counts||{},filter=state.logFilter||'all',entries=(l.entries||[]).filter(i=>filter==='all'||i.categories.includes(filter));
  const metrics=`<div class="metrics">${metricCard(icon('shield')+' False positives',n.false_positive||0,'Results you rejected',n.false_positive?'bad':'')}${metricCard(icon('flow')+' Contradictory',n.contradictory||0,'Rule 2: conflicts with installed rules',n.contradictory?'bad':'')}${metricCard(icon('events')+' Rules broken',n.rule_broken||0,'Your-words check, live snapshot, rules 1 and 3',n.rule_broken?'bad':'')}${metricCard(icon('history')+' Pipeline failed',n.pipeline||0,`${n.error||0} errors · ${n.ai_retry||0} AI picks caught`,n.pipeline?'bad':'')}</div>`;
  const chips=`<div class="log-filters" role="group" aria-label="Show">${[['all','All',''],...LOG_KINDS].map(([k,t])=>`<button type="button" class="chip ${filter===k?'active':''}" data-log-filter="${k}" aria-pressed="${filter===k}">${escapeHTML(t)} <span class="chip-count">${k==='all'?(l.entries||[]).length:n[k]||0}</span></button>`).join('')}</div>`;
  const tone=Object.fromEntries(LOG_KINDS.map(([k,t,c,one])=>[k,[one,c]]));
  const rows=entries.map(i=>{const key='log-'+i.id;return `<div class="log-row"><div class="log-main"><div class="log-title">“${escapeHTML(i.request||'')}”</div><div class="log-meta">${escapeHTML(when(i.at))}${i.by?' · asked by '+escapeHTML(i.by):''}${i.model?' · '+escapeHTML(i.model):''} · ${escapeHTML((OUTCOMES[i.outcome]||[i.outcome])[0])}${i.jenkins_url?' · '+newTab(i.jenkins_url,'Pipeline #'+i.build):''}</div><div class="log-badges">${i.categories.map(k=>badge(...(tone[k]||[k,'']))).join('')}</div>${i.reasons.length?`<ul class="log-reasons">${i.reasons.map(r=>`<li>${escapeHTML(r)}</li>`).join('')}</ul>`:''}<details class="json-details" id="${escapeHTML(key)}"><summary>Full record</summary><pre data-scroll="${escapeHTML(key)}">${escapeHTML(JSON.stringify(i.record,null,2))}</pre></details></div><div class="log-actions">${fpControl(i.id,i.false_positive)}</div></div>`;}).join('');
  const list=`<section class="panel section-gap"><div class="panel-header"><div><h2>${entries.length} ${entries.length===1?'entry':'entries'}</h2><p class="panel-subtitle">Newest first. Marking a result as a false positive does not change the switches; to undo a change, ask for it on Ask for a change.</p></div></div>${chips}${rows||`<div class="empty-state">${icon('shield')}<h2>Nothing here</h2><p>${filter==='all'?'No failures or false positives yet.':'No entries of this kind.'}</p></div>`}</section>`;
  return top+(state.changesError?`<div class="inline-error" role="alert">${escapeHTML(state.changesError)} Showing the last good data.</div>`:'')+metrics+list;}
function changesPage(){
  if(view()==='logs')return logsPage();
  const asking=view()==='ask',c=state.changes;
  const top=asking?heading('Ask for a change','Type what you want. The AI turns it into switch rules, the policy rules and the DevOps pipeline check them, and a pass waits for your Apply before it reaches the switches.',`<a class="button" href="#/changes">${icon('history')}<span>Change history</span></a>`)
    :heading('Change history','Every change asked for in plain words: what the AI chose, what the policy rules and the DevOps pipeline said, and what reached the switches.',`<a class="button primary" href="#/ask">${icon('plus')}<span>Ask for a change</span></a>`);
  if(!c)return top+(state.changesError?`<div class="inline-error" role="alert">${escapeHTML(state.changesError)}</div>`:'<div class="loading-state">Reading the change history…</div>');
  const notice=state.changesError?`<div class="inline-error" role="alert">${escapeHTML(state.changesError)} Showing the last good data.</div>`:'';
  if(asking)return top+notice+askPanel(c)+approvalPanel(c)+rulesPanel(c.settings||{})+activePanel(c)+`<p class="form-note">${icon('info')} Also from the controller: <code>cd /opt/sdn/b2-intent &amp;&amp; python3 -m tools.intent_change "&lt;request&gt;"</code></p>`;
  const history=c.history||[],activeIds=new Set(Object.keys(c.active||{}));
  const count=(...outcomes)=>history.filter(e=>outcomes.includes(e.outcome)).length,last=history.find(e=>!e.kind||e.kind==='confirm');
  const row=`<div class="metrics">${metricCard(icon('flow')+' Active rules',activeIds.size,'Put on the switches by this pipeline')}${metricCard(icon('shield')+' Pushed to hardware',count('installed','removed'),'Only after the pipeline passed','good')}${metricCard(icon('events')+' Stopped before hardware',count('blocked','rejected'),`${count('rejected')} by policy rules · ${count('blocked')} by the pipeline`,count('blocked','rejected')?'bad':'')}${metricCard(icon('history')+' Last request',last?escapeHTML(new Date(last.at).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})):'—',last?`${escapeHTML(new Date(last.at).toLocaleDateString([],{month:'short',day:'numeric'}))} · ${escapeHTML(last.request)}`:'No requests yet')}</div>`;
  return top+notice+row+`<div class="section-gap">${history.length?history.map(e=>changeEntry(e,activeIds)).join(''):'<section class="panel"><div class="empty-state"><h2>No changes yet</h2></div></section>'}</div>`;
}
function changeEntry(e,activeIds,result=false){
  const waited=e.outcome==='awaiting_approval'?approvalOf(e):null;
  const [text,color]=waited||OUTCOMES[e.outcome]||[e.outcome||'Unknown',''];
  const key=(result?'result-':'change-')+e.id;
  if(e.kind==='setting'){const off=e.rule?!e.enabled:e.settings?.allow_conflicts;return `<section class="panel section-gap"><div class="panel-header"><div><h2>${escapeHTML(e.request)}</h2><p class="panel-subtitle">${escapeHTML(when(e.at))} · changed by ${escapeHTML(e.by||'unknown')}</p></div>${badge(e.rule?(off?'Turned off':'Turned on'):(off?'Rule 2 off':'Rule 2 on'),off?'amber':'green')}</div><div class="flow-summary"><p>${escapeHTML(e.message||'')}</p></div></section>`;}
  if(e.kind==='approval'){const [t,col]=APPROVAL_END[e.outcome]||[e.outcome,''];return `<section class="panel section-gap"><div class="panel-header"><div><h2>“${escapeHTML(e.request)}”</h2><p class="panel-subtitle">${escapeHTML(when(e.at))} · ${escapeHTML(e.by||'unknown')}</p></div>${badge(t,col)}</div><div class="flow-summary"><p>${escapeHTML(e.message||'')}</p></div></section>`;}
  if(e.kind==='inventory')return `<section class="panel section-gap"><div class="panel-header"><div><h2>${escapeHTML(e.request)}</h2><p class="panel-subtitle">${escapeHTML(when(e.at))} · edited by hand, not through the pipeline</p></div>${badge(text,color)}</div><div class="flow-summary"><p>${escapeHTML(e.message)}</p></div></section>`;
  const ai=e.ai||{},ch=e.change||{},p=e.pipeline||{},hw=e.hardware||{},views=ch.switch_view||[],view0=views[0];
  const nAdd=(ch.flows||[]).length,where=[...new Set(views.map(v=>label(v.switch)))].join(', ');
  const ruleLines=views.map((v,i)=>`${views.length>1&&(ch.remove||[]).length&&nAdd?(i<nAdd?'add · ':'remove · '):''}${label(v.switch)} · ${v.rule}`);
  const applied=e.outcome==='installed'||e.outcome==='removed';
  const nOff=(e.policy?.rules_off||(e.policy?.allow_conflicts?['conflicts']:[])).length;
  const policyStep=e.policy?[e.policy.passed?'Policy rules passed'+(nOff?` (${nOff} off)`:''):'Rejected by policy rules',e.policy.passed?'done':'failed']:['policy' in e?'Policy rules':'Before policy rules existed',''];
  const tr=e.truth,retried=(ai.attempts||[]).length>1;
  const steps=[...(tr||'truth' in e?[[tr?`Walker's snapshot ${tr.switches_connected} switches`:'Read the network',tr?'done':'failed']]:[]),[ai.tool?`AI chose ${ai.tool}${retried?' (2nd try)':''}`:'AI made no tool call',ai.tool?'done':ai.model?'failed':''],[ch.operation?'MCP made the flow JSON':'Flow JSON',ch.operation?'done':e.mcp_call?'failed':''],policyStep,[p.build?`Pipeline #${p.build} ${p.passed?'passed':'failed'}`:'DevOps pipeline',p.passed?'done':p.build||p.error?'failed':''],[e.approved_by?`Applied by ${e.approved_by}`:waited?waited[0]:'Your Apply',e.approved_by?'done':waited?(waited[0]==='Applied'?'done':waited[0].startsWith('Waiting')?'active':'failed'):''],[hw.action?`${hw.action==='installed'?'Installed on':'Removed from'} ${where}`:e.outcome==='tested_only'?'Not pushed (test only)':'Hardware',applied?'done':hw.action?'failed':'']];
  const status=waited?waited[2]:e.outcome==='installed'?(activeIds.has(ch.flow_id)?'Active on the switch':'Removed by a later request'):e.outcome==='removed'?'Rule is gone from the switch':e.outcome==='error'&&hw.action?'Sent to the switch, but the read-back check failed':'Switches unchanged';
  const tool=ai.tool?`${ai.tool} ${JSON.stringify(ai.arguments)}`:ai.text?`None. The AI replied: ${ai.text}`:'—';
  const facts=`<div class="gateway-strip change-strip"><span>MCP tool call<strong>${escapeHTML(tool)}</strong></span><span>${views.length>1?`Switch rules (${views.length})`:ch.operation==='remove'?'Rule to remove':'Switch rule'}<strong>${ruleLines.length?ruleLines.map(escapeHTML).join('<br>'):'—'}</strong></span><span>DevOps pipeline<strong>${p.jenkins_url?newTab(p.jenkins_url,'#'+p.build):'—'}${p.summary?' · '+escapeHTML(p.summary):''}</strong></span>${tr?`<span>Network data<strong>Walker's analyst, ${escapeHTML(when(tr.collected_at))} · ${escapeHTML(Object.entries(tr.hosts||{}).map(([h,v])=>`${h} ${v.ip} on ${v.switch} port ${v.port}`).join(', ')||'no hosts')}</strong></span>`:''}<span>Status<strong>${escapeHTML(status)}${e.undo&&activeIds.has(ch.flow_id)?` · to undo ask “${escapeHTML(e.undo)}”`:''}</strong></span></div>`;
  const failed=[...(e.policy?.checks||[]).filter(c=>c.ok===false).map(c=>`${c.title}: ${c.detail}`),...(p.failed_checks||[]).map(f=>`${gateStageLabel(f.stage)}: ${f.check} (${f.detail||''})`)].join('; ');
  const details={you_asked:e.request,asked_by:e.by,network_data:e.truth,ai:{model:ai.resolved_model||ai.model,tool:ai.tool,arguments:ai.arguments,text:ai.text,attempts:ai.attempts},mcp_tool_call:e.mcp_call,policy_rules:e.policy,flow_json:{add:ch.flows,remove:ch.remove},pipeline:p,hardware:e.hardware};
  return `<section class="panel ${result?'':'section-gap'}"><div class="panel-header"><div><h2>“${escapeHTML(e.request)}”</h2><p class="panel-subtitle">${escapeHTML(when(e.at))}${ai.resolved_model?' · '+escapeHTML(ai.resolved_model):''}${e.by?' · asked by '+escapeHTML(e.by):''}${e.kind==='confirm'?' · read-back re-checked':''}</p></div>${badge(text,color)}</div><ol class="stage-strip">${steps.map(([s,mark])=>`<li class="stage ${mark}">${escapeHTML(s)}</li>`).join('')}</ol>${facts}<div class="flow-summary"><p>${escapeHTML(e.message||'')}</p>${failed?`<small>Failed check: ${escapeHTML(failed)}</small>`:''}${result?'':`<div class="fp-slot">${fpControl(e.id,(state.changes?.feedback||{})[e.id])}</div>`}</div><details class="json-details" id="${escapeHTML(key)}"><summary>View the MCP call, flow JSON, policy rules and every pipeline check</summary><pre data-scroll="${escapeHTML(key)}">${escapeHTML(JSON.stringify(details,null,2))}</pre></details></section>`;
}
function combinedNav(){return `<p class="nav-label">NETWORK</p>${nav('trace','path','Trace explorer')}${nav('topology','network','Live topology')}${nav('inventory','server','NSOT inventory')}<p class="nav-label">SERVICES</p>${nav('dhcp','network','DHCP')}${nav('dns','shield','DNS filter')}<p class="nav-label">MONITORING</p>${nav('events','events','Port events')}<a class="nav-link" href="/monitoring/">${icon('chart')}Dashboards</a><p class="nav-label">AI &amp; DEVOPS</p><a class="nav-link" href="/ai">${icon('shield')}AI actions</a><a class="nav-link" href="/analyst">${icon('chart')}AI Analyst</a><a class="nav-link" href="/autopilot">${icon('flow')}Autopilot</a>${nav('pipeline','flow','DevOps pipeline')}${has('changes')?nav('ask','plus','Ask for a change')+nav('changes','history','Change history')+nav('logs','events','Logs'):''}`;}
function renderPlaceholder(){
  const hub=config.workspace==='hub';
  const cards=Object.entries(config.workspaces).filter(([key])=>key!=='hub').map(([key,w])=>`<a class="workspace-card" href="${workspaceURL(w)}"><div class="workspace-card-top"><span class="workspace-initial">${w.name.slice(0,1)}</span>${badge('Workspace ready')}</div><h2>${escapeHTML(w.name)}</h2><p>${escapeHTML(w.app)}</p><span class="card-link">Open workspace ↗</span></a>`).join('');
  $('page').innerHTML=heading(hub?'Team workspace':`${escapeHTML(config.info.name)}’s workspace`,hub?'A shared home for the SDN hardware lab.':'A dedicated space for your part of the lab.')+`<section class="panel placeholder-panel"><div class="placeholder-icon">${icon('plus')}</div><h2>Add your stuff here.</h2><p>${hub?'This space is ready for the combined team interface. Individual applications live in their own workspaces for now.':'Your workspace is ready. Add your application here when it is ready to share with the team.'}</p>${badge(hub?'SHARED WORKSPACE':config.info.app.toUpperCase(),'blue')}</section>${hub?`<div class="section-gap"><div class="page-heading"><h2>Team workspaces</h2></div><div class="cards">${cards}</div></div>`:`<section class="panel note-panel">${icon('grid')}<div><h3>One lab. Separate workspaces.</h3><p>The same sign-in works across all four sites, ready to combine into one interface later.</p></div></section>`}`;
  $('connection-status').innerHTML='<span class="status-dot"></span> Workspace ready';
}
function downloadResult(){if(!state.result)return;const blob=new Blob([JSON.stringify(state.result,null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=`sdn-trace-${Date.now()}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}
async function copyRequest(){const params=new URLSearchParams({src:state.source,dst:state.destination});if(Object.keys(state.packet).length)params.set('packet',JSON.stringify(state.packet));const request=`GET /lab9/trace?${params}`;try{await navigator.clipboard.writeText(request);toast('API request copied');}catch{toast(request);}}
let toastTimer;function toast(message){$('toast').textContent=message;$('toast').hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').hidden=true,3500);}
initShell();load().then(()=>{if(isTrace&&initialParams.get('trace')==='1'&&!state.error)runTrace();});setInterval(()=>{if(isTrace&&state.live&&!document.hidden&&!state.busy)load();},8000);
