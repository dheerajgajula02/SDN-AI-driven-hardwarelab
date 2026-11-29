'use strict';
const config = JSON.parse(document.getElementById('app-config').textContent);
const features = config.features || [];
const has = (feature) => features.includes(feature);
const isTrace = has('trace');
const combined = config.workspace === 'hub';
const initialParams = new URLSearchParams(location.search);
const state = {inventory:null,topology:null,status:null,result:null,error:null,source:initialParams.get('src')||'ovs1',destination:initialParams.get('dst')||'1.1.1.1',search:'',packet:initialParams.has('in_port')?{in_port:initialParams.get('in_port')}:{},packetOpen:initialParams.has('in_port'),busy:false,loading:false,live:true,inspector:null,zoom:1};
state.dns=null;state.dnsError=null;state.pipeline=null;state.pipelineError=null;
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
};
const icon = (name) => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[name] || icons.server}"></path></svg>`;
const names = {ovs1:'OVS 1',ovs2:'OVS 2',arista1:'Arista 1',arista2:'Arista 2',hp1:'HP 1',internet_router:'Gateway',host1:'Host 1',wan:'WAN boundary'};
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
  if(isTrace)$('primary-nav').insertAdjacentHTML('beforeend',`<p class="nav-label">AI OPERATIONS</p><a class="nav-link" href="/ai">${icon('shield')}AI actions</a>`);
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
  window.addEventListener('hashchange',()=>{state.inspector=null;state.zoom=1;render();if(view()==='dns')loadDns();if(view()==='pipeline')loadPipeline();window.scrollTo(0,0);$('sidebar').classList.remove('open');$('menu-button').setAttribute('aria-expanded','false');});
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
async function api(path){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),9000);try{const response=await fetch(path,{headers:{Accept:'application/json'},signal:controller.signal});if(response.status===401){location.href='/login';throw new Error('Sign in to continue');}const data=await response.json();if(!response.ok)throw new Error(data.error||'The request could not be completed');return data;}catch(error){if(error.name==='AbortError')throw new Error('Live data timed out. Try refreshing shortly.');throw error;}finally{clearTimeout(timer);}}
function graphFingerprint(topology){return JSON.stringify((topology?.links||[]).map(e=>[e.a,e.b,e.health]));}
async function load(manual=false){
  if(!isTrace){render();$('connection-status').innerHTML='<span class="status-dot"></span> Workspace ready';return;}
  if(view()==='pipeline'&&has('pipeline'))loadPipeline();
  if(state.loading)return;state.loading=true;$('refresh').disabled=true;
  const previous=graphFingerprint(state.topology);
  try{
    if(!state.inventory){state.inventory=await api('/api/inventory');render();}
    const results=await Promise.all([api('/api/topology'),api('/api/status')]);state.topology=results[0];state.status=results[1];state.error=null;
    const connected=Object.values(state.topology.snapshot.switches).filter(s=>s.connected).length;
    if(view()!=='dhcp')$('connection-status').innerHTML=`<span class="status-dot ${connected<5?'bad':''}"></span> ${connected}/5 switches connected`;
    if(view()==='dns')await loadDns(false);
    render();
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
function render(){
  const focused=document.activeElement?.id;
  const selection=document.activeElement?.tagName==='INPUT'&&typeof document.activeElement.selectionStart==='number'?[document.activeElement.selectionStart,document.activeElement.selectionEnd]:null;
  document.querySelectorAll('[data-view]').forEach(a=>a.classList.toggle('active',a.dataset.view===view()));
  if(!isTrace){renderPlaceholder();return;}
  if(view()==='dhcp'&&has('dhcp')&&window.dhcpRender){window.dhcpRender();return;}
  if(view()==='pipeline'&&has('pipeline')){$('page').innerHTML=pipelinePage();return;}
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
  const actions=`<a class="button" href="/?src=ovs1&amp;dst=1.1.1.1&amp;in_port=2&amp;trace=1">Run ICMP example</a><button class="button" data-action="copy">${icon('copy')}<span>Copy API request</span></button>`;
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
  const statuses={matches:'Matches BFS',drop:'Drop',different_output:'Different output',unverified:'Unverified',not_reached:'Not reached',route_lookup_only:'Route lookup only',endpoint_reached:'Switch endpoint'};
  const output=(name,port)=>{if(port===null||port===undefined)return '—';const interfaceName=Object.entries(state.inventory.switches[name]?.openflow_ports||{}).find(([k,p])=>p===port)?.[0];return `${interfaceName||'Port'} ${port}`;};
  const rows=check.hops.map(h=>{const pipeline=h.pipeline,steps=pipeline?.steps||[];const rules=steps.map(s=>`Table ${s.table_id}: ${s.matched_rule?`priority ${s.matched_rule.priority}, cookie ${s.matched_rule.cookie??'—'}`:'implicit miss / drop'}`).join(' → ');return `<tr><td><strong>${label(h.name)}</strong>${!h.reachable_by_validated_prefix?'<span class="subcell">Earlier hop was not validated</span>':''}</td><td class="mono">${escapeHTML(output(h.name,h.expected_output))}</td><td class="mono">${escapeHTML(output(h.name,h.actual_output))}</td><td>${badge(statuses[h.status]||h.status,h.status==='matches'?'green':h.status==='drop'||h.status==='different_output'?'red':h.status==='unverified'?'amber':'')}</td><td>${escapeHTML(rules||(h.kind==='router'?'Not an OpenFlow switch':h.reason))}${pipeline?.missing_fields?.length?`<span class="subcell">Needed: ${escapeHTML(pipeline.missing_fields.join(', '))}</span>`:''}${h.status==='not_reached'&&h.local_assessment?`<span class="subcell">Conditional local assessment: ${escapeHTML(h.local_assessment)}</span>`:''}</td></tr>`;}).join('');
  const description=issue?`${issue.reason}${issue.missing_fields?.length?' Needed: '+issue.missing_fields.join(', '):''}`:check.reason;
  return `<section class="panel flow-check section-gap" id="flow-check"><div class="panel-header"><div><h2>Flow-rule cross-check</h2><p class="panel-subtitle">Installed OpenFlow tables compared with the existing BFS path</p></div>${badge(check.status==='matches'?'RULES AGREE':check.status==='drop'?'DROP':check.status==='different_output'?'MISMATCH':'UNVERIFIED',color)}</div><div class="flow-summary"><strong>${escapeHTML(titles[check.status]||check.status)}</strong><p>${escapeHTML(description||'')}</p><small>Rule-table model only. Packet delivery is not verified.</small></div>${rows?`<div class="table-wrap"><table><thead><tr><th>Device</th><th>Expected · BFS</th><th>Rule output</th><th>Result</th><th>Matched pipeline</th></tr></thead><tbody>${rows}</tbody></table></div>`:''}<details class="json-details"><summary>View packet model, matched rules and actions</summary><pre>${escapeHTML(JSON.stringify(check,null,2))}</pre></details></section>`;
}
function graphPanel(){return `<section class="panel graph-panel"><div class="panel-header"><div><h2>Physical topology</h2><p class="panel-subtitle">Select a device to inspect its inventory.</p></div><div class="panel-header-right"><label class="live-toggle"><input id="live-refresh" type="checkbox" ${state.live?'checked':''}> Live refresh</label>${badge('DATA PLANE')}</div></div><div class="graph-toolbar"><div class="legend"><span><i class="legend-line active"></i> Calculated path</span><span><i class="legend-line"></i> Available</span><span><i class="legend-line standby"></i> Standby</span><span><i class="legend-line down"></i> Down</span></div><div class="graph-controls"><button class="icon-button" data-action="zoom-out" aria-label="Zoom out">−</button><button class="icon-button" data-action="zoom-reset" aria-label="Reset zoom">⌾</button><button class="icon-button" data-action="zoom-in" aria-label="Zoom in">+</button></div></div><div class="graph-scroll"><svg class="topology-svg" id="topology-svg" viewBox="0 0 1330 450" role="img" aria-label="Physical SDN topology and current calculated path"></svg></div><div id="node-inspector"></div><div class="graph-foot"><span>Updated ${formatTime(state.topology?.snapshot.finished_at)} · management interfaces excluded</span><span>Auto refresh every 8s</span></div></section>`;}
function svgElement(name,attributes={},text){const e=document.createElementNS('http://www.w3.org/2000/svg',name);for(const [k,v]of Object.entries(attributes))e.setAttribute(k,String(v));if(text!==undefined)e.textContent=text;return e;}
function renderGraph(){
  const svg=$('topology-svg');if(!svg||!state.inventory)return;
  svg.replaceChildren();
  const positions={host1:[100,235],ovs1:[300,235],arista1:[490,100],hp1:[745,100],ovs2:[745,330],arista2:[970,330],internet_router:[1190,330],wan:[1190,100]};
  const route=state.result?.links||[];
  const key=(a,b)=>[a,b].sort().join('|');
  const highlighted=new Set(route.map(e=>key(e.a,e.b)));
  const edges=[...(state.topology?.links||[])];
  const host=state.inventory.hosts.host1;
  if(host)edges.push({a:'host1',b:host.attachment.switch,a_interface:'',b_interface:host.attachment.interface,health:host.ip?'unknown':'unknown',standby:false});
  edges.push({a:state.inventory.router.name,b:'wan',a_interface:state.inventory.router.wan_interface,b_interface:'WAN',health:state.topology?.snapshot.router.interfaces?.[state.inventory.router.wan_interface]?.up?'up':'unknown'});
  for(const edge of edges){
    const a=positions[edge.a],b=positions[edge.b];if(!a||!b)continue;
    const active=highlighted.has(key(edge.a,edge.b))||(edge.b==='wan'&&state.result?.status==='boundary_reached');
    const classes=['graph-link',edge.standby?'standby':'',edge.health,active?'highlight flow':''].filter(Boolean).join(' ');
    const line=svgElement('line',{x1:a[0],y1:a[1],x2:b[0],y2:b[1],class:classes});
    line.appendChild(svgElement('title',{},`${edge.a} ${edge.a_interface} ↔ ${edge.b} ${edge.b_interface}: ${edge.health}`));svg.appendChild(line);
    let text=edge.b==='wan'?'Upstream untraced':edge.a==='host1'?'Awaiting host':`${edge.a_interface.replace('Ethernet','Et')} ↔ ${edge.b_interface.replace('Ethernet','Et')}`;
    const x=(a[0]+b[0])/2+(a[0]===b[0]?15:0),y=(a[1]+b[1])/2-10;
    svg.appendChild(svgElement('text',{x,y,'text-anchor':a[0]===b[0]?'start':'middle',class:'link-label'+(active?' highlight':'')},text));
  }
  const selected=new Set(state.result?.nodes||[]);if(state.result?.status==='boundary_reached')selected.add('wan');
  for(const [name,position]of Object.entries(positions)){
    const sw=state.inventory.switches[name],isRouter=name===state.inventory.router.name,pending=name==='host1'&&!host?.ip;
    const connected=sw?state.topology?.snapshot.switches[name]?.connected:isRouter?!state.topology?.snapshot.router.error:!pending;
    const group=svgElement('g',{class:`node ${selected.has(name)?'active':''} ${pending?'pending':''}`,transform:`translate(${position[0]-65},${position[1]-31})`,tabindex:'0',role:'button','aria-label':`Inspect ${label(name)}`});
    group.appendChild(svgElement('rect',{x:0,y:0,width:130,height:62,rx:8}));
    group.appendChild(svgElement('circle',{cx:118,cy:12,r:3,class:`node-led ${pending?'pending':connected?'':'down'}`}));
    group.appendChild(svgElement('path',{d:sw?'M13 15h17v6H13zm0 9h17v6H13zM16 18h1m3 0h1m-5 9h1m3 0h1':isRouter||name==='wan'?'M13 22h19m-5-5 5 5-5 5M18 15v14':'M13 14h20v14H13zm10 14v5m-6 0h12',class:'node-icon'}));
    group.appendChild(svgElement('text',{x:41,y:25,class:'node-label'},label(name)));
    const detail=sw?'OpenFlow 1.3':isRouter?state.inventory.router.lan_ip:name==='wan'?'External boundary':pending?'Not connected':host.ip;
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
  const fields=sw?{'Management IP':sw.mgmt_ip,'DPID':sw.dpid,'Data interfaces':sw.data_interfaces.join(', ')}:name===r.name?{'LAN interface':`${r.data_interface} · ${r.lan_ip}`,'WAN interface':`${r.wan_interface} · ${r.wan_ip}`,'Management IP':r.mgmt_ip}:name==='host1'?{'Attachment':`${state.inventory.hosts.host1.attachment.switch} / ${state.inventory.hosts.host1.attachment.interface}`,'IP address':state.inventory.hosts.host1.ip||'Pending','MAC':state.inventory.hosts.host1.mac||'Pending'}:{'Boundary':'Upstream devices are not traced','Reachability':'Not tested'};
  target.innerHTML=`<div class="inspector"><div class="inspector-top"><h3>${label(name)}</h3><button class="text-button" data-action="close-inspector" aria-label="Close device details">✕</button></div><div class="inspector-grid">${Object.entries(fields).map(([k,v])=>`<span>${escapeHTML(k)}<strong>${escapeHTML(v)}</strong></span>`).join('')}</div></div>`;
}
async function runTrace(quiet=false){
  if(state.busy)return;
  if($('source'))state.source=$('source').value;
  if($('destination'))state.destination=$('destination').value.trim();
  if(!state.destination){$('destination')?.focus();return;}
  state.busy=true;state.error=null;
  const button=$('run-trace');if(button){button.disabled=true;button.textContent='Tracing…';}
  try{const params=new URLSearchParams({src:state.source,dst:state.destination});if(Object.keys(state.packet).length)params.set('packet',JSON.stringify(state.packet));state.result=await api('/api/trace?'+params);state.inspector=null;}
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
  return heading('NSOT inventory','The shared map of devices, interfaces, and physical connections.')+metrics()+deviceTable(true)+`<section class="panel"><div class="panel-header"><h2>Gateway and controller</h2>${badge('PHYSICAL LAB')}</div><div class="table-wrap"><table><thead><tr><th>Device</th><th>Management IP</th><th>Data / service interfaces</th><th>Attachment</th></tr></thead><tbody><tr><td>Internet router</td><td class="mono">${escapeHTML(r.mgmt_ip)}</td><td class="mono">${escapeHTML(r.data_interface)} · ${escapeHTML(r.lan_ip)}<span class="subcell">${escapeHTML(r.wan_interface)} · ${escapeHTML(r.wan_ip)}</span></td><td>${label(r.attachment.switch)} · ${escapeHTML(r.attachment.interface)}</td></tr><tr><td>Ryu controller</td><td class="mono">${escapeHTML(n.controller.ip)}</td><td>OpenFlow ${n.controller.openflow_version}<span class="subcell">OpenFlow ${n.controller.openflow_port} · REST ${n.controller.rest_port}</span></td><td>Management network</td></tr><tr><td>Host 1</td><td>Pending</td><td>${escapeHTML(n.hosts.host1.attachment.interface)}<span class="subcell">No physical host connected</span></td><td>${label(n.hosts.host1.attachment.switch)}</td></tr></tbody></table></div></section><section class="panel"><div class="panel-header"><h2>Protected traffic requirements</h2>${badge('NOT INSTALLED','amber')}</div><div class="table-wrap"><table><thead><tr><th>Traffic</th><th>Ports</th><th>Requirement</th></tr></thead><tbody><tr><td>Management</td><td class="mono">22 · 6653 · 8080</td><td>Management interfaces stay outside the OpenFlow data graph.</td></tr><tr><td>DNS</td><td class="mono">TCP / UDP 53</td><td>Future forwarding policies must preserve request and reply traffic.</td></tr><tr><td>DHCP</td><td class="mono">UDP 67 / 68</td><td>Future forwarding policies must preserve lease traffic.</td></tr></tbody></table></div><details class="json-details"><summary>View inventory JSON</summary><pre>${escapeHTML(JSON.stringify(n,null,2))}</pre></details></section>`;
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
    return `<tr><td class="mono">${newTab(r.links.build,'#'+r.build)}</td><td class="cell-wrap">${escapeHTML(r.candidate?.name||'—')}${r.candidate?`<span class="subcell">${r.candidate.flows} flow${r.candidate.flows===1?'':'s'}</span>`:''}</td><td>${result}<span class="subcell">${escapeHTML(r.summary||'')}</span></td><td class="cell-wrap">${outcome}</td><td>${escapeHTML(when(r.started_at))}<span class="subcell">${r.duration_s!=null?Math.round(r.duration_s)+' s':''}</span></td><td>${newTab(r.links.console,'Console')}${r.status==='finished'?' · '+newTab(r.links.report,'Report'):''}</td></tr>`;}).join('');
  const table=`<section class="panel section-gap"><div class="panel-header"><div><h2>Recent validations</h2><p class="panel-subtitle">Newest first · links open in Jenkins</p></div>${badge(runs.length+' RUNS')}</div>${runs.length?`<div class="table-wrap"><table><thead><tr><th>Build</th><th>Candidate</th><th>Result</th><th>Outcome</th><th>Started</th><th>Logs</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<div class="empty-state"><h2>No validations yet</h2></div>'}</section>`;
  const submit=`<section class="panel section-gap"><div class="panel-header"><div><h2>Submit a change</h2><p class="panel-subtitle">Teammates and the AI analyst send candidate flows to the gate API over NetBird.</p></div>${badge('REST')}</div><div class="panel-body"><pre class="code-block">curl -X POST -H 'Content-Type: application/json' --data-binary @change.json ${escapeHTML(p.validate_api)}</pre><div class="form-note">${icon('info')} The reply says whether it passed, which checks failed, and links to the build. A pass only allows human (B2) approval; the pipeline never writes to the physical switches.</div></div></section>`;
  return top+notice+row+strip+table+submit;
}
function combinedNav(){return `<p class="nav-label">NETWORK</p>${nav('trace','path','Trace explorer')}${nav('topology','network','Live topology')}${nav('inventory','server','NSOT inventory')}<p class="nav-label">SERVICES</p>${nav('dhcp','network','DHCP')}${nav('dns','shield','DNS filter')}<p class="nav-label">MONITORING</p>${nav('events','events','Port events')}<a class="nav-link" href="/monitoring/">${icon('chart')}Dashboards</a><p class="nav-label">AI &amp; DEVOPS</p><a class="nav-link" href="/ai">${icon('shield')}AI actions</a>${nav('pipeline','flow','DevOps pipeline')}`;}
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
