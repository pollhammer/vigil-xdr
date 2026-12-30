'use strict';
window.ManPollResponse=(()=>{
const e=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let live=false,connected=false,callbacks={},active=null,error='',timer,auth=null,setupRequired=false,setupOpen=false,ready=false,generation=0,demoLoggedIn=false,agentSetup=null,activeDevice=null,deviceTab='overview',deviceQuery='',devicePlatform='all',deviceStatus='all',deviceSort='name';
let current={agents:[
{id:'WS-FIN-023',label:'Finance Workstation',platform:'Windows',last_seen:0,online:true,mode:'dry_run',isolation:'normal',auto:0,auto_allowed:true},
{id:'EDGE-GW-02',label:'Linux Gateway',platform:'Linux',last_seen:0,online:true,mode:'dry_run',isolation:'normal',auto:0,auto_allowed:true},
{id:'AGENT-RAG-07',label:'KI Agent Host',platform:'Linux',last_seen:0,online:true,mode:'dry_run',isolation:'normal',auto:0,auto_allowed:true},
{id:'MAC-DESIGN-01',label:'MacBook Design',platform:'macOS',last_seen:0,online:true,mode:'dry_run',isolation:'normal',auto:0,auto_allowed:false}
].map((a,i)=>({...a,zone_id:ManPollZones.demoZone(a.id),isolation_supported:a.platform!=='macOS',diagnostics:{version:'0.9',cpu_pct:[24,38,64,16][i],memory_pct:[59,43,76,51][i],disk_pct:[48,64,35,62][i],process_count:[127,89,101,142][i],processes:[{pid:1240,name:a.platform==='Windows'?'explorer.exe':a.platform==='macOS'?'Finder':'systemd',cpu_pct:1.2,memory_pct:2.5},{pid:2381,name:'manpoll-agent',cpu_pct:.8,memory_pct:1.1},{pid:3122,name:a.platform==='Windows'?'msedge.exe':a.platform==='macOS'?'Safari':'python3',cpu_pct:17.3,memory_pct:9.2}],scanner:a.platform==='Windows'?'Microsoft Defender':'ClamAV',remediation_ready:a.platform!=='Windows',remediation_auto_allowed:a.platform!=='Windows',inventory:{os:a.platform,architecture:'x64',hostname:a.label,cores:8,uptime_seconds:10840,services:[{name:'Vigilyn Agent',status:'running'},{name:'Systemdienst',status:'running'}]},...(i===1?{last_scan:{status:'scan_detected',detail:'Simulierter Scannerfund im Testbereich'}}:{}),service_mode:true,integrity:'match',transport:'demo'}})),commands:[],audit:[],events:[]};
const pretty={normal:'Verbunden',isolated:'Isoliert (Agent gemeldet)',simulated:'Isolation simuliert',unknown:'Unbekannt',queued:'Wartet',dispatched:'Gesendet',applied:'Angewendet (Agent gemeldet)',released:'Freigegeben',failed:'Fehlgeschlagen',expired:'Abgelaufen',rejected:'Abgelehnt',cancelled:'Storniert',healthy:'Erreichbar',running:'Scan läuft',scan_clean:'Keine Funde im Scanbereich',scan_detected:'Fund gemeldet',scan_failed:'Scan fehlgeschlagen',scan_requested:'Scan angefordert',scan_unavailable:'Scanner nicht verfügbar',scan_cancelled:'Scan abgebrochen',quarantine_reported:'Quarantäne gemeldet',quarantine_failed:'Quarantäne nicht bestätigt'};
const actionLabel={isolate:'Netzwerk isolieren',release:'Isolation aufheben',health:'Gerät prüfen',diagnostics:'Gerätedaten aktualisieren',scan_quick:'Virenscan starten',inventory:'Systeminventar abrufen',scan_cancel:'Scan abbrechen',quarantine:'Fund quarantänisieren'};
const fmt=t=>t?new Date(t*1000).toLocaleString('de-DE',{dateStyle:'short',timeStyle:'short'}):'Simulation';
const allowed=a=>ManPollZones.can(a.zone_id||ManPollZones.demoZone(a.id),"respond");
const scopeAgents=()=>ManPollZones.filter(current.agents.map(a=>live?a:Object.assign(a,{zone_id:ManPollZones.demoZone(a.id)})));
const scoped=()=>({...current,agents:scopeAgents(),commands:ManPollZones.filter(current.commands),events:ManPollZones.filter(current.events)});
const isoSupported=a=>a.isolation_supported!==false&&['Windows','Linux'].includes(a.platform);
const fmtPct=v=>typeof v==='number'?v.toFixed(0)+' %':'–';
const meter=(label,v)=>'<div class="device-meter"><div><span>'+label+'</span><strong>'+fmtPct(v)+'</strong></div><div class="device-track"><span style="width:'+Math.max(0,Math.min(100,Number(v)||0))+'%"></span></div></div>';
const connectionLabel=d=>d?.transport==='pq-hybrid'?'Quantum-Safe TLS':d?.transport==='tls'?'TLS (klassisch)':d?.transport==='local-test'?'Lokaler Test':d?.transport==='demo'?'Demo':'Keine Meldung';
function filteredDevices(agents){
 const q=deviceQuery.trim().toLowerCase();
 return agents.filter(a=>(devicePlatform==='all'||a.platform===devicePlatform)&&(deviceStatus==='all'||(deviceStatus==='online'?a.online:deviceStatus==='offline'?!a.online:deviceStatus==='isolated'?['isolated','simulated'].includes(a.isolation):deviceStatus==='detected'?a.diagnostics?.last_scan?.status==='scan_detected':false))&&(!q||[a.label,a.id,a.platform,ManPollZones.name(a.zone_id)].join(' ').toLowerCase().includes(q))).sort((a,b)=>deviceSort==='last'?(b.last_seen||0)-(a.last_seen||0):deviceSort==='cpu'?(b.diagnostics?.cpu_pct??-1)-(a.diagnostics?.cpu_pct??-1):(a.label||a.id).localeCompare(b.label||b.id))
}
function deviceRows(agents){return filteredDevices(agents).map(a=>{const d=a.diagnostics||{},hasFind=d.last_scan?.status==='scan_detected';return '<tr class="device-row" data-device-row="'+e(a.id)+'" tabindex="0" role="button" aria-label="'+e(a.label||a.id)+' öffnen"><td data-label="Gerät"><div class="device-name"><span class="device-platform-icon">'+(a.platform==='Windows'?'WIN':a.platform==='macOS'?'MAC':a.platform==='Android'?'AND':'LIN')+'</span><div><strong>'+e(a.label||a.id)+'</strong><small>'+e(a.id)+'</small></div></div></td><td data-label="Zone">'+e(ManPollZones.name(a.zone_id))+'</td><td data-label="System">'+e(a.platform)+'</td><td data-label="Status"><span class="device-status '+(a.online?'online':'offline')+'"><i></i>'+ (a.online?'Online':'Offline')+'</span>'+(hasFind?'<span class="device-alert">Fund</span>':a.isolation==='isolated'||a.isolation==='simulated'?'<span class="device-alert">Isoliert</span>':'')+'</td><td data-label="CPU">'+fmtPct(d.cpu_pct)+'</td><td data-label="RAM">'+fmtPct(d.memory_pct)+'</td><td data-label="Verbindung">'+e(connectionLabel(d))+'</td><td data-label="Letzter Kontakt">'+fmt(a.last_seen)+'</td><td class="device-row-arrow" aria-hidden="true">›</td></tr>'}).join('')||'<tr><td colspan="9" class="empty">Keine passenden Geräte.</td></tr>'}
function deviceList(agents){
 const sel=(id,options,value,label)=>'<label class="device-filter"><span>'+label+'</span><select id="'+id+'" aria-label="'+label+'">'+options.map(([v,t])=>'<option value="'+e(v)+'" '+(v===value?'selected':'')+'>'+e(t)+'</option>').join('')+'</select></label>';
 return '<section class="panel table-panel device-list"><div class="device-toolbar"><div><h2>Geräteübersicht</h2><p id="deviceCount">'+filteredDevices(agents).length+' von '+agents.length+' Geräten</p></div><div class="device-filters"><label class="device-filter device-search"><span>Gerät suchen</span><input id="deviceSearch" type="search" value="'+e(deviceQuery)+'" placeholder="Name, ID, Zone …" aria-label="Gerät suchen"></label>'+sel('devicePlatform',[['all','Alle Systeme'],['Windows','Windows'],['Linux','Linux'],['macOS','macOS'],['Android','Android']],devicePlatform,'System')+sel('deviceStatus',[['all','Alle Status'],['online','Online'],['offline','Offline'],['detected','Fund gemeldet'],['isolated','Isoliert']],deviceStatus,'Status')+sel('deviceSort',[['name','Name A–Z'],['last','Letzter Kontakt'],['cpu','CPU-Auslastung']],deviceSort,'Sortierung')+'</div></div><div class="table-scroll"><table class="device-table"><thead><tr><th>Gerät</th><th>Zone</th><th>System</th><th>Status</th><th>CPU</th><th>RAM</th><th>Verbindung</th><th>Letzter Kontakt</th><th></th></tr></thead><tbody id="deviceRows">'+deviceRows(agents)+'</tbody></table></div></section>'
}
function updateDeviceList(){const rows=document.getElementById('deviceRows');if(!rows)return;const agents=scopeAgents();rows.innerHTML=deviceRows(agents);document.getElementById('deviceCount').textContent=filteredDevices(agents).length+' von '+agents.length+' Geräten'}
const wipeMode=()=>live?(current.wipe_policy||'dual'):ManPollDemo.state.wipePolicy;
function policyDialog(){
 if(locked()||!ManPollZones.session()?.owner)return;wipeTarget=null;
 document.getElementById('wipeDetail').innerHTML='<div class="dialog-head"><h2>Remote-Wipe-Richtlinie</h2><button class="icon-button" data-wipe-close aria-label="Schließen">×</button></div><p>Die Einstellung gilt für neue Anträge aller Zonen. Das Wipe-Recht und die Geräte-ID-Bestätigung sind immer erforderlich.</p><form id="wipePolicyForm"><label class="permission-option"><input name="wipeMode" type="radio" value="dual" '+(wipeMode()==='dual'?'checked':'')+'><span><strong>Vier-Augen-Prinzip</strong><small>Ein zweiter berechtigter Administrator gibt frei.</small></span></label><label class="permission-option"><input name="wipeMode" type="radio" value="single" '+(wipeMode()==='single'?'checked':'')+'><span><strong>Einzelbestätigung</strong><small>Ein berechtigter Benutzer bestätigt und dokumentiert die Freigabe selbst.</small></span></label><label class="field-label" for="wipePolicyPassword">Aktuelles Administratorkennwort</label><input id="wipePolicyPassword" class="resp-field" type="password" autocomplete="current-password" maxlength="128" required><p class="zone-error" id="wipePolicyError" role="alert"></p><div class="dialog-actions"><button type="button" class="button secondary" data-wipe-close>Abbrechen</button><button type="submit" class="button primary">Speichern</button></div></form>';
 document.getElementById('wipeDialog').showModal()
}
async function submitWipePolicy(ev){
 if(ev.target.id!=='wipePolicyForm')return;ev.preventDefault();const p=ManPollZones.session(),b=ev.target.querySelector('button[type=submit]');if(!p?.owner||b.disabled)return;b.disabled=true;
 try{const mode=ev.target.querySelector('input[name=wipeMode]:checked')?.value,password=document.getElementById('wipePolicyPassword').value;if(!['dual','single'].includes(mode))throw Error('Richtlinie wählen');if(live)await request('/api/admin/wipe/policy',{mode,password});else{await ManPollDemo.login(p.username,password);if(ManPollZones.session()?.id!==p.id)throw Error('Sitzung geändert');ManPollDemo.state.wipePolicy=mode;ManPollDemo.save()}closeWipe();if(live)await refresh();else callbacks.redraw();callbacks.toast('Wipe-Richtlinie gespeichert')}catch(err){const el=document.getElementById('wipePolicyError');if(el)el.textContent=err.message}finally{const pw=document.getElementById('wipePolicyPassword');if(pw)pw.value='';if(b.isConnected)b.disabled=false}
}
const wipeLabel={pending:'Wartet auf Freigabe',approved:'Freigegeben · externe Übergabe nötig',cancelled:'Storniert',expired:'Abgelaufen',invalidated:'Durch Zonenwechsel ungültig'};
let wipeTarget=null;
const canWipe=a=>!!a&&ManPollZones.can(a.zone_id,'wipe');
function wipeRows(a){
 const list=live?(current.wipe_requests||[]):ManPollDemo.state.wipes;
 return list.filter(w=>w.agent===a.id&&w.zone_id===a.zone_id&&canWipe(a)).map(w=>!live&&['pending','approved'].includes(w.status)&&w.expires<=Date.now()/1000?{...w,status:'expired'}:w).sort((a,b)=>b.created-a.created)
}
function wipeSection(a){
 if(!canWipe(a))return '';
 const p=ManPollZones.session(),rows=wipeRows(a),active=rows.find(w=>['pending','approved'].includes(w.status));
 const manager=ManPollZones.can(a.zone_id,'manage');
 return '<section class="device-detail-section destructive-section" data-device-section="actions"><div class="panel-head"><div><h3>Remote-Wipe</h3><p>Löschfreigabe · '+(wipeMode()==='single'?'Einzelbestätigung':'Vier-Augen-Prinzip')+'</p></div>'+(!active?'<button class="button danger" data-wipe-op="request" data-wipe-agent="'+e(a.id)+'">Löschantrag erstellen</button>':'')+'</div><p class="install-muted">Der Antrag wird protokolliert. '+(live?'Es ist derzeit kein MDM-Anbieter verbunden; er wird nicht als Agentenbefehl ausgeführt.':'In der Vorschau wird niemals ein Gerät gelöscht.')+'</p>'+
 (rows.length?'<div class="wipe-list">'+rows.slice(0,5).map(w=>'<div class="wipe-row"><div><span class="tag '+(['pending','approved'].includes(w.status)?'warn':'')+'">'+e(wipeLabel[w.status])+'</span><strong>'+e(w.reason)+'</strong><small>'+fmt(w.created)+' · gültig bis '+fmt(w.expires)+'</small></div><div class="actions">'+(w.status==='pending'&&manager&&p.id!==w.requester?'<button class="button danger" data-wipe-op="approve" data-wipe-agent="'+e(a.id)+'" data-wipe-id="'+e(w.id)+'">Freigabe prüfen</button>':'')+(['pending','approved'].includes(w.status)&&(p.id===w.requester||manager)?'<button class="button secondary" data-wipe-op="cancel" data-wipe-agent="'+e(a.id)+'" data-wipe-id="'+e(w.id)+'">Stornieren</button>':'')+'</div></div>').join('')+'</div>':'<p class="empty">Keine Löschanträge.</p>')+'</section>'
}
function closeDevice(){activeDevice=null;active=null;const d=document.getElementById('responseDialog');if(d?.open)d.close();const content=document.getElementById('responseDetail');if(content)content.innerHTML=''}
function closeWipe(){const dlg=document.getElementById('wipeDialog');if(dlg?.open)dlg.close();const root=document.getElementById('wipeDetail');if(root)root.innerHTML='';wipeTarget=null}
function openWipe(op,aid,rid){
 const a=scopeAgents().find(x=>x.id===aid),p=ManPollZones.session();if(locked()||!canWipe(a)||!p)return;
 const w=wipeRows(a).find(x=>x.id===rid),managed=ManPollZones.can(a.zone_id,'manage');
 if(op==='request'&&wipeRows(a).some(x=>['pending','approved'].includes(x.status)))return;
 if(op==='approve'&&(!w||w.status!=='pending'||!managed||w.requester===p.id))return;
 if(op==='cancel'&&(!w||!['pending','approved'].includes(w.status)||(!managed&&w.requester!==p.id)))return;
 wipeTarget={op,aid,rid};
 const title=op==='request'?(wipeMode()==='single'?'Remote-Wipe frei geben':'Remote-Wipe beantragen'):op==='approve'?'Löschantrag freigeben':'Löschantrag stornieren';
 document.getElementById('wipeDetail').innerHTML='<div class="dialog-head"><div><h2>'+title+'</h2><p>'+e(a.label||a.id)+' · '+e(a.platform)+' · '+e(ManPollZones.name(a.zone_id))+'</p></div><button class="icon-button" data-wipe-close aria-label="Schließen">×</button></div><div class="resp-confirm"><strong>Keine direkte Löschung.</strong> '+(op==='cancel'?'Die Freigabe wird aufgehoben. Bereits außerhalb von Vigilyn ausgeführte Maßnahmen werden dadurch nicht rückgängig gemacht.':'Eine tatsächliche Löschung ist nicht rückgängig zu machen. Diese Version dokumentiert nur die Freigabe für eine spätere autorisierte MDM-Übergabe. Es werden keine Daten entfernt.')+'</div>'+
 '<form id="wipeForm">'+(op==='request'?'<label class="field-label" for="wipeReason">Begründung</label><textarea id="wipeReason" class="resp-field" minlength="8" maxlength="500" required placeholder="z. B. Gerät als gestohlen gemeldet"></textarea><label class="check-line"><input id="wipeAuthorized" type="checkbox" required> Ich bin zur Löschung dieses verwalteten Geräts berechtigt.</label>':w?'<p><strong>Begründung:</strong> '+e(w.reason)+'</p>':'')+
 (op!=='cancel'?'<label class="field-label" for="wipeConfirm">Geräte-ID zur Bestätigung: <code>'+e(a.id)+'</code></label><input id="wipeConfirm" class="resp-field" autocomplete="off" required>':'')+
 '<label class="field-label" for="wipePassword">Dein aktuelles Kennwort</label><input id="wipePassword" class="resp-field" type="password" maxlength="128" autocomplete="current-password" required><p class="zone-error" id="wipeError" role="alert"></p><div class="dialog-actions"><button type="button" class="button secondary" data-wipe-close>Abbrechen</button><button type="submit" class="button danger">'+(op==='request'?(wipeMode()==='single'?'Freigabe dokumentieren':'Antrag stellen'):op==='approve'?'Freigabe dokumentieren':'Stornierung bestätigen')+'</button></div></form>';
 document.getElementById('wipeDialog').showModal()
}
async function submitWipe(ev){
 if(ev.target.id!=='wipeForm')return;ev.preventDefault();
 const b=ev.target.querySelector('button[type=submit]'),target=wipeTarget;if(!target||b.disabled)return;b.disabled=true;
 const {op,aid,rid}=target,a=scopeAgents().find(x=>x.id===aid),p=ManPollZones.session(),value=id=>document.getElementById(id)?.value;
 try{
  if(locked()||!canWipe(a)||!p)throw Error('Keine Remote-Wipe-Berechtigung');
  const body={agent:aid,id:rid,reason:value('wipeReason'),authorized:document.getElementById('wipeAuthorized')?.checked===true,confirm:value('wipeConfirm'),password:value('wipePassword')};
  if(op!=='cancel'&&body.confirm!==aid)throw Error('Geräte-ID stimmt nicht überein');
  if(op==='request'&&(!body.authorized||!body.reason||body.reason.trim().length<8))throw Error('Begründung und Berechtigung bestätigen');
  if(live){await request('/api/admin/wipe/'+op,body)}
  else{
   await ManPollDemo.login(p.username,body.password);
   if(wipeTarget!==target||locked()||ManPollZones.session()?.id!==p.id||!canWipe(a))throw Error('Sitzung geändert');
   const now=Math.floor(Date.now()/1000),list=ManPollDemo.state.wipes;
   for(const w of list)if(['pending','approved'].includes(w.status)&&w.expires<=now)w.status='expired';
   if(op==='request'){
    if(wipeRows(a).some(w=>['pending','approved'].includes(w.status)))throw Error('Ein Antrag ist bereits offen');
    list.push({id:crypto.randomUUID?.()||String(Date.now()),agent:aid,zone_id:a.zone_id,requester:p.id,reason:body.reason.trim().slice(0,500),created:now,expires:now+1800,status:wipeMode()==='single'?'approved':'pending',approver:wipeMode()==='single'?p.id:''});
   }else{
    const w=list.find(w=>w.id===rid&&w.agent===aid&&w.zone_id===a.zone_id),manager=ManPollZones.can(a.zone_id,'manage');
    if(!w||!['pending','approved'].includes(w.status))throw Error('Antrag nicht mehr verfügbar');
    if(op==='approve'){if(w.status!=='pending'||!manager||w.requester===p.id||!ManPollZones.demoUserCan(w.requester,a.zone_id,'wipe'))throw Error('Separate berechtigte Freigabe erforderlich');w.status='approved';w.approver=p.id}
    else{if(w.requester!==p.id&&!manager)throw Error('Keine Berechtigung');w.status='cancelled'}
   }
   ManPollDemo.save()
  }
  closeWipe();if(live)await refresh();else if(activeDevice)openDevice(activeDevice);
  callbacks.toast(op==='approve'?'Freigabe dokumentiert – keine Löschung ausgeführt':op==='cancel'?'Antrag storniert':'Löschantrag dokumentiert');
 }catch(err){const el=document.getElementById('wipeError');if(el)el.textContent=err.message}finally{const pass=document.getElementById('wipePassword');if(pass)pass.value='';if(b.isConnected)b.disabled=false}
}
const supportsNew=a=>!live||Number(a.diagnostics?.version)>=0.9;
const deviceTabs=[['overview','Übersicht'],['system','System & Dienste'],['actions','Maßnahmen'],['history','Verlauf']];
function setDeviceTab(tab){if(!deviceTabs.some(x=>x[0]===tab))return;deviceTab=tab;const d=document.getElementById('responseDetail');d.dataset.deviceTab=tab;d.querySelectorAll('[data-device-tab]').forEach(b=>b.setAttribute('aria-selected',String(b.dataset.deviceTab===tab)))}
function inventorySection(a,may){const inv=a.diagnostics?.inventory;return '<section class="device-detail-section" data-device-section="system"><div class="panel-head"><div><h3>Systeminventar</h3><p>Systeminformationen und sichtbare Dienste</p></div>'+(may&&supportsNew(a)?'<button class="button secondary" data-response-action="inventory" data-agent="'+e(a.id)+'">Inventar abrufen</button>':'')+'</div>'+(inv?'<div class="kv">'+[['Host',inv.hostname],['Betriebssystem',inv.os],['Architektur',inv.architecture],['CPU-Kerne',inv.cores],['Laufzeit',inv.uptime_seconds!=null?Math.floor(inv.uptime_seconds/60)+' min':'–'],['Python',inv.python]].map(([k,v])=>'<div><small>'+k+'</small><b>'+e(v??'–')+'</b></div>').join('')+'</div><h3 style="margin-top:16px">Dienste</h3><div class="table-scroll device-process-table"><table><thead><tr><th>Dienst</th><th>Status</th></tr></thead><tbody>'+ (inv.services||[]).map(x=>'<tr><td>'+e(x.name)+'</td><td>'+e(x.status)+'</td></tr>').join('')+'</tbody></table>'+(!(inv.services||[]).length?'<p class="empty">Keine Dienste gemeldet.</p>':'')+'</div>':'<p class="empty">Noch kein Inventar abgerufen.</p>')+'</section>'}
function remoteSection(a,may){
 const d=a.diagnostics||{},scan=current.commands.find(c=>c.agent===a.id&&['scan_quick','quarantine'].includes(c.action)),busy=scan&&['queued','dispatched','running'].includes(scan.status),fresh=d.last_scan?.status==='scan_detected';
 const b=(action,label,cls='secondary',disabled=false)=>'<button class="button '+cls+'" data-response-action="'+action+'" data-agent="'+e(a.id)+'" '+(disabled?'disabled':'')+'>'+label+'</button>';
 return '<section class="device-detail-section" data-device-section="actions"><div class="panel-head"><div><h3>Netzwerk & Schutz</h3><p>Nur fest definierte Aktionen · kein Remote-Terminal</p></div></div><div class="remote-actions">'+(may?b('health','Verbindung prüfen')+(isoSupported(a)?b('isolate','Gerät isolieren','danger',a.isolation!=='normal')+b('release','Isolation aufheben','secondary',a.isolation==='normal'): ''):'<p>Nur Ansicht.</p>')+'</div>'+(may&&isoSupported(a)?'<div class="policy-line"><div><strong>Automatische Isolation</strong><small>Nur lokal und serverseitig freigegebene Agenten</small></div><button class="toggle '+(a.auto?'on':'')+'" role="switch" aria-label="Automatische Isolation" aria-checked="'+!!a.auto+'" data-response-auto="'+e(a.id)+'" '+(!a.auto_allowed&&!a.auto?'disabled':'')+'></button></div>':'')+'</section><section class="device-detail-section" data-device-section="actions"><div class="panel-head"><div><h3>Fund & Quarantäne</h3><p>'+e(d.last_scan?pretty[d.last_scan.status]||d.last_scan.status:'Noch kein Scannerfund')+'</p></div></div><div class="remote-actions">'+(may&&d.remediation_ready&&supportsNew(a)?b('quarantine','Fund erneut prüfen & quarantänisieren','danger',!fresh||!!busy):'')+(may&&d.scanner==='ClamAV'&&supportsNew(a)?b('scan_cancel','Scan abbrechen','secondary',!busy||scan.status!=='running'):'')+'</div><p class="install-muted">'+(d.remediation_ready?'Der lokale Scanner prüft den geschützten Scanbereich erneut. Nur bestätigte Funde werden in die private Quarantäne verschoben.':'Quarantäne nur bei lokal freigegebenem ClamAV-Testbereich. Windows Defender arbeitet nach seiner eigenen Schutzrichtlinie.')+'</p>'+(may&&supportsNew(a)?'<div class="policy-line"><div><strong>Automatisch prüfen & quarantänisieren</strong><small>Alle 15 Minuten · nur bestätigte Scannerfunde</small></div><button class="toggle '+(a.remediation_auto?'on':'')+'" role="switch" data-remediation-auto="'+e(a.id)+'" aria-label="Automatische Quarantäne" aria-checked="'+!!a.remediation_auto+'" '+(!d.remediation_auto_allowed&&!a.remediation_auto?'disabled':'')+'></button></div>':'')+'</section>'
}
function deviceHistory(a){const rows=current.commands.filter(c=>c.agent===a.id).slice(0,30);return '<section class="device-detail-section" data-device-section="history"><h3>Aktionsverlauf</h3><div class="wipe-list">'+(rows.map(c=>'<div class="wipe-row"><div><strong>'+e(actionLabel[c.action]||c.action)+'</strong><small>'+fmt(c.issued)+' · '+e(c.origin)+'</small><p>'+e(c.detail||'–')+'</p></div><span class="tag">'+e(pretty[c.status]||c.status)+'</span></div>').join('')||'<p class="empty">Noch keine Aktionen.</p>')+'</div></section>'}
function openDevice(id){
 const a=scopeAgents().find(x=>x.id===id);if(!a||locked())return;
 if(activeDevice!==id)deviceTab='overview';activeDevice=id;active=null;const d=a.diagnostics||{},may=allowed(a)&&a.online&&a.platform!=='Android',dlg=document.querySelector('#responseDialog');
 const scan=current.commands.find(c=>c.agent===id&&['scan_quick','quarantine'].includes(c.action)),busy=scan&&['queued','dispatched','running'].includes(scan.status);
 const integ=d.integrity==='match'?'Gemeldete Prüfsumme stimmt überein':d.integrity==='mismatch'?'Abweichung erkannt':'Nicht bestätigt';
 const proc=Array.isArray(d.processes)?d.processes:[];
 document.querySelector('#responseDetail').innerHTML='<div class="dialog-head"><div><h2>'+e(a.label||a.id)+'</h2><p>'+e(a.platform)+' · '+e(ManPollZones.name(a.zone_id))+' · '+(a.online?'Online':'Offline')+'</p></div><button class="icon-button" data-response="dismiss" aria-label="Schließen">×</button></div>'+
 (!live?'<div class="notice"><div><strong>Simulation:</strong> Beispielwerte, keine echten Geräte.</div></div>':'')+'<div class="device-tabs" role="tablist" aria-label="Gerätemenü">'+deviceTabs.map(([k,t])=>'<button type="button" role="tab" data-device-tab="'+k+'" aria-selected="'+(k===deviceTab)+'">'+t+'</button>').join('')+'</div>'+
 '<section class="device-detail-section" data-device-section="overview"><div class="panel-head"><div><h3>Auslastung</h3><p>Letzte gemeldete Gerätedaten</p></div>'+(may?'<button class="button secondary" data-response-action="diagnostics" data-agent="'+e(id)+'">Aktualisieren</button>':'')+'</div><div class="device-meters">'+meter('CPU',d.cpu_pct)+meter('Arbeitsspeicher',d.memory_pct)+meter('Datenträger',d.disk_pct)+'</div></section>'+
 '<section class="device-detail-section" data-device-section="actions"><div class="panel-head"><div><h3>Virenschutz</h3><p>'+e(d.scanner||'Kein lokal freigegebener Scanner gemeldet')+'</p></div>'+(may&&d.scanner?'<button class="button primary" data-response-action="scan_quick" data-agent="'+e(id)+'" '+(busy?'disabled':'')+'>Schnellscan starten</button>':'')+'</div><div class="kv"><div><small>Scanstatus</small><b>'+e(scan?pretty[scan.status]||scan.status:d.last_scan?pretty[d.last_scan.status]||d.last_scan.status:'Noch kein Scan')+'</b></div><div><small>Letztes Ergebnis</small><b>'+e(d.last_scan?.detail||scan?.detail||'Keine Rückmeldung')+'</b></div></div><p class="install-muted">Der lokale Scanner entscheidet über den Scanbereich. Vigilyn löscht keine Dateien.</p></section>'+
 '<section class="device-detail-section" data-device-section="system"><div class="panel-head"><div><h3>Prozesse (Taskmanager)</h3><p>'+e(d.process_count??'–')+' Prozesse gemeldet · nur Namen und Auslastung, keine Befehlszeilen</p></div></div><div class="table-scroll device-process-table"><table><thead><tr><th>Prozess</th><th>PID</th><th>CPU</th><th>Speicher</th></tr></thead><tbody>'+proc.map(p=>'<tr><td>'+e(p.name)+'</td><td>'+e(p.pid)+'</td><td>'+e(p.cpu_seconds!=null?p.cpu_seconds+' s':fmtPct(p.cpu_pct))+'</td><td>'+e(p.memory_mb!=null?p.memory_mb+' MB':fmtPct(p.memory_pct))+'</td></tr>').join('')+'</tbody></table>'+(proc.length?'':'<p class="empty">Keine Prozessdaten gemeldet.</p>')+'</div></section>'+
 inventorySection(a,may)+remoteSection(a,may)+wipeSection(a)+deviceHistory(a)+'<section class="device-detail-section" data-device-section="overview"><h3>Dienst & Verbindung</h3><div class="kv"><div><small>Agent-Version</small><b>'+e(d.version||'–')+'</b></div><div><small>Systemdienst</small><b>'+(d.service_mode?'Gemeldet':'Nicht bestätigt')+'</b></div><div><small>Verbindung</small><b>'+e(connectionLabel(d))+'</b></div><div><small>Integritätsmeldung</small><b style="color:'+(d.integrity==='mismatch'?'var(--red)':'var(--text)')+'">'+e(integ)+'</b></div></div><p class="install-muted">Dienststatus und Prüfsumme sind Agentenmeldungen, kein unabhängiger Manipulationsnachweis.</p></section><div class="dialog-actions"><button class="button secondary" data-response="dismiss">Schließen</button></div>';
 setDeviceTab(deviceTab);if(document.querySelector('#detailDialog')?.open)document.querySelector('#detailDialog').close();if(!dlg.open)dlg.showModal()
}
function render(){
const locked=live&&!connected;const current=scoped(),enroll=ManPollZones.enrollmentZones().length>0;
return '<div class="page-head"><div><div class="eyebrow">VIGILYN XDR / ENDPOINT RESPONSE</div><h1>Geräte</h1><p class="subtitle">Geräte ansehen, neue Geräte hinzufügen und bei Bedrohungen reagieren.</p></div><div class="actions">'+(enroll?'<button class="button primary" data-response="installer">＋ Gerät hinzufügen</button>':'')+''+(live&&connected&&enroll?'<button class="button secondary" data-response="enrollment">Registrierungscodes</button>':'')+(live?'':'<a class="button primary resp-dl" href="manpoll-agent-kit.zip" download="vigilyn-agent-kit.zip">Kontrollserver & Agenten</a>')+(ManPollZones.session()?.owner?'<button class="button secondary" data-response="wipe-policy">Wipe-Richtlinie</button>':'')+(live?'<button class="button secondary" data-response="refresh">Aktualisieren</button>':'')+'</div></div>'+
'<div class="notice"><i>ⓘ</i><div><strong>'+(live?'Selbst gehosteter Controller erkannt.':'Gehostete Simulation.')+'</strong> '+(live?(agentSetup?.pq_required?'Quantum-Safe Agenten-Endpunkt aktiv: ML-DSA-65-Zertifikat und hybrider TLS-1.3-Schlüsselwechsel.':'Agenten-Endpunkt: PQ-TLS noch nicht aktiviert. Im Testmodus starten.'):'Diese Website verändert keine Geräte. Installiere das Agenten-Kit, um die Live-Konsole im eigenen Netzwerk zu nutzen.')+'</div></div>'+
(locked?'<section class="panel"><h2>Nur ein Gerät registrieren?</h2><p>Mit einem Zonentoken kannst du einen Installer für die festgelegte Zone erstellen, ohne Zugang zum Dashboard zu erhalten.</p><button class="button secondary" data-response="zone-installer">Installer mit Zonentoken</button></section>':
'<div class="metrics">'+[['Registrierte Geräte',current.agents.length,'Windows / Linux / macOS','◈'],['Online',current.agents.filter(a=>a.online).length,'Kontakt in den letzten 90 Sek.','◎'],['Isoliert',current.agents.filter(a=>a.isolation==='isolated'||a.isolation==='simulated').length,'Befristete Netzwerksperre','!'],['Automatik aktiv',current.agents.filter(a=>a.auto).length,'Nur freigegebene Agenten','◇']].map(([l,v,d,i])=>'<div class="metric"><label>'+l+'</label><span class="metric-icon">'+i+'</span><div class="value">'+v+'</div><small>'+d+'</small></div>').join('')+'</div>'+deviceList(current.agents)+
'<section class="panel" style="margin-bottom:16px"><div class="panel-head"><div><h2>Automatische Schutzmaßnahmen</h2><p>Explizite lokale Freigabe und Controller-Freigabe erforderlich.</p></div><span class="tag warn">Standard: aus</span></div><p>Die automatische Response setzt zwei frische, voneinander verschiedene Signale eines registrierten Agenten voraus: bestätigten Malware-Indikator vom Endpoint und Exfiltrationsindikator vom Netzwerk innerhalb von 10 Minuten. Der Agent erhält eine befristete Isolation von 5 Minuten. Keine Aktion allein aufgrund eines ML-Scores. Automatische Quarantäne kann am Gerät separat aktiviert werden, wenn der lokale Scanner sie unterstützt.</p>'+(live?'<button class="button secondary" style="margin-top:12px" data-response="ingest">Geräteereignisse laden</button>':scopeAgents().some(allowed)?'<button class="button secondary" style="margin-top:12px" data-response="sim-auto">Schutzmaßnahme testen</button>':'')+'</section>'+
'<section class="panel table-panel"><div class="panel-head"><div><h2>Aktionsverlauf</h2><p>Aktionen werden erst nach Agenten-Rückmeldung als ausgeführt angezeigt.</p></div><span class="tag">'+current.commands.length+' Aktionen</span></div><div class="table-scroll"><table><thead><tr><th>Zeit</th><th>Agent</th><th>Maßnahme</th><th>Auslöser</th><th>Status</th><th>Rückmeldung</th></tr></thead><tbody>'+current.commands.map(c=>'<tr><td>'+fmt(c.issued)+'</td><td>'+e(c.agent)+'</td><td>'+e(actionLabel[c.action]||c.action)+'</td><td>'+e(c.origin)+'</td><td><span class="tag">'+e(pretty[c.status]||c.status)+'</span></td><td>'+e(c.detail||'–')+'</td></tr>').join('')+'</tbody></table>'+(current.commands.length?'':'<div class="empty">Keine Response-Aktionen ausgeführt.</div>')+'</div></section>')+
'<section class="panel"><div class="panel-head"><div><h2>Geräte hinzufügen</h2><p>Individuelle Installationspakete mit Controller-Domain, TLS und einmaligem Registrierungscode.</p></div>'+(live?'<span class="tag good">Kit installiert</span>':'<a class="button secondary resp-dl" href="manpoll-agent-kit.zip" download="vigilyn-agent-kit.zip">Agenten-Kit laden</a>')+'</div><p>Windows-Systemdienst, macOS-LaunchDaemon und Linux-systemd-Dienst (Python 3.10+). Der Installer übernimmt Serveradresse, Zone und Registrierung. PQ-Betrieb erfordert OpenSSL 3.5+; Android ist weiterhin ein separates Buildprojekt. Echte Isolation bleibt Windows/Linux und separater lokaler Freigabe vorbehalten.</p></section><p class="footer-note">Selbst gehostetes Kit: Prototyp, nicht für Produktionsnetze freigegeben. Quarantäne nur im explizit freigegebenen lokalen Scannerbereich.</p>';
}
const empty=()=>({agents:[],wipe_requests:[],commands:[],audit:[],events:[],zones:[],users:[],grants:[]});
function locked(){return !ready||(live?!connected:!demoLoggedIn)}
function passwordFields(){return '<label class="field-label" for="currentPassword">Aktuelles Kennwort</label><input class="resp-field" id="currentPassword" type="password" autocomplete="current-password" maxlength="128" required><label class="field-label" for="newPassword">Neues Kennwort</label><input class="resp-field" id="newPassword" type="password" autocomplete="new-password" minlength="15" maxlength="128" required><label class="field-label" for="repeatPassword">Neues Kennwort bestätigen</label><input class="resp-field" id="repeatPassword" type="password" autocomplete="new-password" minlength="15" maxlength="128" required><p class="install-muted">Mindestens 15 Zeichen. Verwende ein einzigartiges Kennwort.</p>'}
let appearance={global_theme:'dark',forced:false,personal_theme:'default'};
function applyAppearance(next){
 if(next)appearance={...appearance,...next};
 const choice=appearance.forced||locked()||appearance.personal_theme==='default'?appearance.global_theme:appearance.personal_theme;
 const dark=choice==='dark'||(choice==='system'&&window.matchMedia?.('(prefers-color-scheme: dark)').matches);
 document.documentElement.dataset.theme=dark?'dark':'light';
 document.querySelector('meta[name="theme-color"]')?.setAttribute('content',dark?'#101316':'#f4f6f7')
}
const publicAppearance=()=>({...appearance,personal_theme:'default'});
function renderLogin(){
 if(!ready)return '<section class="panel login-card"><h2>Vigilyn XDR wird geöffnet …</h2></section>';
 const initial=!live&&!ManPollDemo.state.owner;
 const configuring=initial||setupOpen;
 const changer=!!auth?.must_change;
 const title=changer?'Startkennwort ändern':configuring?(live?'Administratorkonto einrichten':'Vorschau einrichten'):'Bei Vigilyn anmelden';
 let kind=changer?'password':configuring?(live?'setup':'demo-setup'):(live?'login':'demo-login');
 let content=changer?'<p>Bitte lege jetzt dein persönliches Kennwort fest.</p>'+passwordFields()+'<button class="button primary login-submit" type="submit">Kennwort speichern & anmelden</button><button type="button" class="button secondary login-submit" data-account="logout">Abmelden</button>':
 (configuring?(live?'<p>Einmalige Einrichtung mit dem Admin-Schlüssel deiner Installation.</p><label class="field-label" for="setupToken">Admin-Schlüssel</label><input class="resp-field" id="setupToken" type="password" autocomplete="off" required>':'<p>Lege ein eigenes Demokonto an. Es wird nur in diesem Browser gespeichert. Verwende keine produktiven Zugangsdaten.</p>'):'<p>Gib deinen Anmeldenamen und dein Kennwort ein.</p>')+
 '<label class="field-label" for="loginName">Anmeldename</label><input class="resp-field" id="loginName" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="48" required><label class="field-label" for="loginPassword">'+(configuring?'Kennwort (mind. 15 Zeichen)':'Kennwort')+'</label><input class="resp-field" id="loginPassword" type="password" autocomplete="'+(configuring?'new-password':'current-password')+'" maxlength="128" required '+(configuring?'minlength="15"':'')+'>'+(configuring?'<label class="field-label" for="setupRepeat">Kennwort bestätigen</label><input class="resp-field" id="setupRepeat" type="password" autocomplete="new-password" minlength="15" maxlength="128" required>':'')+'<button class="button primary login-submit" type="submit">'+(configuring?'Konto einrichten':'Anmelden')+'</button>'+(live&&setupRequired?'<button type="button" class="button secondary login-submit" data-account="setup">'+(setupOpen?'Zur Anmeldung':'Ersteinrichtung')+'</button>':'');
 return '<section class="panel login-card"><div class="login-logo" aria-hidden="true">V</div><h1>'+title+'</h1><form id="accountForm" data-kind="'+kind+'">'+content+'<p class="zone-error" id="accountError" role="alert">'+e(error)+'</p></form>'+(!live?'<div class="login-footer"><p>Demo: Konten und Daten sind nur in diesem Browser gespeichert. Für echten Geräteschutz den Kontrollserver installieren.</p><a class="table-link" href="manpoll-agent-kit.zip" download="vigilyn-agent-kit.zip">Kontrollserver und Agenten herunterladen</a></div>':!auth?'<div class="login-footer"><button class="table-link" data-response="zone-installer">Gerät mit Zonentoken hinzufügen</button></div>':'')+'</section>';
}
function menu(){
 if(locked())return '';
 const p=ManPollZones.session();if(!p)return '';
 return '<details class="account-menu" id="userMenu"><summary aria-label="Benutzermenü"><span class="user-avatar">'+e(p.name.slice(0,1))+'</span><span class="account-name">'+e(p.name)+'</span><span aria-hidden="true">⌄</span></summary><div class="account-dropdown"><strong>'+e(p.name)+'</strong><small>'+e(p.username||(live?p.id:'Demo-Konto'))+' · '+(p.owner?'Hauptadministrator':'Persönliches Konto')+'</small><button data-account="password" class="account-option">Kennwort ändern</button><button data-account="theme" class="account-option">Mein Design</button>'+(p.owner?'<button data-account="global-theme" class="account-option">Design für alle</button>':'')+'<button data-account="logout" class="account-option">Abmelden</button></div></details>';
}
function openTheme(global){
 if(locked()||global&&!ManPollZones.session()?.owner)return;
 const choice=global?appearance.global_theme:appearance.personal_theme;
 const options=(global?[]:[['default','Organisationsstandard']]).concat([['dark','Dunkel'],['light','Hell'],['system','Geräteeinstellung']]);
 const d=document.getElementById('accountDialog'),el=document.getElementById('accountDetail');
 el.innerHTML='<div class="dialog-head"><div><h2>'+(global?'Design für alle':'Mein Design')+'</h2><p>'+(global?'Standard für alle Benutzer und die Anmeldeseite.':'Wähle die Anzeige für dein Konto.')+'</p></div><button class="icon-button" data-account="close" aria-label="Schließen">×</button></div><form id="appearanceForm" data-global="'+global+'"><div class="theme-choices">'+options.map(([id,label])=>'<label class="theme-choice"><input type="radio" name="theme" value="'+id+'" '+(choice===id?'checked':'')+' '+(!global&&appearance.forced?'disabled':'')+'><span class="theme-swatch '+id+'"><i></i><i></i><i></i></span><strong>'+label+'</strong></label>').join('')+'</div>'+(global?'<label class="check-line"><input id="themeForced" type="checkbox" '+(appearance.forced?'checked':'')+'> Für alle Benutzer verbindlich festlegen</label>':'<p class="install-muted">'+(appearance.forced?'Der Hauptadministrator hat das Design verbindlich festgelegt.':'Persönliche Einstellung wird mit deinem Konto gespeichert.')+'</p>')+'<p id="themeError" class="zone-error" role="alert"></p><div class="dialog-actions"><button type="button" class="button secondary" data-account="close">Abbrechen</button><button class="button primary" type="submit" '+(!global&&appearance.forced?'disabled':'')+'>Speichern</button></div></form>';d.showModal()
}
async function submitTheme(ev){
 const form=ev.target;if(form.id!=='appearanceForm')return;ev.preventDefault();
 const theme=form.querySelector('input[name=theme]:checked')?.value,global=form.dataset.global==='true',forced=!!document.getElementById('themeForced')?.checked;
 if(!theme||locked())return;const btn=form.querySelector('button[type=submit]');btn.disabled=true;
 try{const next=live?await request('/api/admin/appearance/'+(global?'global':'personal'),{theme,forced}):ManPollDemo.setTheme(ManPollZones.session().id,global?'global':'personal',theme,forced);applyAppearance(next);document.getElementById('accountDialog').close();document.getElementById('accountDetail').innerHTML='';callbacks.toast('Design gespeichert');if(live)await refresh();else callbacks.scope()}
 catch(err){const el=document.getElementById('themeError');if(el)el.textContent=err.message}finally{if(btn.isConnected)btn.disabled=false}
}
async function request(path,body,extra={}){
 const r=await fetch(path,{method:body!==undefined?'POST':'GET',credentials:'same-origin',cache:'no-store',headers:{...(body!==undefined?{'Content-Type':'application/json','X-Vigilyn-Request':'1',...(auth?.csrf?{'X-Vigilyn-CSRF':auth.csrf}:{})}:{}),...extra},...(body!==undefined?{body:JSON.stringify(body)}:{})});
 let result;try{result=await r.json()}catch{throw Error('Controller nicht erreichbar')}
 if(!r.ok){const err=Error(result.error||'Controller-Fehler '+r.status);err.status=r.status;throw err}return result;
}
function clearLive(msg=''){
 closeWipe();closeDevice();generation++;connected=false;auth=null;error=msg;clearInterval(timer);current=empty();ManPollZones.setMode(true,false,null);applyAppearance(publicAppearance());callbacks.scope();
}
async function establish(info){
 generation++;auth=info;connected=false;current=empty();clearInterval(timer);error='';setupOpen=false;
 if(info?.must_change){ManPollZones.setMode(true,false,null);callbacks.scope();return}
 if(info){await refresh();if(connected)timer=setInterval(refresh,10000)}
}
async function refresh(){
 if(!live||!auth||auth.must_change)return;const inFlight=generation;
 try{const next=await request('/api/admin/state');if(inFlight!==generation)return;current=next;connected=true;error='';ManPollZones.setMode(true,true,current);applyAppearance(next.appearance);callbacks.scope();if(wipeTarget&&!scopeAgents().some(a=>a.id===wipeTarget.aid&&canWipe(a)))closeWipe();if(activeDevice&&document.querySelector('#responseDialog')?.open){if(scopeAgents().some(a=>a.id===activeDevice))openDevice(activeDevice);else closeDevice()}}
 catch(err){if(inFlight!==generation)return;clearLive(err.message)}
}
async function logout(){
 closeWipe();closeDevice();if(!live){demoLoggedIn=false;auth=null;error='';ManPollZones.demoLogin(null);applyAppearance(ManPollDemo.appearance(null));callbacks.scope();return}
 try{await request('/api/auth/logout',{});clearLive()}catch(err){if(err.status===401)clearLive();else callbacks.toast('Abmelden fehlgeschlagen: '+err.message)}
}
function openPassword(){
 if(locked())return;
 const d=document.getElementById('accountDialog'),el=document.getElementById('accountDetail');
 el.innerHTML='<div class="dialog-head"><h2>Kennwort ändern</h2><button class="icon-button" data-account="close" aria-label="Schließen">×</button></div><form id="accountForm" data-kind="password">'+passwordFields()+'<p id="accountError" class="zone-error" role="alert"></p><div class="dialog-actions"><button type="button" class="button secondary" data-account="close">Abbrechen</button><button class="button primary" type="submit">Speichern</button></div></form>';d.showModal();
}
function closeAccount(){const d=document.getElementById('accountDialog');if(d.open)d.close();document.getElementById('accountDetail').innerHTML=''}
function loginDemo(u){
 auth=u.must_change?{id:u.id,must_change:true}:null;demoLoggedIn=!u.must_change;error='';ManPollZones.demoLogin(demoLoggedIn?u.id:null);applyAppearance(ManPollDemo.appearance(demoLoggedIn?u.id:null));callbacks.scope()
}
async function submitAccount(ev){
 const form=ev.target;if(form.id!=='accountForm')return;ev.preventDefault();const btn=form.querySelector('button[type=submit]');if(btn.disabled)return;btn.disabled=true;const get=id=>document.getElementById(id)?.value;const kind=form.dataset.kind;let result;
 try{
  if(kind==='demo-setup'){if(get('loginPassword')!==get('setupRepeat'))throw Error('Kennwörter stimmen nicht überein');await ManPollDemo.setup(get('loginName'),get('loginPassword'));error='';callbacks.scope();callbacks.toast('Demokonto eingerichtet. Melde dich jetzt an.');return}
  if(kind==='demo-login'){const u=await ManPollDemo.login(get('loginName'),get('loginPassword'));loginDemo(u);return}
  if(kind==='password'&&!live){const id=auth?.id||ManPollZones.session()?.id;if(get('newPassword')!==get('repeatPassword'))throw Error('Kennwörter stimmen nicht überein');await ManPollDemo.change(id,get('currentPassword'),get('newPassword'));closeAccount();loginDemo(ManPollDemo.account(id));callbacks.toast('Kennwort geändert');return}
  if(kind==='setup'){if(get('loginPassword')!==get('setupRepeat'))throw Error('Kennwörter stimmen nicht überein');result=await request('/api/auth/setup',{username:get('loginName'),password:get('loginPassword')},{Authorization:'Bearer '+get('setupToken')});setupRequired=false}
  else if(kind==='login'){result=await request('/api/auth/login',{username:get('loginName'),password:get('loginPassword')})}
  else{if(get('newPassword')!==get('repeatPassword'))throw Error('Kennwörter stimmen nicht überein');result=await request('/api/auth/password',{current_password:get('currentPassword'),new_password:get('newPassword')});closeAccount();callbacks.toast('Kennwort geändert. Andere Sitzungen wurden abgemeldet.')}
  await establish(result.session);
 }catch(err){const el=document.getElementById('accountError');if(el)el.textContent=err.message;else callbacks.toast(err.message)}finally{if(btn.isConnected)btn.disabled=false}
}
function simulate(agent,action,origin='admin'){
const a=scopeAgents().find(x=>x.id===agent);if(!a||!allowed(a))return;
let st='simulated';if(action==='isolate'){a.isolation='simulated';const id=agent;const generation=(a.simGeneration||0)+1;a.simGeneration=generation;setTimeout(()=>{if(a.isolation==='simulated'&&a.simGeneration===generation){a.isolation='normal';current.commands.unshift({agent:id,action:'release',origin:'local timeout',status:'simulated',zone_id:a.zone_id,issued:Math.floor(Date.now()/1000),detail:'Simulierter Timeout'});callbacks.redraw()}},300000)}else if(action==='release'){a.isolation='normal';a.simGeneration=(a.simGeneration||0)+1}else if(action==='scan_quick'){st=a.diagnostics?.remediation_ready?'scan_detected':'scan_requested';if(a.diagnostics)a.diagnostics.last_scan={status:st,detail:'Demonstration – kein echter Scan'}}else if(action==='quarantine'){st='quarantine_reported';a.diagnostics.last_scan={status:st,detail:'Simulierte Quarantäne – keine Datei verschoben'}}else if(action==='scan_cancel'){st='scan_cancelled'}else st='healthy';
current.commands.unshift({agent,action,origin,status:st,zone_id:a.zone_id,issued:Math.floor(Date.now()/1000),detail:'Simulation – keine Systemänderung'});callbacks.redraw();if(activeDevice&&document.querySelector('#responseDialog')?.open)openDevice(activeDevice);callbacks.toast('Simuliert: '+actionLabel[action]);if(action==='scan_quick'&&a.remediation_auto&&a.diagnostics?.last_scan?.status==='scan_detected')simulate(agent,'quarantine','auto')
}
async function execute(agent,action,confirm){
const target=scopeAgents().find(x=>x.id===agent);if(!target||!allowed(target)||live&&!connected)return;try{if(live){await request('/api/admin/command',{agent,action,duration:300,confirm});callbacks.toast('Auftrag eingereiht – Agentenbestätigung ausstehend');await refresh()}else simulate(agent,action)}catch(err){callbacks.toast(err.message)}
}
function open(agent,action){
const a=current.agents.find(x=>x.id===agent);if(!a||!allowed(a)||!a.online||a.response_supported===false||a.platform==='Android'||locked())return;
if(action==='health'||action==='diagnostics'||action==='inventory'||action==='scan_cancel'){execute(agent,action,'');return}
if(action==='scan_quick'){if(!a.diagnostics?.scanner)return;if(window.confirm('Lokalen Virenscan auf '+(a.label||a.id)+' anfordern?'))execute(agent,action,'');return}
if(action==='quarantine'){if(!a.diagnostics?.remediation_ready||a.diagnostics?.last_scan?.status!=='scan_detected')return}else if(!isoSupported(a))return;activeDevice=null;
active={agent,action};const dlg=document.querySelector('#responseDialog');
document.querySelector('#responseDetail').innerHTML='<div class="dialog-head"><div><div class="eyebrow">ENDPOINT RESPONSE · '+(live?'LIVE':'SIMULATION')+'</div><h2>'+e(actionLabel[action])+'</h2></div><button class="icon-button" data-response="dismiss" aria-label="Schließen">×</button></div><p>Ziel: <strong>'+e(agent)+'</strong> / '+e(a.platform)+'</p>'+(action==='quarantine'?'<div class="resp-confirm"><strong>Quarantäne-Kontrollscan.</strong> '+(live?'Nur lokal bestätigte Dateien im freigegebenen Scannerbereich werden verschoben.':'Nur Simulation.')+'</div><label class="field-label" for="responseConfirm">Geräte-ID bestätigen: '+e(agent)+'</label><input id="responseConfirm" class="resp-field" autocomplete="off">':action==='isolate'?'<div class="resp-confirm"><strong>Netzwerkunterbrechung möglich.</strong> '+(live?'Bei freigegebener echter Ausführung blockiert der Agent ausgehende Netzwerkverbindungen außer dem Management-Ziel. Die Sperre kann lokale Dienste unterbrechen. Nach 5 Minuten versucht der laufende Agent die Freigabe.':'In diesem Modus erfolgt nur eine Simulation.')+'</div><label class="field-label" for="responseConfirm">Agent-ID zur Bestätigung eingeben: '+e(agent)+'</label><input id="responseConfirm" class="resp-field" autocomplete="off" placeholder="'+e(agent)+'">':'<p style="margin-top:12px">Vigilyn-eigene Isolationsregeln werden entfernt bzw. der simulierte Status zurückgesetzt.</p>')+'<div class="dialog-actions"><button class="button secondary" data-response="dismiss">Abbrechen</button><button class="button '+(['isolate','quarantine'].includes(action)?'danger':'release')+'" data-response="confirm" '+(['isolate','quarantine'].includes(action)?'disabled':'')+'>'+e(actionLabel[action])+'</button></div>';
if(document.querySelector('#detailDialog').open)document.querySelector('#detailDialog').close();if(!dlg.open)dlg.showModal();
const input=document.querySelector('#responseConfirm');if(input)input.addEventListener('input',()=>document.querySelector('[data-response="confirm"]').disabled=input.value!==agent)
}
function caseActions(assets,controllerTelemetry){if(live&&(!connected||!controllerTelemetry))return '';const matches=scopeAgents().filter(a=>assets.includes(a.id));if(!matches.length)return '';return '<div class="resp-action-box"><h3>Betroffene Geräte & Maßnahmen</h3><div class="case-device-list">'+matches.map(a=>'<div><strong>'+e(a.label||a.id)+'</strong><div class="agent-actions"><button class="button secondary" data-device-detail="'+e(a.id)+'">Gerätemenü öffnen</button>'+(allowed(a)&&a.online&&a.platform!=='Android'?(isoSupported(a)?'<button class="button danger" data-agent="'+e(a.id)+'" data-response-action="isolate" '+(a.isolation!=='normal'?'disabled':'')+'>Isolieren</button>':'')+(a.diagnostics?.scanner?'<button class="button secondary" data-agent="'+e(a.id)+'" data-response-action="scan_quick">Virenscan</button>':'')+(a.diagnostics?.remediation_ready&&a.diagnostics?.last_scan?.status==='scan_detected'?'<button class="button danger" data-agent="'+e(a.id)+'" data-response-action="quarantine">Quarantäne</button>':''):'')+'</div></div>').join('')+'</div></div>'}
function init(c){callbacks=c;ManPollInstaller.init();ManPollZones.init({change:c.scope,toast:c.toast,request,refresh});ManPollZones.setMode(false,false,null);ManPollZones.demoLogin(null);
const activateDemo=()=>{ready=true;applyAppearance(ManPollDemo.appearance(null));callbacks.scope()};
fetch('/api/mode',{cache:'no-store'}).then(r=>r.ok?r.json():null).then(async m=>{
 if(m?.live===true){live=true;agentSetup=m.agent_setup||null;current=empty();ManPollZones.setMode(true,false,null);setupRequired=!!m.setup_required;ready=true;applyAppearance(m.appearance);callbacks.scope();
  try{const o=await request('/api/auth/session');setupRequired=!!o.setup_required;applyAppearance(o.appearance);if(o.session)await establish(o.session);else callbacks.scope()}catch(err){error=err.message;callbacks.scope()}
 }else activateDemo()
}).catch(activateDemo);
window.matchMedia?.('(prefers-color-scheme: dark)').addEventListener?.('change',()=>{applyAppearance();if(ready)callbacks.scope()});
document.getElementById('wipeDialog').addEventListener('cancel',()=>{wipeTarget=null;document.getElementById('wipeDetail').innerHTML=''});document.addEventListener('submit',submitWipePolicy);document.addEventListener('submit',submitWipe);document.addEventListener('submit',submitAccount);document.addEventListener('submit',submitTheme);
document.addEventListener('input',ev=>{if(ev.target.id==='deviceSearch'){deviceQuery=ev.target.value;updateDeviceList()}});
document.addEventListener('change',ev=>{const id=ev.target.id;if(id==='devicePlatform')devicePlatform=ev.target.value;else if(id==='deviceStatus')deviceStatus=ev.target.value;else if(id==='deviceSort')deviceSort=ev.target.value;else return;updateDeviceList()});
document.addEventListener('keydown',ev=>{if(['Enter',' '].includes(ev.key)&&ev.target.matches?.('[data-device-row]')){ev.preventDefault();openDevice(ev.target.dataset.deviceRow)}});
document.addEventListener('click',async ev=>{const b=ev.target.closest('button');if(!b){const row=ev.target.closest('[data-device-row]');if(row)openDevice(row.dataset.deviceRow);return}
if(b.dataset.deviceTab){setDeviceTab(b.dataset.deviceTab);return}
if(b.dataset.remediationAuto){const a=scopeAgents().find(x=>x.id===b.dataset.remediationAuto);if(!a||!allowed(a)||!a.diagnostics?.remediation_auto_allowed&&!a.remediation_auto)return;if(!a.remediation_auto&&!window.confirm('Automatische Scannerprüfung und Quarantäne für '+a.id+' aktivieren?'))return;try{if(live){await request('/api/admin/remediation/auto',{agent:a.id,enabled:!a.remediation_auto});await refresh()}else{a.remediation_auto=!a.remediation_auto;openDevice(a.id);callbacks.redraw()}}catch(err){callbacks.toast(err.message)}return}
if(b.dataset.account){const menu=document.getElementById('userMenu');if(menu)menu.open=false;
 if(b.dataset.account==='logout')await logout();
 if(b.dataset.account==='setup'){setupOpen=!setupOpen;error='';callbacks.scope()}
 if(b.dataset.account==='password')openPassword();
 if(b.dataset.account==='theme')openTheme(false);
 if(b.dataset.account==='global-theme')openTheme(true);
 if(b.dataset.account==='close'){document.getElementById('accountDialog').close();document.getElementById('accountDetail').innerHTML=''}
 return}
if(b.hasAttribute('data-wipe-close')){closeWipe();return}
if(b.dataset.wipeOp){openWipe(b.dataset.wipeOp,b.dataset.wipeAgent,b.dataset.wipeId);return}
if(b.dataset.deviceDetail){openDevice(b.dataset.deviceDetail);return}
if(b.dataset.responseAction){open(b.dataset.agent,b.dataset.responseAction);return}
if(b.dataset.responseAuto){const a=scopeAgents().find(x=>x.id===b.dataset.responseAuto);if(!a||!allowed(a)||!isoSupported(a)||live&&!connected)return;if(!a.auto&&!window.confirm('Automatische befristete Isolation für '+a.id+' aktivieren?'))return;
try{if(live){await request('/api/admin/auto',{agent:a.id,enabled:!a.auto});await refresh()}else{a.auto=a.auto?0:1;callbacks.redraw();callbacks.toast('Simulationsrichtlinie aktualisiert')}}catch(err){callbacks.toast(err.message)}return}
switch(b.dataset.response){
case 'wipe-policy':policyDialog();break;
case 'zone-installer':if(live&&!connected)ManPollInstaller.open({live,connected:false,zoneTokenMode:true,connection:agentSetup,request,toast:callbacks.toast});break;
case 'installer':if(!locked()&&ManPollZones.enrollmentZones().length)ManPollInstaller.open({live,connected,connection:agentSetup,request,toast:callbacks.toast,zones:ManPollZones.enrollmentZones(),zone:ManPollZones.active()});break;
case 'enrollment':if(!locked()&&live&&connected&&ManPollZones.enrollmentZones().length)ManPollInstaller.manage({live,connected,request,toast:callbacks.toast,zones:ManPollZones.enrollmentZones()});break;
case 'disconnect':await logout();break;
case 'refresh':await refresh();break;
case 'ingest':if(scoped().events.length)callbacks.ingest(scoped().events);else callbacks.toast('Keine Geräteereignisse vorhanden.');break;
case 'sim-auto':{const a=scopeAgents().find(x=>allowed(x)&&x.auto&&x.isolation==='normal');if(!a)callbacks.toast('Aktiviere zuerst die Automatik für einen Agenten.');else simulate(a.id,'isolate','auto');break}
case 'dismiss':activeDevice=null;document.querySelector('#responseDialog').close();break;
case 'confirm':{const a=active;if(!a)return;document.querySelector('#responseDialog').close();await execute(a.agent,a.action,a.agent);active=null;break}
}
});
}
return {render,renderLogin,menu,locked,init,caseActions,isLive:()=>live,isConnected:()=>connected,events:()=>scoped().events}
})();
