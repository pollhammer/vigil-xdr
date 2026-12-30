'use strict';
window.VigilynSettings=(()=>{
 const L=VigilynLocale,E=L.escape,H=L.h;
 let state=null,loading=false,error='',clockTimer=null;
 let health=null,healthBusy=false,healthError='',healthTimer=null,healthGeneration=0;
 let diag=null,diagError='',diagBusy=false,diagTimer=null,diagGeneration=0,diagDeadline=0;
 const id=x=>document.getElementById(x);
 const options=(xs,v)=>xs.map(([key,label])=>'<option value="'+E(key)+'" '+(key===v?'selected':'')+'>'+label+'</option>').join('');
 const field=(key,label,value,type='text',extra='')=>'<label class="settings-field"><span>'+H(label)+'</span><input id="'+key+'" class="resp-field" type="'+type+'" value="'+E(value)+'" '+extra+'></label>';
 const select=(key,label,html)=>'<label class="settings-field"><span>'+H(label)+'</span><select id="'+key+'" class="resp-field">'+html+'</select></label>';
 const origin=(host,p)=>'https://'+host+(p===443?'':':'+p);
 const command=n=>'sudo vigilyn-configure --host '+n.hostname+' --bind '+n.bind+' --public-dashboard-port '+n.public_dashboard_port+' --public-agent-port '+n.public_agent_port;
 const regionValues=()=>({language:id('regionLanguage').value,country:id('regionCountry').value,timezone:id('regionTimezone').value,date_style:id('regionDate').value,hour_cycle:id('regionHour').value});
 function timezones(v){let zones;try{zones=Intl.supportedValuesOf('timeZone')}catch{zones=['Europe/Vienna','Europe/Berlin','Europe/London','Europe/Paris','Europe/Madrid','Europe/Istanbul','Europe/Moscow','Europe/Belgrade','America/New_York']};return Array.from(new Set(['UTC','Europe/Vienna',v,...zones])).sort()}
 function regionPanel(r){
  return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Region & Sprache')+'</h2><p>'+H('Regionale Anzeigeeinstellungen gelten für Vigilyn und die Anmeldeseite. Sicherheitsereignisse bleiben in UTC gespeichert.')+'</p></div></div><form id="regionForm"><div class="settings-grid">'+
    select('regionLanguage','Sprache',L.options(r.language))+
    select('regionCountry','Land',options(L.countries.map(c=>[c,E(L.flag(c)+' '+L.countryName(c)+' ('+c+')')]),r.country))+
    select('regionTimezone','Zeitzone',options(timezones(r.timezone).map(z=>[z,E(z)]),r.timezone))+
    select('regionDate','Datumsformat',options([['short',H('Kurz')],['medium',H('Mittel (Datum)')],['long',H('Lang')],['full',H('Vollständig')]],r.date_style))+
    select('regionHour','Uhrzeitformat',options([['h23',H('24 Stunden')],['h12',H('12 Stunden')]],r.hour_cycle))+
    '<div class="settings-clock"><span>'+H('Serverzeit')+'</span><strong id="serverClock">–</strong><small id="serverClockZone">'+E(r.timezone)+'</small></div></div><p class="settings-muted">'+H('Die Debian-Systemzeit und Netzwerkkonfiguration bleiben unverändert.')+'</p><div class="settings-actions"><span id="regionStatus" role="status"></span><button class="button primary" type="submit">'+H('Speichern')+'</button></div></form></section>';
 }
 function networkPanel(){
  const active=state?.active_network,desired=state?.desired_network,n=desired||active;
  if(!active)return '<section class="panel system-panel"><h2>'+H('Server & Verbindung')+'</h2><p>'+H('Netzwerk in der Browser-Demo nicht verfügbar.')+'</p></section>';
  return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Server & Verbindung')+'</h2><p>'+H('TCP/TLS-Passthrough: Vigilyn stellt eigene Zertifikate bereit. NPM leitet die verschlüsselte Verbindung unverändert weiter.')+'</p></div><span class="tag '+(desired?'warn':'good')+'">'+H(desired?'Ausstehende Änderung':'Aktive Verbindung')+'</span></div>'+
   '<div class="endpoint-pair"><div><small>Dashboard</small><strong>'+E(origin(active.hostname,active.public_dashboard_port))+'</strong></div><div><small>Agent · PQ TLS</small><strong>'+E(origin(active.hostname,active.public_agent_port))+'</strong></div></div><p class="settings-muted">'+H('Intern: Dashboard 8443 · Agent 8444')+'</p>'+
   '<form id="networkForm"><div class="settings-grid">'+field('networkHost','Servername',n.hostname,'text','required maxlength="253" autocomplete="off"')+field('networkBind','Bind-IP (intern)',n.bind,'text','required maxlength="15" autocomplete="off"')+field('networkDash','Externer Dashboard-Port',n.public_dashboard_port,'number','required min="1" max="65535"')+field('networkAgent','Externer Agent-Port',n.public_agent_port,'number','required min="1" max="65535"')+field('networkPassword','Admin-Kennwort zur Bestätigung','','password','required maxlength="128" autocomplete="current-password"')+'</div><p class="settings-muted">'+H('Die Änderung wird gespeichert, aber erst nach lokaler Freigabe am Debian-Server wirksam. Die lokale CA bleibt erhalten.')+'</p><div class="settings-actions"><span id="networkStatus" role="status"></span><button class="button primary" type="submit">'+H('Netzwerkänderung vormerken')+'</button></div></form>'+
   (desired?'<div class="network-pending"><h3>'+H('Lokale Freigabe im Terminal erforderlich')+'</h3><div class="command-line"><code>'+E(command(desired))+'</code><button class="button secondary" id="copyNetworkCommand" type="button">'+H('Befehl kopieren')+'</button></div><p>'+H('Alte DNS-Namen und Ports weiterleiten, bis bestehende Agenten umgestellt sind.')+'</p></div>':'')+'</section>';
 }
 const checkNames={cert_dashboard_server:'Dashboard-Zertifikat',cert_dashboard_ca:'Dashboard-CA',cert_agent_server:'Agent-Zertifikat',cert_agent_ca:'Agent-CA',policy:'TLS-Richtlinie',local_dashboard:'Dashboard · lokal',local_agent:'Agent · lokal',dns:'DNS-Auflösung',proxy_dashboard:'Dashboard · Proxy',proxy_agent:'Agent · Proxy',diagnostic:'Diagnose'};
 const codes={certificate_valid:'Zertifikat gültig',certificate_expired:'Zertifikat abgelaufen',ok:'Verbindung und Zertifikat bestätigt',policy_valid:'Strikte Hybrid-TLS-Richtlinie aktiv',policy_unavailable:'TLS-Richtlinie nicht bestätigt',certificate_unavailable:'Lokales Zertifikat nicht verfügbar',certificate_changed:'Anderes Serverzertifikat als erwartet',certificate_expiring:'Zertifikat läuft bald ab',certificate_invalid:'Zertifikat oder Hostname ungültig',wrong_tls:'TLS 1.3 erforderlich',service_mismatch:'Unerwartete Dienstantwort',tls_failed:'TLS-Verbindung fehlgeschlagen',tcp_failed:'TCP-Verbindung fehlgeschlagen',http_failed:'Dienstprüfung fehlgeschlagen',classical_accepted:'Klassische Schlüsselvereinbarung akzeptiert',classical_inconclusive:'Klassischer Negativtest nicht eindeutig',dns_ok:'Name aufgelöst',dns_sampled:'Zwei DNS-Adressen werden geprüft',dns_failed:'DNS-Auflösung fehlgeschlagen',dns_required:'DNS-Auflösung erforderlich',unexpected_error:'Diagnose konnte nicht abgeschlossen werden'};
 const statuses={pass:['good','Bestanden'],warn:['warn','Hinweis'],fail:['diag-bad','Fehler'],skip:['','Übersprungen']};
 function checkRow(c){
  const [style,badge]=statuses[c.status]||['','–'];
  const target=[c.host,c.port?'TCP '+c.port:null,c.ip].filter(Boolean).join(' · ');
  const info=[];if(c.latency_ms!==undefined)info.push(E(L.number(c.latency_ms))+' ms');
  if(c.tls)info.push(E(c.tls));if(c.group_policy)info.push(E(c.group_policy));if(c.cipher)info.push(E(c.cipher));
  if(c.openssl)info.push(E(c.openssl));if(c.addresses?.length)info.push(E(c.addresses.join(', ')));
  if(c.expires_at)info.push(H('Gültig bis')+' '+E(L.dateTime(c.expires_at*1000)));
  if(c.days_left!==undefined)info.push(E(L.number(c.days_left))+' '+H('Tage verbleibend'));
  if(c.classical_only)info.push(H('Klassischer Schlüsselwechsel')+': '+H(({rejected:'Abgewiesen',accepted:'Akzeptiert',inconclusive:'Nicht eindeutig'})[c.classical_only]||'–'));
  return '<li class="diag-row"><div class="diag-copy"><strong>'+H(checkNames[c.key]||'Diagnose')+'</strong><p>'+H(codes[c.code]||'Diagnose')+'</p>'+
   (target?'<small>'+E(target)+'</small>':'')+(info.length?'<small class="diag-meta">'+info.join(' · ')+'</small>':'')+'</div><span class="tag '+style+'">'+H(badge)+'</span></li>';
 }
 function healthRow(a){
  const closed=Boolean(a.resolved_at),style=closed?'good':a.severity==='fail'?'diag-bad':'warn';
  const info=a.evidence||{},target=[info.host,info.port?'TCP '+info.port:null,info.ip].filter(Boolean).join(' · ');
  return '<li class="diag-row"><div class="diag-copy"><strong>'+H(checkNames[a.key]||'Diagnose')+'</strong><p>'+H(codes[a.code]||'Diagnose')+'</p>'+
    (target?'<small>'+E(target)+'</small>':'')+(info.expires_at?'<small>'+H('Gültig bis')+' '+E(L.dateTime(info.expires_at*1000))+'</small>':'')+
    '<small>'+H('Erstmals erkannt')+': '+E(L.dateTime(a.first_seen*1000))+' · '+H(closed?'Behoben am':'Zuletzt festgestellt')+': '+E(L.dateTime((a.resolved_at||a.last_seen)*1000))+'</small></div><span class="tag '+style+'">'+H(closed?'Behoben':a.severity==='fail'?'Fehler':'Hinweis')+'</span></li>';
 }
 function healthStatus(){
  if(!health)return '<p class="settings-muted">'+H('Laden …')+'</p>';
  if(!health.available)return '<p class="settings-muted">'+H('Überwachung nur auf dem installierten PQ-Controller verfügbar.')+'</p>';
  const enabled=health.enabled,rows=health.alerts||[],active=rows.filter(a=>!a.resolved_at),resolved=rows.filter(a=>a.resolved_at);
  const title=!enabled?'Automatik pausiert':health.active?'Aktive Serverwarnungen':health.last_finished?'Keine aktiven Serverwarnungen':'Noch nicht geprüft';
  const status=health.active?'diag-bad':enabled&&health.last_finished?'good':'';
  return '<div class="health-overview"><div><span class="tag '+status+'">'+H(title)+'</span><strong>'+E(L.number(health.active||0))+' <small>'+H('Aktive Warnungen')+'</small></strong></div><div><small>'+H('Letzte Prüfung')+'</small><strong class="health-time">'+(health.last_finished?E(L.dateTime(health.last_finished*1000)):'–')+'</strong></div></div>'+
  (healthError?'<p class="zone-error" role="alert">'+E(healthError)+'</p>':'')+
  (active.length?'<ul class="diag-list">'+active.map(healthRow).join('')+'</ul>':'')+
  (resolved.length?'<details class="health-history"><summary>'+H('Zuletzt behobene Warnungen')+' ('+E(resolved.length)+')</summary><ul class="diag-list">'+resolved.map(healthRow).join('')+'</ul></details>':'')+
  '<p class="settings-muted">'+H('Nur Serverperspektive; keine externe Verfügbarkeitsgarantie. Warnungen bleiben bis zur positiven Gegenprüfung aktiv.')+'</p>';
 }
 function healthForm(){
  if(!health?.available)return '';
  return '<form id="healthForm"><div class="settings-grid"><label class="health-toggle"><input id="healthEnabled" type="checkbox" '+(health.enabled?'checked':'')+'><span>'+H('Automatisch überwachen')+'</span></label>'+
  select('healthInterval','Prüfintervall',options([[300,H('5 Minuten')],[900,H('15 Minuten')],[1800,H('30 Minuten')],[3600,H('60 Minuten')]],health.interval_seconds))+
  '</div><div class="settings-actions"><span id="healthSaveStatus" role="status"></span><button class="button secondary" type="submit">'+H('Speichern')+'</button></div></form>';
 }
 function healthPanel(){
  if(!ManPollResponse.isLive()||!state?.active_network)return '';
  return '<section class="panel system-panel" id="healthPanel"><div class="panel-head"><div><h2>'+H('Serverüberwachung')+'</h2><p>'+H('Automatische Verbindungstests und Zertifikatswarnungen, auch wenn kein Administrator angemeldet ist.')+'</p></div></div><div id="healthConfig">'+healthForm()+'</div><div id="healthStatus" aria-live="polite">'+healthStatus()+'</div></section>';
 }
 async function readHealth(save){
  if(healthBusy||!id('healthPanel')||!ManPollZones.session()?.owner)return;
  healthBusy=true;const gen=healthGeneration;healthError='';
  try{
   const first=health===null;
   const next=await ManPollResponse.request('/api/admin/settings/health',save);
   if(gen!==healthGeneration||!id('healthPanel'))return;
   health=next;
   if(next.last_finished&&next.last_finished!==diag?.finished_at&&!diagBusy)readDiagnostic();
   if(first||save!==undefined)id('healthConfig').innerHTML=healthForm();
   id('healthStatus').innerHTML=healthStatus();
   if(save!==undefined&&id('healthSaveStatus'))id('healthSaveStatus').textContent=L.t('Gespeichert');
  }catch(err){
   if(gen===healthGeneration){healthError=err.message;if(id('healthStatus'))id('healthStatus').innerHTML='<p class="zone-error" role="alert">'+E(healthError)+'</p>'}
  }finally{
   if(gen===healthGeneration){healthBusy=false;clearTimeout(healthTimer);if(id('healthPanel'))healthTimer=setTimeout(()=>readHealth(),10000)}
  }
 }
 function diagnosticContents(){
  if(!ManPollResponse.isLive()||!state?.active_network||diag?.available===false)return '<p class="settings-muted">'+H('Diagnose nur auf dem installierten PQ-Controller verfügbar.')+'</p>';
  const running=diag?.state==='running'||diagBusy,checks=diag?.checks||[],a=diag?.agents,done=diag?.state==='complete'||diag?.state==='error';
  const overall=running?'Prüfung läuft …':done?(checks.some(c=>c.status==='fail')?'Fehler gefunden':checks.some(c=>['warn','skip'].includes(c.status))?'Hinweise vorhanden':'Prüfungen bestanden'):'Noch nicht geprüft';
  const badge=running?'warn':done?(checks.some(c=>c.status==='fail')?'diag-bad':checks.some(c=>['warn','skip'].includes(c.status))?'warn':'good'):'';
  const cool=Math.max(0,Math.ceil(((diag?.loadedAt||0)+(diag?.retry_after||0)*1000-Date.now())/1000));
  return '<div class="diag-toolbar"><span class="tag '+badge+'" role="status">'+H(overall)+'</span><button id="diagnosticStart" class="button primary" type="button" '+(running||cool?'disabled':'')+'>'+H(running?'Prüfung läuft …':'Verbindung prüfen')+'</button></div>'+
   (cool&&!running?'<p class="settings-muted">'+H('Erneute Prüfung nach kurzer Wartezeit.')+'</p>':'')+
   (diagError?'<p class="zone-error" role="alert">'+E(diagError)+'</p>':'')+
   (diag?.finished_at?'<p class="settings-muted">'+H('Letzte Prüfung')+': '+E(L.dateTime(diag.finished_at*1000))+'</p>':'')+
   (checks.length?'<ul class="diag-list">'+checks.map(checkRow).join('')+'</ul>':'')+
   (a?'<div class="diag-agents"><div><small>'+H('Registrierte Geräte')+'</small><strong>'+E(L.number(a.registered))+'</strong></div><div><small>'+H('Kontakt in 90 Sekunden')+'</small><strong>'+E(L.number(a.online))+'</strong></div><div><small>'+H('PQ-Agent-Diagnose aktuell')+'</small><strong>'+E(L.number(a.pq_recent))+'</strong></div></div><p class="settings-muted">'+H('Agent-Zahlen sind eine Momentaufnahme beim Prüfstart, kein aktiver Gerätetest.')+'</p>':'')+
   '<p class="settings-muted diag-scope">'+H('Proxy-Prüfungen erfolgen vom Vigilyn-Server aus. Externe Erreichbarkeit separat aus einem anderen Netz prüfen; NAT-Loopback oder internes DNS können abweichen.')+'</p>';
 }
 function diagnosticPanel(){
  return '<section class="panel system-panel" aria-labelledby="diagHeading"><div class="panel-head"><div><h2 id="diagHeading">'+H('Verbindungsdiagnose')+'</h2><p>'+H('Prüft DNS, TCP, TLS-Zertifikate, Hybrid-TLS und Agent-Kontakte. Keine Konfigurationsänderungen.')+'</p></div></div><div id="diagnosticContent">'+diagnosticContents()+'</div></section>';
 }
 function drawDiagnostic(){
  const target=id('diagnosticContent');
  if(target&&ManPollZones.session()?.owner)target.innerHTML=diagnosticContents();
 }
 function scheduleDiagnostic(){
  clearTimeout(diagTimer);diagTimer=null;
  if(!id('diagnosticContent')||!ManPollZones.session()?.owner)return;
  if(diag?.state==='running'&&Date.now()<diagDeadline)diagTimer=setTimeout(()=>readDiagnostic(),1500);
  else if(diag?.state==='running'){diagError=L.t('Prüfung dauert länger. Neu laden, um den Status abzurufen.');drawDiagnostic()}
  else if(diag?.retry_after)diagTimer=setTimeout(()=>drawDiagnostic(),Math.max(10,diag.loadedAt+diag.retry_after*1000-Date.now()+50));
 }
 async function readDiagnostic(start=false){
  if(diagBusy||!ManPollResponse.isLive()||!state?.active_network||!ManPollZones.session()?.owner||!id('diagnosticContent'))return;
  const gen=diagGeneration;
  diagBusy=true;diagError='';if(start){diagDeadline=Date.now()+120000;drawDiagnostic()}
  try{
   const next=await ManPollResponse.request('/api/admin/settings/diagnostics',start?{}:undefined);
   if(gen!==diagGeneration)return;
   diag={...next,loadedAt:Date.now()};
   if(next.state==='running'&&!diagDeadline)diagDeadline=Date.now()+120000;
   if(next.state!=='running')diagDeadline=0;
  }catch(err){
   if(gen!==diagGeneration)return;
   diagError=err.message;
  }finally{
   if(gen===diagGeneration){diagBusy=false;drawDiagnostic();scheduleDiagnostic()}
  }
 }
 function render(){
  if(!ManPollZones.session()?.owner)return '';
  return '<div id="settingsRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Einstellungen')+'</h1><p class="subtitle">'+H('Server & Verbindung')+' · '+H('Region & Sprache')+'</p></div><button class="button secondary" type="button" id="settingsReload">'+H('Neu laden')+'</button></header>'+
   (error?'<p class="zone-error" role="alert">'+E(error)+'</p>':'')+(state?healthPanel()+regionPanel(state.region)+networkPanel()+diagnosticPanel():('<section class="panel"><p>'+H('Laden …')+'</p></section>'))+'</div>';
 }
 function draw(){
  if(!id('settingsRoot')||!ManPollZones.session()?.owner)return;
  id('content').innerHTML=render();bind();L.apply();
 }
 function tick(){
  const el=id('serverClock');if(!el){clearInterval(clockTimer);clockTimer=null;return}
  try{
   const r=regionValues(),epoch=state?.server_time?state.server_time*1000+(Date.now()-state.loadedAt):Date.now();
   const lang=r.language==='sr'?'sr-Latn':r.language;
   el.textContent=new Intl.DateTimeFormat(lang+'-'+r.country,{timeZone:r.timezone,dateStyle:r.date_style,timeStyle:'medium',hourCycle:r.hour_cycle}).format(new Date(epoch));
   id('serverClockZone').textContent=r.timezone;
  }catch{el.textContent='–'}
 }
 function bind(){
  if(!id('settingsRoot'))return;
  clearInterval(clockTimer);clockTimer=null;
  if(state){tick();clockTimer=setInterval(tick,1000);if(diag===null)readDiagnostic();else scheduleDiagnostic();if(id("healthPanel"))readHealth()}
  if(!state&&!loading&&!error)load();
 }
 async function load(){
  if(loading||!ManPollZones.session()?.owner)return;
  loading=true;error='';
  try{
   if(ManPollResponse.isLive()){const s=await ManPollResponse.request('/api/admin/settings');state={...s,loadedAt:Date.now()};L.setRegion(state.region)}
   else {let r=L.region();try{r={...r,...JSON.parse(localStorage.getItem('vigilyn-demo-region')||'{}')}}catch{};state={region:r,active_network:null,desired_network:null,loadedAt:Date.now()}}
  }catch(err){state=null;error=err.message}finally{loading=false;draw();if(diag)readDiagnostic()}
 }
 function invalidate(){state=null;error='';diag=null;diagError='';diagBusy=false;diagDeadline=0;diagGeneration++;health=null;healthBusy=false;healthError='';healthGeneration++;clearTimeout(healthTimer);healthTimer=null;clearTimeout(diagTimer);diagTimer=null;clearInterval(clockTimer);clockTimer=null}
 document.addEventListener('click',async ev=>{
  if(ev.target.id==='settingsReload'){await load();return}
  if(ev.target.id==='diagnosticStart'){if(!ev.target.disabled)await readDiagnostic(true);return}
  if(ev.target.id==='copyNetworkCommand'&&state?.desired_network){try{await navigator.clipboard.writeText(command(state.desired_network));ev.target.textContent=L.t('Kopiert')}catch{ev.target.textContent=L.t('Befehl kopieren')}}
 });
 document.addEventListener('change',ev=>{if(ev.target.id?.startsWith('region'))tick()});
 document.addEventListener('submit',async ev=>{
  const form=ev.target;if(!['regionForm','networkForm','healthForm'].includes(form.id))return;ev.preventDefault();
  if(form.id==='healthForm'){const btn=form.querySelector('button[type=submit]');if(!btn||btn.disabled||healthBusy)return;btn.disabled=true;try{await readHealth({enabled:id('healthEnabled').checked,interval_seconds:Number(id('healthInterval').value)})}finally{btn.disabled=false}return}
  if(!ManPollZones.session()?.owner)return;
  const btn=form.querySelector('button[type=submit]');if(btn.disabled)return;btn.disabled=true;
  const status=id(form.id==='regionForm'?'regionStatus':'networkStatus');
  try{
   if(form.id==='regionForm'){
    const r=regionValues();
    if(ManPollResponse.isLive())state.region=await ManPollResponse.request('/api/admin/settings/region',r);
    else {state.region=r;localStorage.setItem('vigilyn-demo-region',JSON.stringify(r))}
    L.setPersonal('');L.setRegion(state.region);draw();if(typeof window.vigilynRender==='function')window.vigilynRender();
    if(id('regionStatus'))id('regionStatus').textContent=L.t('Gespeichert');
   }else{
    if(!ManPollResponse.isLive())return;
    const body={hostname:id('networkHost').value.trim(),bind:id('networkBind').value.trim(),public_dashboard_port:Number(id('networkDash').value),public_agent_port:Number(id('networkAgent').value),password:id('networkPassword').value};
    const next=await ManPollResponse.request('/api/admin/settings/network',body);
    state={...state,...next};draw();
   }
  }catch(err){if(status)status.textContent=err.message}finally{btn.disabled=false}
 });
 return {render,bind,draw,load,invalidate,diagnosticContents,checkRow,healthRow};
})();
