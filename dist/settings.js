'use strict';
window.VigilynSettings=(()=>{
 const L=VigilynLocale,E=L.escape,H=L.h;
 let state=null,loading=false,error='',clockTimer=null;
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
 function render(){
  if(!ManPollZones.session()?.owner)return '';
  return '<div id="settingsRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Einstellungen')+'</h1><p class="subtitle">'+H('Server & Verbindung')+' · '+H('Region & Sprache')+'</p></div><button class="button secondary" type="button" id="settingsReload">'+H('Neu laden')+'</button></header>'+
   (error?'<p class="zone-error" role="alert">'+E(error)+'</p>':'')+(state?regionPanel(state.region)+networkPanel():('<section class="panel"><p>'+H('Laden …')+'</p></section>'))+'</div>';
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
  if(state){tick();clockTimer=setInterval(tick,1000)}
  if(!state&&!loading&&!error)load();
 }
 async function load(){
  if(loading||!ManPollZones.session()?.owner)return;
  loading=true;error='';
  try{
   if(ManPollResponse.isLive()){const s=await ManPollResponse.request('/api/admin/settings');state={...s,loadedAt:Date.now()};L.setRegion(state.region)}
   else {let r=L.region();try{r={...r,...JSON.parse(localStorage.getItem('vigilyn-demo-region')||'{}')}}catch{};state={region:r,active_network:null,desired_network:null,loadedAt:Date.now()}}
  }catch(err){state=null;error=err.message}finally{loading=false;draw()}
 }
 function invalidate(){state=null;error='';clearInterval(clockTimer);clockTimer=null}
 document.addEventListener('click',async ev=>{
  if(ev.target.id==='settingsReload'){await load();return}
  if(ev.target.id==='copyNetworkCommand'&&state?.desired_network){try{await navigator.clipboard.writeText(command(state.desired_network));ev.target.textContent=L.t('Kopiert')}catch{ev.target.textContent=L.t('Befehl kopieren')}}
 });
 document.addEventListener('change',ev=>{if(ev.target.id?.startsWith('region'))tick()});
 document.addEventListener('submit',async ev=>{
  const form=ev.target;if(!['regionForm','networkForm'].includes(form.id))return;ev.preventDefault();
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
 return {render,bind,draw,load,invalidate};
})();
