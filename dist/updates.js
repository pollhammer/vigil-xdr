'use strict';
window.VigilynUpdates=(()=>{
 const L=VigilynLocale,E=L.escape,H=L.h,id=x=>document.getElementById(x);
 let snap=null,busy=false,error='',generation=0,timer=null,selection=new Set(),search='',platform='',release='',windowZone='';
 const states={queued:'Wartet',downloaded:'Heruntergeladen',staged:'Bereit zur Installation',applied:'Installiert gemeldet',rolled_back:'Zurückgesetzt',failed:'Fehler',cancelled:'Storniert',expired:'Abgelaufen'};
 const modes={manual:'Lokale Freigabe',automatic:'Automatisch (lokal freigegeben)',disabled:'Nicht freigegeben',unknown:'Nicht gemeldet'};
 const fmt=t=>t?E(L.dateTime(t*1000)):'–';
 const newer=(a,b)=>{if(!a||!b)return false;const x=a.split(".").map(Number),y=b.split(".").map(Number);for(let i=0;i<3;i++){if((x[i]||0)!==(y[i]||0))return (x[i]||0)>(y[i]||0)}return false};
 const canRoll=a=>a.eligible&&release&&snap.releases.some(r=>r.id===release&&r.platform===a.platform&&newer(r.version,a.version));
 function filters(){return ManPollZones.filter(snap?.agents||[]).filter(a=>(!platform||a.platform===platform)&&(!search||[a.label,a.id,ManPollZones.name(a.zone_id),a.version].join(' ').toLowerCase().includes(search.toLowerCase())))}
 function rows(){return filters().map(a=>'<tr><td><input type="checkbox" class="update-select" value="'+E(a.id)+'" aria-label="'+E(a.label)+'" '+(selection.has(a.id)?'checked':'')+' '+(canRoll(a)?'':'disabled')+'></td><td><strong>'+E(a.label)+'</strong><small>'+E(a.id)+'</small></td><td>'+E(ManPollZones.name(a.zone_id))+'</td><td>'+E(a.platform)+'</td><td>'+E(a.version||'–')+'</td><td>'+E(a.available_version||'–')+'</td><td><span class="tag '+(a.online?'good':'')+'">'+H(a.online?'Online':'Offline')+'</span></td><td>'+H(modes[a.mode]||'Nicht gemeldet')+'</td></tr>').join('')}
 function releaseOptions(){return '<option value="">'+H('Version wählen')+'</option>'+[...(snap?.releases||[])].sort((a,b)=>b.created-a.created).map(r=>'<option value="'+E(r.id)+'" '+(release===r.id?'selected':'')+'>'+E(r.version+' · '+r.platform)+'</option>').join('')}
 function history(){return ManPollZones.filter(snap?.rollouts||[]).map(r=>'<tr><td>'+fmt(r.created)+'</td><td>'+fmt(r.not_before)+'</td><td>'+fmt(r.expires)+'</td><td>'+E(r.agent)+'</td><td>'+E(ManPollZones.name(r.zone_id))+'</td><td>'+E(r.version)+'</td><td><span class="tag '+(r.status==='applied'?'good':['failed','rolled_back'].includes(r.status)?'diag-bad':'warn')+'">'+H(states[r.status]||r.status)+'</span></td><td>'+(r.status==='queued'&&ManPollZones.can(r.zone_id,'update')?'<button type="button" class="button secondary" data-update-cancel="'+E(r.id)+'">'+H('Stornieren')+'</button>':'')+'</td></tr>').join('')}
 const days=['Mo','Di','Mi','Do','Fr','Sa','So'];
 function windows(){return ManPollZones.filter(snap?.windows||[])}
 function windowRows(){return windows().map(w=>'<tr><td>'+E(ManPollZones.name(w.zone_id))+'</td><td>'+(w.policy?E(w.policy.weekdays.map(d=>days[d]).join(', ')+' · '+w.policy.start+' UTC · '+w.policy.duration+' min'):H('Kein eigenes Zeitfenster'))+'</td><td>'+E(w.restrictions)+' </td></tr>').join('')}
 function windowEditor(){
   const choices=windows().filter(w=>w.can_edit);if(!choices.length)return '<p class="settings-muted">'+H('Nur Zonen-Administratoren mit vererbten Update-Rechten können Wartungsfenster ändern.')+'</p>';
   if(!choices.some(w=>w.zone_id===windowZone))windowZone=choices[0].zone_id;
   const w=choices.find(x=>x.zone_id===windowZone).policy;
   return '<form id="updateWindow"><div class="settings-grid"><label class="settings-field"><span>'+H('Zone')+'</span><select id="updateWindowZone" class="resp-field">'+choices.map(x=>'<option value="'+E(x.zone_id)+'" '+(x.zone_id===windowZone?'selected':'')+'>'+E(ManPollZones.name(x.zone_id))+'</option>').join('')+'</select></label><label class="settings-field"><span>'+H('Kennwort bestätigen')+'</span><input id="updateWindowPassword" class="resp-field" type="password" maxlength="128" autocomplete="current-password" required></label></div>'+
   '<label class="behavior-confirm"><input id="updateWindowEnabled" type="checkbox" '+(w?'checked':'')+'> '+H('Eigenes wöchentliches Wartungsfenster aktivieren')+'</label><div class="settings-grid"><div class="settings-field"><span>'+H('Wochentage (UTC)')+'</span><div class="update-weekdays">'+days.map((d,i)=>'<label><input class="update-day" type="checkbox" value="'+i+'" '+((w?.weekdays||[0,1,2,3,4]).includes(i)?'checked':'')+'> '+H(d)+'</label>').join('')+'</div></div><label class="settings-field"><span>'+H('Beginn (UTC)')+'</span><input id="updateWindowStart" class="resp-field" type="time" value="'+E(w?.start||'20:00')+'"></label><label class="settings-field"><span>'+H('Dauer (Minuten)')+'</span><input id="updateWindowDuration" class="resp-field" type="number" min="30" max="720" step="1" value="'+E(w?.duration||120)+'"></label></div><p class="settings-muted">'+H('Zeitfenster der übergeordneten Zonen gelten zusätzlich. UTC-Zeiten bleiben unverändert bei Sommerzeitwechseln.')+'</p><button class="button primary" type="submit">'+H('Wartungsfenster speichern')+'</button></form>';
 }
 function schedulePanel(){return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Wartungsfenster')+'</h2><p>'+H('Updates werden nur innerhalb aller wirksamen Zeitfenster angeboten.')+'</p></div></div><div class="table-scroll"><table><thead><tr><th>'+H('Zone')+'</th><th>'+H('Eigenes Zeitfenster')+'</th><th>'+H('Wirksame Einschränkungen')+'</th></tr></thead><tbody id="updateWindows">'+windowRows()+'</tbody></table></div><div id="updateWindowEditor">'+windowEditor()+'</div></section>'}
 function render(){
  if(!ManPollZones.session())return '';
  const live=ManPollResponse.isLive();
  return '<div id="updatesRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Agent-Updates')+'</h1><p class="subtitle">'+H('Versionen, signierte Pakete und kontrollierte Testgruppen')+'</p></div><button id="updatesReload" type="button" class="button secondary">'+H('Aktualisieren')+'</button></header>'+
   (!live?'<section class="panel system-panel"><p>'+H('Agent-Updates nur auf dem installierten Controller verfügbar.')+'</p></section>':'<div id="updatesNotice" role="status"></div><div id="updatesBody">'+shell()+'</div>')+'</div>';
 }
 function shell(){
  if(!snap)return '<section class="panel system-panel"><p>'+H('Laden …')+'</p></section>';
  return (snap.owner?'<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Signierte Version bereitstellen')+'</h2><p>'+H('Nur Pakete mit lokal hinterlegtem, vertrauenswürdigem Signaturschlüssel werden akzeptiert.')+'</p></div><span class="tag '+(snap.key_fingerprint?'good':'warn')+'">'+H(snap.key_fingerprint?'Signaturschlüssel vorhanden':'Signaturschlüssel fehlt')+'</span></div>'+
  (snap.key_fingerprint?'<p class="settings-muted">SHA-256: <code>'+E(snap.key_fingerprint)+'</code></p><form id="updateImport"><div class="settings-grid"><label class="settings-field"><span>'+H('Signiertes Paket')+'</span><input id="updateBundle" class="resp-field" type="file" accept=".json,application/json" required></label><label class="settings-field"><span>'+H('Admin-Kennwort zur Bestätigung')+'</span><input id="importUpdatePassword" class="resp-field" type="password" maxlength="128" autocomplete="current-password" required></label></div><div class="settings-actions"><span></span><button class="button primary" type="submit">'+H('Version importieren')+'</button></div></form>':'<p class="settings-muted">'+H('Der öffentliche Schlüssel muss zuerst lokal auf dem Server installiert werden.')+'</p>')+'</section>':'')+schedulePanel()+
  '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Agent-Versionen')+'</h2><p>'+H('Geräte und Versionen innerhalb deiner berechtigten Zonen. Linux-Updates erfordern lokale Freigabe und PQ-TLS.')+'</p></div></div><div class="device-filters"><input id="updateSearch" class="resp-field" placeholder="'+H('Gerät suchen')+'" value="'+E(search)+'"><select id="updatePlatform" class="resp-field"><option value="">'+H('Alle Systeme')+'</option>'+['Linux','Windows','macOS','Android'].map(x=>'<option '+(platform===x?'selected':'')+'>'+x+'</option>').join('')+'</select></div><form id="updateRollout"><div class="settings-grid"><label class="settings-field"><span>'+H('Version wählen')+'</span><select id="updateRelease" class="resp-field" required>'+releaseOptions()+'</select></label><label class="settings-field"><span>'+H('Kennwort bestätigen')+'</span><input id="rolloutPassword" class="resp-field" type="password" maxlength="128" autocomplete="current-password" required></label><label class="settings-field"><span>'+H('Geplanter Beginn (UTC, optional)')+'</span><input id="updateNotBefore" class="resp-field" type="datetime-local"></label></div><div class="table-scroll"><table><thead><tr><th></th><th>'+H('Gerät')+'</th><th>'+H('Zone')+'</th><th>'+H('System')+'</th><th>'+H('Installierte Version')+'</th><th>'+H('Verfügbares Update')+'</th><th>'+H('Status')+'</th><th>'+H('Lokale Freigabe')+'</th></tr></thead><tbody id="updateRows">'+rows()+'</tbody></table></div><div class="settings-actions"><span id="updateSelected">'+selection.size+' / 20</span><button class="button primary" type="submit">'+H('Rollout einreihen')+'</button></div></form><p class="settings-muted">'+H('Der geplante Start liegt maximal sieben Tage in der Zukunft. Aufträge gelten ab dann für 24 Stunden. UTC-Eingabe, Verlauf in der eingestellten Zeitzone.')+'</p><p class="settings-muted">'+H('Nur ausgewählte Geräte. Manuelle Installation erfordert lokale Freigabe; automatische Installation nur bei lokal aktiviertem Updater. Kein Downgrade.')+'</p></section>'+
  '<section class="panel system-panel"><h2>'+H('Rollout-Verlauf')+'</h2><div class="table-scroll"><table><thead><tr><th>'+H('Zeit')+'</th><th>'+H('Frühester Start')+'</th><th>'+H('Ablauf')+'</th><th>'+H('Gerät')+'</th><th>'+H('Zone')+'</th><th>'+H('Version')+'</th><th>'+H('Status')+'</th><th></th></tr></thead><tbody id="updateHistory">'+history()+'</tbody></table></div><p class="settings-muted">'+H('Erfolg wird erst nach Agent-Rückmeldung angezeigt. Ein bereits heruntergeladener Auftrag lässt sich nicht zuverlässig zurückrufen.')+'</p></section>';
 }
 function draw(full=false){
  if(!id('updatesBody'))return;
  if(full||!id('updateRows'))id('updatesBody').innerHTML=shell();
  else{
   const eligible=new Set(ManPollZones.filter(snap.agents).filter(canRoll).map(a=>a.id));selection=new Set([...selection].filter(x=>eligible.has(x)));
   id('updateRows').innerHTML=rows();id('updateHistory').innerHTML=history();if(id('updateWindows'))id('updateWindows').innerHTML=windowRows();id('updateSelected').textContent=selection.size+' / 20';
   const el=id('updateRelease');if(el)el.innerHTML=releaseOptions();
  }
  if(id('updatesNotice'))id('updatesNotice').textContent=error;L.apply();
 }
 async function load(full=false){
  if(busy||!ManPollResponse.isLive()||!ManPollZones.session()||!id('updatesRoot'))return;
  busy=true;const g=generation;
  try{const before=snap?.key_fingerprint;const next=await ManPollResponse.request('/api/admin/updates');if(g!==generation)return;snap=next;error='';if(!release&&snap.releases.length)release=snap.releases[0].id;draw(full||before!==snap.key_fingerprint)}
  catch(e){if(g===generation){error=e.message;draw()}}
  finally{if(g===generation){busy=false;clearTimeout(timer);if(id('updatesRoot'))timer=setTimeout(()=>load(),10000)}}
 }
 function invalidate(){id('updatesRoot')?.remove();generation++;snap=null;error='';busy=false;selection.clear();release='';search='';platform='';windowZone='';clearTimeout(timer)}
 function bind(){if(!snap)load();else load()}
 document.addEventListener('input',ev=>{if(ev.target.id==='updateSearch'){search=ev.target.value;id('updateRows').innerHTML=rows()}});
 document.addEventListener('change',ev=>{
  const t=ev.target;
  if(t.id==='updateWindowZone'){windowZone=t.value;id('updateWindowEditor').innerHTML=windowEditor();return}
  if(t.id==='updatePlatform'){platform=t.value;draw()}
  if(t.id==='updateRelease'){release=t.value;selection.clear();draw()}
  if(t.classList?.contains('update-select')){if(t.checked&&selection.size<20)selection.add(t.value);else{selection.delete(t.value);t.checked=false}id('updateSelected').textContent=selection.size+' / 20'}
 });
 document.addEventListener('click',async ev=>{
  if(ev.target.id==='updatesReload'){await load(true);return}
  const cancel=ev.target.dataset?.updateCancel;
  if(cancel){try{await ManPollResponse.request('/api/admin/updates/cancel',{id:cancel});await load()}catch(e){error=e.message;draw()}}
 });
 document.addEventListener('submit',async ev=>{
  if(!['updateImport','updateRollout','updateWindow'].includes(ev.target.id))return;ev.preventDefault();
  const b=ev.target.querySelector('button[type=submit]');if(!b||b.disabled)return;b.disabled=true;
  const g=generation;try{
   if(ev.target.id==='updateImport'){
    const f=id('updateBundle').files[0];if(!f||f.size>350000)throw Error(L.t('Signiertes Paket erforderlich'));
    await ManPollResponse.request('/api/admin/updates/import',{bundle:await f.text(),password:id('importUpdatePassword').value});
    if(g===generation){id('importUpdatePassword').value='';await load(true)}
   }else if(ev.target.id==='updateWindow'){
    const enabled=id('updateWindowEnabled').checked,weekdays=[...ev.target.querySelectorAll('.update-day:checked')].map(e=>Number(e.value));
    await ManPollResponse.request('/api/admin/updates/window',{zone_id:windowZone,enabled,weekdays,start:id('updateWindowStart').value,duration:Number(id('updateWindowDuration').value),password:id('updateWindowPassword').value});
    if(g===generation){id('updateWindowPassword').value='';await load(true)}
   }else{
    if(!selection.size)throw Error(L.t('Mindestens ein Gerät auswählen'));
    const when=id('updateNotBefore').value;const not_before=when?Date.parse(when+'Z')/1000:0;if(!Number.isInteger(not_before))throw Error(L.t('Ungültiger Startzeitpunkt'));
    await ManPollResponse.request('/api/admin/updates/rollout',{release_id:release,agents:[...selection],password:id('rolloutPassword').value,not_before});
    if(g===generation){selection.clear();id('rolloutPassword').value='';await load()}
   }
  }catch(e){if(g===generation){error=e.message;draw()}}finally{b.disabled=false}
 });
 return {render,bind,invalidate,draw};
})();
