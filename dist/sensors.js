'use strict';
window.VigilynSensors=(()=>{
 const L=VigilynLocale,H=L.h,E=L.escape,id=x=>document.getElementById(x);
 const labels={files:'Dateiaktivität',processes:'Prozessaktivität',network:'TCP-Verbindungen',auth:'Anmeldefehler',yara:'YARA-Dateiprüfung',integrity:'Agent-Integrität'};
 const statuses={warming_up:'Referenz erfassen',ok:'Aktiv',local_disabled:'Lokal nicht freigegeben',unavailable:'Nicht verfügbar',not_supported:'Nicht unterstützt',limited:'Begrenzt'};
 let data=null,selected='',timer=null,epoch=0,busy=false;
 const visibleZones=()=>ManPollZones.filter(data?.zones||[]),visibleDevices=()=>ManPollZones.filter(data?.devices||[]);
 const zone=()=>visibleZones().find(z=>z.id===selected);
 function render(){
  return '<div id="sensorsRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Sensoren & Richtlinien')+'</h1><p class="subtitle">'+H('Überwachung der Endgeräte und wirksame Zonenrichtlinien.')+'</p></div><button id="sensorsRefresh" class="button secondary">'+H('Aktualisieren')+'</button></header>'+
   (ManPollResponse.isLive()?'<p class="settings-muted" role="status" id="sensorsNotice"></p><div id="sensorsBody"><section class="panel system-panel">'+H('Laden …')+'</section></div>':'<section class="panel system-panel">'+H('Sensoren benötigen einen echten PQ-Agenten.')+'</section>')+'</div>';
 }
 function metrics(k,r){
  if(!r)return '<span class="settings-muted">–</span>';
  let value='';
  if(k==='files'&&Number.isInteger(r.entries))value=r.changed+' '+H('Änderungen')+' · '+r.unusual_renames+' '+H('Umbenennungen');
  if(['network','processes'].includes(k)&&Number.isInteger(r.visible))value=r.visible+' '+H('sichtbar')+' · '+r.new+' '+H('neu');
  if(k==='auth'&&Number.isInteger(r.failures))value=r.failures+' '+H('Fehler');
  if(k==='integrity'&&Number.isInteger(r.changed))value=H(r.changed?'Änderung erkannt':'Keine lokale Änderung');
  if(k==='yara'&&Number.isInteger(r.scanned))value=r.scanned+' '+H('geprüft')+' · '+r.matches.length+' '+H('Treffer');
  return '<span class="tag '+(r.status==='ok'?'good':r.status==='limited'?'warn':'')+'">'+H(statuses[r.status]||r.status)+'</span>'+(value?'<small>'+value+'</small>':'');
 }
 function deviceRows(){
  const rows=visibleDevices();
  return rows.map(a=>'<tr><td><strong>'+E(a.label||a.id)+'</strong><small>'+E(a.platform)+' · '+E(ManPollZones.name(a.zone_id))+'</small><small>'+H(a.current?'Aktueller Bericht':a.expected.length?'Kein aktueller Bericht':'Keine Sensoren freigegeben')+'</small>'+(a.current?'<small>'+E(L.dateTime(a.received*1000))+'</small>':'')+'</td>'+data.features.map(k=>'<td>'+(!a.expected.includes(k)?'<span class="settings-muted">'+H('Nicht freigegeben')+'</span>':metrics(k,a.results[k]))+'</td>').join('')+'</tr>').join('')||'<tr><td colspan="7">'+H('Keine passenden Geräte.')+'</td></tr>';
 }
 function policyHTML(){
  const z=zone();if(!z)return '<p>'+H('Keine passende Zone.')+'</p>';
  const enabled=z.own!==null;
  return '<div class="setting-card"><div><h3>'+H('Wirksame Sensoren')+'</h3><div class="cell-tags">'+(z.effective.map(k=>'<span class="tag good">'+H(labels[k])+'</span>').join('')||'<span class="tag">'+H('Keine Sensoren freigegeben')+'</span>')+'</div><p class="settings-muted">'+H('Übergeordnete Einschränkungen und die lokale Freigabe am Gerät gelten immer.')+'</p></div></div>'+
   (z.can_manage?'<form id="sensorPolicyForm" data-revision="'+E(z.revision)+'"><label class="field-label" for="sensorMode">'+H('Zonenrichtlinie')+'</label><select class="resp-field" id="sensorMode"><option value="inherit" '+(!enabled?'selected':'')+'>'+H('Übernehmen')+'</option><option value="explicit" '+(enabled?'selected':'')+'>'+H('Eigene Einschränkung')+'</option></select><div id="sensorOptions" '+(!enabled?'hidden':'')+'>'+data.features.map(k=>'<label class="check-line"><input type="checkbox" name="sensor" value="'+E(k)+'" '+(z.own?.includes(k)?'checked':'')+'> '+H(labels[k])+'</label>').join('')+'</div><label class="field-label" for="sensorPassword">'+H('Aktuelles Kennwort')+'</label><input id="sensorPassword" type="password" class="resp-field" autocomplete="current-password" maxlength="128" required><div class="actions"><button type="submit" class="button primary">'+H('Richtlinie speichern')+'</button></div></form>':'<p class="settings-muted">'+H('Nur Verwaltung mit geerbter Berechtigung darf die Richtlinie ändern.')+'</p>');
 }
 function shell(){
  const z=visibleZones();if(!z.some(x=>x.id===selected))selected=z[0]?.id||'';
  return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Sicherheitsrichtlinie')+'</h2><p>'+H('Nur fest definierte Sensoren – keine entfernten Dateipfade oder Befehle.')+'</p></div></div><label class="field-label" for="sensorZone">'+H('Zone')+'</label><select class="resp-field" id="sensorZone">'+z.map(v=>'<option value="'+E(v.id)+'" '+(v.id===selected?'selected':'')+'>'+E(v.name)+'</option>').join('')+'</select><div id="sensorPolicy">'+policyHTML()+'</div></section>'+
   '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Sensorstatus der Geräte')+'</h2><p>'+H('Nur aggregierte Messwerte; fehlende Berechtigung wird nicht als sauberer Befund gewertet.')+'</p></div></div><div class="table-scroll"><table><thead><tr><th>'+H('Gerät')+'</th>'+data.features.map(k=>'<th>'+H(labels[k])+'</th>').join('')+'</tr></thead><tbody id="sensorRows">'+deviceRows()+'</tbody></table></div></section>';
 }
 async function load(full=false){
  if(busy||!id('sensorsRoot')||ManPollResponse.locked()||!ManPollResponse.isLive())return;
  const gen=epoch;busy=true;clearTimeout(timer);
  try{
   const next=await ManPollResponse.request('/api/admin/sensors');if(gen!==epoch||!id('sensorsRoot'))return;
   data=next;id('sensorsNotice').textContent='PQ · '+H('Neue Messungen etwa alle 30 Sekunden bei aktiver Freigabe.');
   if(full||!id('sensorRows')||!zone()){id('sensorsBody').innerHTML=shell()}
   else id('sensorRows').innerHTML=deviceRows();
  }catch(e){if(gen===epoch&&id('sensorsNotice')){data=null;id('sensorsNotice').textContent=e.message;id('sensorsBody').innerHTML='<section class="panel system-panel">'+H('Keine aktuellen Serverdaten.')+'</section>'}}
  finally{if(gen===epoch){busy=false;if(id('sensorsRoot'))timer=setTimeout(()=>load(),10000)}}
 }
 function invalidate(){id('sensorsRoot')?.remove();epoch++;clearTimeout(timer);data=null;selected='';busy=false}
 function bind(){
  const root=id('sensorsRoot');if(!root)return;
  root.addEventListener('change',ev=>{
   if(ev.target.id==='sensorZone'){selected=ev.target.value;id('sensorPolicy').innerHTML=policyHTML()}
   if(ev.target.id==='sensorMode')id('sensorOptions').hidden=ev.target.value!=='explicit';
  });
  root.addEventListener('click',ev=>{if(ev.target.id==='sensorsRefresh')load(true)});
  root.addEventListener('submit',async ev=>{
   if(ev.target.id!=='sensorPolicyForm')return;ev.preventDefault();
   const z=zone();if(busy||!z?.can_manage)return;
   const gen=epoch,form=ev.target,mode=id('sensorMode').value,pw=id('sensorPassword'),btn=form.querySelector('button[type=submit]');
   const features=mode==='explicit'?[...form.querySelectorAll('input[name=sensor]:checked')].map(e=>e.value):[];
   busy=true;btn.disabled=true;clearTimeout(timer);
   let message='';
   try{await ManPollResponse.request('/api/admin/sensors/policy',{zone_id:z.id,mode,features,revision:form.dataset.revision,password:pw.value});message=H('Richtlinie gespeichert')}
   catch(e){message=e.message}
   finally{pw.value='';if(gen===epoch){busy=false;await load(true);if(id('sensorsNotice'))id('sensorsNotice').textContent=message}}
  });
  if(ManPollResponse.isLive())load(true);
 }
 return {render,bind,invalidate};
})();
