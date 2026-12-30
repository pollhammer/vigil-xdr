'use strict';
window.VigilynBehavior=(()=>{
 const L=VigilynLocale,H=L.h,E=L.escape,id=x=>document.getElementById(x);
 const labels={endpoint:'Endpunkt',ai:'KI / LLM',cpu_pct:'CPU-Auslastung',memory_pct:'RAM-Auslastung',disk_pct:'Festplattenbelegung',process_count:'Prozesse',events:'Ereignisse',operations:'Operationen',bytes:'Datenvolumen'};
 let snapshot=null,detail=null,device='',source='endpoint',search='',error='',busy=false,training=false,epoch=0,timer;
 const fmt=t=>t?E(L.dateTime(t*1000)):'–',num=n=>Number.isFinite(n)?E(L.number(n)):'–';
 const visible=()=>ManPollZones.filter(snapshot?.devices||[]);
 const selected=()=>visible().find(a=>a.id===device);
 function render(){
  return '<div id="behaviorRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Verhaltensanalyse')+'</h1><p class="subtitle">'+H('Normalverhalten lernen, Abweichungen erklären und Warnungen prüfen.')+'</p></div><button id="behaviorReload" class="button secondary">'+H('Aktualisieren')+'</button></header>'+
   (ManPollResponse.isLive()?'<div id="behaviorNotice" class="settings-muted" role="status"></div><div id="behaviorBody"><section class="panel system-panel">'+H('Laden …')+'</section></div>':'<section class="panel system-panel"><p>'+H('Die serverseitige Analyse benötigt echte PQ-Agenten. Im Demo-Modus werden keine Messwerte simuliert.')+'</p></section>')+'</div>';
 }
 function tag(s){
  if(!s?.model)return '<span class="tag warn">'+H(s?.samples?'Referenz fehlt':'Keine Telemetrie')+'</span>';
  const last=s.last;
  if(!last||snapshot.now-last.bucket>180)return '<span class="tag">'+H('Keine aktuellen Daten')+'</span>';
  if(last.score==null)return '<span class="tag">'+H('Wartet auf Messwerte')+'</span>';
  return '<span class="tag '+(last.score>=60?'warn':'good')+'">'+num(last.score)+' / 100</span>';
 }
 function rows(){
  const list=visible().filter(a=>!search||[a.label,a.platform,ManPollZones.name(a.zone_id),a.id].join(' ').toLowerCase().includes(search.toLowerCase()));
  return list.map(a=>'<tr><td><button class="table-link" data-behavior-device="'+E(a.id)+'">'+E(a.label)+'</button><small>'+E(a.platform)+'</small></td><td>'+E(ManPollZones.name(a.zone_id))+'</td><td>'+tag(a.sources.endpoint)+'</td><td>'+tag(a.sources.ai)+'</td><td>'+num(a.sources.endpoint.findings+a.sources.ai.findings)+'</td><td><button class="button secondary" data-behavior-device="'+E(a.id)+'">'+H('Details')+'</button></td></tr>').join('')||'<tr><td colspan="6">'+H('Keine passenden Geräte.')+'</td></tr>';
 }
 function shell(){
  const list=visible(),counts=[list.length,list.filter(a=>Object.values(a.sources).some(s=>s.model)).length,list.reduce((n,a)=>n+a.sources.endpoint.findings+a.sources.ai.findings,0)];
  return '<div id="behaviorSummary" class="behavior-summary">'+[['Sichtbare Geräte',counts[0]],['Geräte mit Referenz',counts[1]],['Abweichungen (letzte 60 Messungen je Quelle)',counts[2]]].map(([l,n])=>'<section class="panel behavior-metric"><small>'+H(l)+'</small><strong>'+num(n)+'</strong></section>').join('')+'</div>'+
  '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Geräte')+'</h2><p>'+H('Bewertung pro Gerät und Datenquelle; kein Eingriff ausschließlich aufgrund eines Scores.')+'</p></div></div><div class="device-filters"><input id="behaviorSearch" class="resp-field" type="search" value="'+E(search)+'" placeholder="'+H('Gerät suchen')+'"></div><div class="table-scroll"><table><thead><tr><th>'+H('Gerät')+'</th><th>'+H('Zone')+'</th><th>'+H('Endpunkt')+'</th><th>KI / LLM</th><th>'+H('Abweichungen')+'</th><th></th></tr></thead><tbody id="behaviorRows">'+rows()+'</tbody></table></div></section><div id="behaviorDetail">'+detailHTML()+'</div>';
 }
 function chart(history){
  const valid=history.filter(h=>Number.isFinite(h.score));if(!valid.length)return '<p class="settings-muted">'+H('Noch keine bewerteten Messungen. Nach dem Training werden neue Minuten bewertet.')+'</p>';
  const w=700,h=180,l=36,r=20,t=13,b=27,from=history[0].bucket,to=Math.max(from+60,history.at(-1).bucket),x=v=>l+(v-from)/(to-from)*(w-l-r),y=v=>t+(100-v)/100*(h-t-b);
  let d='',prev=null;
  for(const sample of history){if(!Number.isFinite(sample.score)){prev=null;continue}d+=(prev!==null&&sample.bucket-prev===60?'L':'M')+x(sample.bucket).toFixed(1)+' '+y(sample.score).toFixed(1)+' ';prev=sample.bucket}
  return '<div class="behavior-graph"><svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+H('Verlauf des Abweichungswerts von 0 bis 100')+'">'+[0,25,50,75,100].map(v=>'<line x1="'+l+'" y1="'+y(v)+'" x2="'+(w-r)+'" y2="'+y(v)+'" class="behavior-grid"/><text x="2" y="'+(y(v)+4)+'">'+v+'</text>').join('')+'<line x1="'+l+'" y1="'+y(60)+'" x2="'+(w-r)+'" y2="'+y(60)+'" class="behavior-threshold"/><path d="'+d+'" class="behavior-line"/>'+valid.map(v=>'<circle cx="'+x(v.bucket)+'" cy="'+y(v.score)+'" r="'+(v.score>=60?4:2.5)+'" class="'+(v.score>=60?'behavior-point warning':'behavior-point')+'"><title>'+fmt(v.bucket)+': '+num(v.score)+'/100</title></circle>').join('')+'<text x="'+l+'" y="'+(h-5)+'">'+E(L.timeOnly(from*1000))+'</text><text x="'+(w-r)+'" y="'+(h-5)+'" text-anchor="end">'+E(L.timeOnly(to*1000))+'</text></svg><p class="settings-muted">'+H('0–100: Abweichung, keine Infektionswahrscheinlichkeit. Gestrichelte Linie: Warnschwelle 60.')+'</p></div>';
 }
 function detailHTML(){
  const a=selected();if(!a)return '<section class="panel system-panel"><p>'+H('Wähle ein Gerät für Messverlauf und Normalprofil.')+'</p></section>';
  const d=detail?.agent===a.id?detail.sources[source]:null,s=a.sources[source];
  return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+E(a.label)+'</h2><p>'+E(ManPollZones.name(a.zone_id))+' · '+E(a.platform)+'</p></div><button id="behaviorClose" class="button secondary">'+H('Schließen')+'</button></div><div class="behavior-tabs">'+Object.keys(labels).slice(0,2).map(src=>'<button class="button '+(source===src?'primary':'secondary')+'" data-behavior-source="'+src+'">'+H(labels[src])+'</button>').join('')+'</div><div id="behaviorChart">'+(d?detailChart(d):'<p>'+H('Laden …')+'</p>')+'</div>'+
  '<div class="behavior-training"><h3>'+H('Normalprofil')+'</h3><p>'+H('Mindestens zwölf unauffällige Minuten aus einem geprüften Zeitraum. Referenz bleibt unverändert, bis sie ausdrücklich neu erstellt wird.')+'</p><p>'+num(s.samples)+' '+H('geeignete Messungen in den letzten vier Stunden')+(s.model?' · '+H('Trainiert')+': '+fmt(s.model.created)+' · '+num(s.model.n)+' '+H('Messungen'):'')+'</p>'+
  (a.can_train?'<form id="behaviorTrain"><div class="settings-grid"><label class="settings-field"><span>'+H('Geprüfter Referenzzeitraum')+'</span><select id="behaviorMinutes" class="resp-field"><option value="30">30 min</option><option value="60" selected>60 min</option><option value="120">120 min</option><option value="240">240 min</option></select></label><label class="settings-field"><span>'+H('Kennwort bestätigen')+'</span><input id="behaviorPassword" class="resp-field" type="password" maxlength="128" autocomplete="current-password" required></label></div><label class="behavior-confirm"><input id="behaviorReviewed" type="checkbox" required> '+H('Ich habe den ausgewählten Zeitraum geprüft und bestätige normales Verhalten.')+'</label><button class="button primary" type="submit">'+H(s.model?'Normalprofil neu erstellen':'Normalprofil erstellen')+'</button></form>':'<p class="settings-muted">'+H('Nur berechtigte Zonen-Administratoren können ein Normalprofil erstellen.')+'</p>')+'</div></section>';
 }
 function detailChart(d){
  const history=d.history||[],last=history.at(-1),finding=[...history].reverse().find(x=>x.score>=60),signals=[...history].reverse().find(x=>x.signals.length);
  return chart(history)+(last?'<div class="behavior-current">'+Object.entries(last.metrics).map(([k,v])=>'<div><small>'+H(labels[k]||k)+'</small><b>'+num(v)+(k.endsWith('_pct')?' %':'')+'</b></div>').join('')+'</div>':'')+
  (finding?'<h3>'+H('Letzte auffällige Abweichung')+' · '+fmt(finding.bucket)+'</h3><div class="table-scroll"><table><thead><tr><th>'+H('Merkmal')+'</th><th>'+H('Beobachtet')+'</th><th>'+H('Normalwert')+'</th><th>'+H('Abweichung')+'</th></tr></thead><tbody>'+finding.reasons.map(r=>'<tr><td>'+H(labels[r.feature]||r.feature)+'</td><td>'+num(r.observed)+'</td><td>'+num(r.reference)+'</td><td>'+num(r.deviation)+'</td></tr>').join('')+'</tbody></table></div>':'')+
  (signals?'<p class="settings-muted">'+H('Zuletzt gemeldete Regelindikatoren')+' · '+fmt(signals.bucket)+': '+E(signals.signals.join(', '))+'</p>':'')+
  '<p class="settings-muted">'+H('KI-Telemetrie stammt nur aus gemeldeten KI-Protokollen. Fehlende Messwerte bedeuten nicht, dass keine Bedrohung vorliegt.')+'</p>';
 }
 function draw(full=false){
  if(!id('behaviorBody'))return;
  if(snapshot){if(full||!id('behaviorRows'))id('behaviorBody').innerHTML=shell();else{ id('behaviorRows').innerHTML=rows();const list=visible(),counts=[list.length,list.filter(a=>Object.values(a.sources).some(s=>s.model)).length,list.reduce((n,a)=>n+a.sources.endpoint.findings+a.sources.ai.findings,0)];id('behaviorSummary')?.querySelectorAll('strong').forEach((el,i)=>el.textContent=L.number(counts[i])); if(detail&&id('behaviorChart'))id('behaviorChart').innerHTML=detailChart(detail.sources[source]); }}
  if(id('behaviorNotice'))id('behaviorNotice').textContent=error;L.apply();
 }
 async function load(full=false){
  if(busy||training||!id('behaviorRoot')||!ManPollResponse.isLive()||!ManPollZones.session())return;
  busy=true;const g=epoch;
  try{const next=await ManPollResponse.request('/api/admin/behavior');if(g!==epoch)return;snapshot=next;if(device&&!selected()){device='';detail=null;full=true}
   if(device){const d=await ManPollResponse.request('/api/admin/behavior/detail',{agent:device});if(g!==epoch||d.agent!==device)return;detail=d}
   error='';draw(full);
  }catch(e){if(g===epoch){error=e.message;draw()}}
  finally{if(g===epoch){busy=false;clearTimeout(timer);if(id('behaviorRoot'))timer=setTimeout(()=>load(),15000)}}
 }
 function invalidate(){id('behaviorRoot')?.remove();epoch++;snapshot=null;detail=null;device='';source='endpoint';search='';error='';busy=false;training=false;clearTimeout(timer)}
 function bind(){load(true)}
 document.addEventListener('input',e=>{if(e.target.id==='behaviorSearch'){search=e.target.value;if(id('behaviorRows'))id('behaviorRows').innerHTML=rows()}});
 document.addEventListener('click',async e=>{
  if(e.target.id==='behaviorReload'){await load(true);return}
  if(e.target.id==='behaviorClose'){device='';detail=null;if(id('behaviorDetail'))id('behaviorDetail').innerHTML=detailHTML();return}
  const a=e.target.closest?.('[data-behavior-device]')?.dataset.behaviorDevice;
  if(a&&visible().some(x=>x.id===a)){epoch++;busy=false;clearTimeout(timer);device=a;detail=null;source='endpoint';if(id('behaviorDetail'))id('behaviorDetail').innerHTML=detailHTML();await load(true);return}
  const src=e.target.closest?.('[data-behavior-source]')?.dataset.behaviorSource;
  if(['endpoint','ai'].includes(src)){source=src;if(id('behaviorDetail'))id('behaviorDetail').innerHTML=detailHTML()}
 });
 document.addEventListener('submit',async e=>{
  if(e.target.id!=='behaviorTrain')return;e.preventDefault();
  const a=selected();if(!a?.can_train||training)return;
  const g=epoch,button=e.target.querySelector('button[type=submit]');training=true;button.disabled=true;
  try{await ManPollResponse.request('/api/admin/behavior/train',{agent:a.id,source,minutes:Number(id('behaviorMinutes').value),reviewed:id('behaviorReviewed').checked,password:id('behaviorPassword').value});
   if(g===epoch){id('behaviorPassword').value='';error='';training=false;await load(true)}
  }catch(err){if(g===epoch){error=err.message;draw()}}
  finally{if(g===epoch)training=false;button.disabled=false}
 });
 return {render,bind,invalidate,draw};
})();
