'use strict';
window.VigilynDetection=(()=>{
 const L=VigilynLocale,H=L.h,E=L.escape,id=x=>document.getElementById(x);
 const labels={open:'Offen',investigating:'In Prüfung',closed:'Geschlossen'};
 const kinds={signal:'Signal',sigma:'Sigma',threshold:'Schwellenwert',yara:'YARA'};
 const deTitles={"Reported process activity burst":"Gemeldete auffällige Prozessaktivität","Reported external TCP connection burst":"Gemeldete auffällige TCP-Verbindungen","Repeated authentication failures":"Wiederholte Anmeldefehler","Reported security monitoring impairment":"Gemeldete Manipulation der Überwachung","Reported access policy violation":"Gemeldeter Verstoß gegen Zugriffsrichtlinien","Reported prompt manipulation":"Gemeldete Prompt-Manipulation","Reported denied AI tool operation":"Gemeldeter unerlaubter KI-Toolaufruf","Reported AI data disclosure":"Gemeldete KI-Datenweitergabe","Reported knowledge-base integrity issue":"Gemeldete Wissensbasis-Manipulation","Reported model access policy alert":"Gemeldeter Modellzugriffsverstoß","Reported scanner detection":"Gemeldeter Scanner-Treffer","Reported suspicious execution":"Gemeldete verdächtige Ausführung","Reported data loss alert":"Gemeldeter Datenverlust-Hinweis","Reviewed reference deviation":"Abweichung von überprüfter Referenz","Reviewed AI reference deviation":"KI-Abweichung von überprüfter Referenz","Reported unusual mass file changes":"Gemeldete ungewöhnliche Massenumbenennungen","Reported repeated login failures":"Gemeldete gehäufte Anmeldefehler","Reported large external AI transfer":"Gemeldeter großer externer KI-Transfer","YARA laboratory canary (not malware)":"YARA-Testmarkierung (keine Schadsoftware)","YARA script download/execution indicators":"YARA-Indikatoren für Skript-Download und Ausführung","YARA process-injection API indicators":"YARA-API-Indikatoren für Prozessinjektion"};
 const title=f=>E(L.lang()==='de'?(deTitles[f.title]||f.title):f.title);
 const sources={endpoint:'Endpunkt',identity:'Identität',network:'Netzwerk',cloud:'Cloud',ai:'KI / LLM'};
 let snapshot=null,detail=null,selected='',filter='all',timer=null,epoch=0,busy=false,error='';
 const date=t=>t?E(L.dateTime(t*1000)):'–',risk=n=>'<span class="tag '+(n>=75?'warn':'')+'">'+E(n)+' / 100</span>';
 const scope=()=>ManPollZones.filter(snapshot?.cases||[]);
 const technique=t=>/^T[0-9]{4}(\.[0-9]{3})?$/.test(t)?'<a class="table-link" href="https://attack.mitre.org/techniques/'+E(t.replace('.','/'))+'/" target="_blank" rel="noopener noreferrer">'+E(t)+'</a>':'';
 function render(){
  return '<div id="detectionRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Server-Vorfälle')+'</h1><p class="subtitle">'+H('Regel-Treffer, Belege und dokumentierte Untersuchungen.')+'</p></div><button id="detectionRefresh" class="button secondary">'+H('Aktualisieren')+'</button></header>'+
   (ManPollResponse.isLive()?'<p class="settings-muted" role="status" id="detectionNotice"></p><div id="detectionBody"><section class="panel system-panel">'+H('Laden …')+'</section></div>':'<section class="panel system-panel">'+H('Server-Erkennungen benötigen echte PQ-Agenten. Die Browseranalyse bleibt separat verfügbar.')+'</section>')+'</div>';
 }
 function tableRows(){
  const rows=scope().filter(c=>filter==='all'||(filter==='lab'?c.risk<50:c.risk>=50&&c.status===filter));
  return rows.map(c=>'<tr><td><button class="table-link" data-detection-case="'+E(c.id)+'">'+E(c.label||c.agent)+'</button><small>'+E(c.id.slice(0,12))+' · '+E(ManPollZones.name(c.zone_id))+'</small></td><td>'+risk(c.risk)+(c.risk<50?' <span class="tag">Labor</span>':'')+'</td><td>'+E(c.total)+'</td><td>'+H(labels[c.status]||c.status)+'</td><td>'+date(c.last_at)+'</td></tr>').join('')||'<tr><td colspan="5">'+H('Keine passenden Vorfälle.')+'</td></tr>';
 }
 function shell(){
  const cases=scope(),open=cases.filter(c=>c.risk>=50&&c.status!=='closed').length;
  return '<div class="behavior-summary"><section class="panel behavior-metric"><small>'+H('Offene Vorfälle')+'</small><strong>'+open+'</strong></section><section class="panel behavior-metric"><small>'+H('Erkennungsregeln')+'</small><strong>'+snapshot.rules.length+'</strong></section><section class="panel behavior-metric"><small>'+H('Labortests')+'</small><strong>'+cases.filter(c=>c.risk<50).length+'</strong></section></div>'+
   '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Vorfälle')+'</h2><p>'+H('Die neuesten Fälle (maximal 300 im berechtigten Bereich).')+'</p></div><span class="live-indicator is-live"><i></i>Live · 10 s</span></div><div class="device-filters"><label for="detectionFilter">'+H('Status')+'</label><select id="detectionFilter" class="resp-field">'+[['all','Alle Vorfälle'],['open','Offen'],['investigating','In Prüfung'],['closed','Geschlossen'],['lab','Labortests']].map(([v,n])=>'<option value="'+v+'" '+(v===filter?'selected':'')+'>'+H(n)+'</option>').join('')+'</select></div><div class="table-scroll"><table><thead><tr><th>'+H('Gerät')+'</th><th>'+H('Risiko')+'</th><th>'+H('Regel-Treffer')+'</th><th>'+H('Status')+'</th><th>'+H('Letztes Ereignis')+'</th></tr></thead><tbody id="detectionRows">'+tableRows()+'</tbody></table></div></section><div id="detectionDetail">'+detailHTML()+'</div>'+
   '<details class="panel system-panel"><summary>'+H('Aktive serverseitige Regeln')+'</summary><p class="settings-muted">'+H('Regeln bewerten gemeldete Signale; keine vollständige MITRE-Abdeckung.')+'</p><div class="table-scroll"><table><thead><tr><th>'+H('Regel')+'</th><th>'+H('Quelle')+'</th><th>MITRE ATT&amp;CK</th><th>'+H('Risiko')+'</th></tr></thead><tbody>'+snapshot.rules.map(f=>'<tr><td><strong>'+title(f)+'</strong><small>'+E(f.rule_id)+' · '+E(kinds[f.kind]||f.kind)+'</small></td><td>'+H(sources[f.source]||f.source)+'</td><td>'+f.techniques.map(technique).join(' ')+'</td><td>'+risk(f.risk)+'</td></tr>').join('')+'</tbody></table></div></details>';
 }
 function chart(findings){
  if(!findings.length)return '<p class="settings-muted">'+H('Keine gespeicherten Treffer.')+'</p>';
  const w=700,h=180,l=36,r=20,t=15,b=30,from=findings[0].received,to=Math.max(from+1,findings.at(-1).received),x=n=>l+(n-from)/(to-from)*(w-l-r),y=n=>t+(100-n)/100*(h-t-b);
  return '<div class="behavior-graph"><svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+H('Chronologischer Verlauf der Regel-Treffer')+'">'+[0,25,50,75,100].map(v=>'<line x1="'+l+'" y1="'+y(v)+'" x2="'+(w-r)+'" y2="'+y(v)+'" stroke="var(--border)"/><text x="'+(l-5)+'" y="'+(y(v)+4)+'" text-anchor="end">'+v+'</text>').join('')+findings.map(f=>'<circle cx="'+x(f.received).toFixed(1)+'" cy="'+y(f.risk).toFixed(1)+'" r="5" fill="var(--cyan)"><title>'+title(f)+' · '+E(f.risk)+'</title></circle>').join('')+'<text x="'+l+'" y="'+(h-5)+'">'+date(from)+'</text><text x="'+(w-r)+'" y="'+(h-5)+'" text-anchor="end">'+date(to)+'</text></svg></div>';
 }
 function detailHTML(){
  if(!detail)return selected?'<section class="panel system-panel">'+H('Laden …')+'</section>':'';
  const d=detail,fs=d.findings||[],canReview=d.can_review&&ManPollZones.can(d.zone_id,'respond');
  return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Vorfall')+' '+E(d.id.slice(0,12))+'</h2><p>'+E(d.agent)+' · '+E(ManPollZones.name(d.zone_id))+' · '+H(labels[d.status])+'</p></div>'+risk(d.risk)+'</div><p class="settings-muted">'+H('Zeitliche Korrelation pro Gerät und Zone, keine bewiesene Angriffskette. Risiko ist keine Wahrscheinlichkeit.')+'</p>'+
   '<div class="actions">'+(canReview?Object.entries(labels).filter(([v])=>v!==d.status).map(([v,n])=>'<button class="button secondary" data-detection-status="'+v+'">'+H(n)+'</button>').join(''):'')+'<button class="button secondary" id="detectionClose">'+H('Schließen')+'</button></div>'+
   (d.can_respond&&d.risk>=50?ManPollResponse.caseActions([d.agent],true,d.zone_id):'')+
   '<h3>'+H('Vorfallverlauf')+'</h3>'+chart(fs)+'<p class="settings-muted">'+E(fs.length)+' / '+E(d.total)+' '+H('gespeicherte Treffer')+'</p><div class="incident-timeline">'+fs.map(f=>'<article class="incident-event"><div class="incident-time">'+date(f.received)+'</div><div class="incident-dot" style="--event-color:var(--cyan)"></div><div class="incident-event-body"><div class="incident-event-top"><span class="tag">'+E(kinds[f.kind]||f.kind)+'</span>'+risk(f.risk)+'</div><strong>'+title(f)+'</strong><p>'+E(f.evidence)+'</p><small>'+E(f.rule_id)+' · '+E(f.event_id)+'</small><div>'+f.techniques.map(technique).join(' ')+'</div>'+(f.reported_at?'<small>'+H('Gemeldete Zeit')+' '+E(L.dateTime(f.reported_at))+'</small>':'')+'</div></article>').join('')+'</div></section>';
 }
 function draw(){
  if(!id('detectionRoot'))return;
  id('detectionNotice').textContent=error||'PQ · '+H('Nur gemeldete Telemetrie; kein automatischer Eingriff durch diese Engine.');
  if(snapshot){const open=id('detectionBody').querySelector('details')?.open;id('detectionBody').innerHTML=shell();if(open)id('detectionBody').querySelector('details').open=true}
  else id('detectionBody').innerHTML='<section class="panel system-panel">'+H('Keine aktuellen Serverdaten.')+'</section>';
 }
 async function load(){
  if(busy||!id('detectionRoot')||ManPollResponse.locked()||!ManPollResponse.isLive())return;
  const gen=epoch;busy=true;clearTimeout(timer);
  try{
   const next=await ManPollResponse.request('/api/admin/detection');
   if(gen!==epoch||!id('detectionRoot'))return;
   snapshot=next;error='';
   if(selected&&!scope().some(c=>c.id===selected)){selected='';detail=null}
   if(selected){const cid=selected,d=await ManPollResponse.request('/api/admin/detection/detail',{id:cid});if(gen!==epoch)return;if(selected===cid)detail=d}
   draw();
  }catch(e){if(gen===epoch){snapshot=null;detail=null;selected='';error=e.message;draw()}}
  finally{if(gen===epoch){busy=false;if(id('detectionRoot'))timer=setTimeout(load,10000)}}
 }
 async function setStatus(v){
  if(busy||!detail?.can_review)return;
  const gen=epoch;let statusError='';busy=true;clearTimeout(timer);
  try{const d=await ManPollResponse.request('/api/admin/detection/status',{id:detail.id,status:v,revision:detail.revision});if(gen===epoch){detail=d;error=''}}
  catch(e){if(gen===epoch)statusError=e.message}
  finally{if(gen===epoch){busy=false;await load();if(gen===epoch&&statusError&&id('detectionNotice'))id('detectionNotice').textContent=statusError}}
 }
 function invalidate(){id('detectionRoot')?.remove();epoch++;clearTimeout(timer);snapshot=null;detail=null;selected='';filter='all';error='';busy=false}
 function bind(){
  const root=id('detectionRoot');if(!root)return;
  root.addEventListener('change',ev=>{if(ev.target.id==='detectionFilter'){filter=ev.target.value;id('detectionRows').innerHTML=tableRows()}});
  root.addEventListener('click',ev=>{
   const b=ev.target.closest('button');if(!b)return;
   if(b.id==='detectionRefresh')load();
   if(b.dataset.detectionCase&&!busy){selected=b.dataset.detectionCase;detail=null;id('detectionDetail').innerHTML=detailHTML();load()}
   if(b.id==='detectionClose'){selected='';detail=null;id('detectionDetail').innerHTML=''}
   if(b.dataset.detectionStatus)setStatus(b.dataset.detectionStatus);
  });
  if(ManPollResponse.isLive())load();
 }
 return {render,bind,invalidate};
})();
