'use strict';
window.VigilynDetection=(()=>{
 const L=VigilynLocale,H=L.h,E=L.escape,id=x=>document.getElementById(x);
 const labels={open:'Offen',investigating:'In Prüfung',closed:'Geschlossen'};
 const kinds={signal:'Signal',sigma:'Sigma',threshold:'Schwellenwert',yara:'YARA'};
 const deTitles={"Reported process activity burst":"Gemeldete auffällige Prozessaktivität","Reported external TCP connection burst":"Gemeldete auffällige TCP-Verbindungen","Repeated authentication failures":"Wiederholte Anmeldefehler","Reported security monitoring impairment":"Gemeldete Manipulation der Überwachung","Reported access policy violation":"Gemeldeter Verstoß gegen Zugriffsrichtlinien","Reported prompt manipulation":"Gemeldete Prompt-Manipulation","Reported denied AI tool operation":"Gemeldeter unerlaubter KI-Toolaufruf","Reported AI tool policy alert":"Gemeldeter KI-Toolrichtlinienverstoß","Reported AI data protection alert":"Gemeldeter KI-Datenschutzalarm","Reported knowledge-base integrity issue":"Gemeldete Wissensbasis-Manipulation","Reported model access policy alert":"Gemeldeter Modellzugriffsverstoß","Reported scanner detection":"Gemeldeter Scanner-Treffer","Reported suspicious execution":"Gemeldete verdächtige Ausführung","Reported data loss alert":"Gemeldeter Datenverlust-Hinweis","Reviewed reference deviation":"Abweichung von überprüfter Referenz","Reviewed AI reference deviation":"KI-Abweichung von überprüfter Referenz","Reported unusual mass file changes":"Gemeldete ungewöhnliche Massenumbenennungen","Reported repeated login failures":"Gemeldete gehäufte Anmeldefehler","Reported large external AI transfer":"Gemeldeter großer externer KI-Transfer","YARA laboratory canary (not malware)":"YARA-Testmarkierung (keine Schadsoftware)","YARA script download/execution indicators":"YARA-Indikatoren für Skript-Download und Ausführung","YARA process-injection API indicators":"YARA-API-Indikatoren für Prozessinjektion"};
 const title=f=>E(L.lang()==='de'?(deTitles[f.title]||f.title):f.title);
 const sources={endpoint:'Endpunkt',identity:'Identität',network:'Netzwerk',cloud:'Cloud',ai:'KI / LLM'};
 let snapshot=null,detail=null,selected='',filter='all',reviewFilter='all',caseQuery='',caseDraft='',caseSort='recent',casePage=1,sourceFilter='all',linkFilter='',ruleQuery='',ruleSource='all',timer=null,epoch=0,busy=false,queued=false,error='';
 const verdicts={actionable:'Handlungsbedarf',benign:'Unbedenklich',inconclusive:'Unklar'};
 const reviewBadge=r=>!r?.verdict?'<span class="tag">'+H('Nicht bewertet')+'</span>':'<span class="tag '+(r.state==='outdated'?'warn':'')+'">'+H(r.state==='outdated'?'Bewertung überholt':verdicts[r.verdict]||'Nicht bewertet')+'</span>';
 const date=t=>t?E(L.dateTime(t*1000)):'–',risk=n=>'<span class="tag '+(n>=75?'warn':'')+'">'+E(n)+' / 100</span>';
 const scope=()=>ManPollZones.filter(snapshot?.cases||[]);
 const devices=()=>ManPollZones.filter(snapshot?.device_risks||[]);
 const priority=n=>n==null?'<span class="tag">'+H('Keine aktuelle Evidenz')+'</span>':risk(n);
 const advice={verify_endpoint:'Endpunktbefunde und Scannerstatus prüfen.',review_identity:'Anmeldungen und Kontorichtlinien prüfen.',review_network:'Verbindungs- und DLP-Meldungen prüfen.',review_cloud:'Cloud-Zugriffsrichtlinien prüfen.',review_ai:'KI-Gateway-Richtlinien und gemeldete Entscheidungen prüfen.'};
 const technique=t=>/^T[0-9]{4}(\.[0-9]{3})?$/.test(t)?'<a class="table-link" href="https://attack.mitre.org/techniques/'+E(t.replace('.','/'))+'/" target="_blank" rel="noopener noreferrer">'+E(t)+'</a>':'';
 function render(){
  return '<div id="detectionRoot" class="system-settings"><header class="page-head"><div><h1>'+H('Server-Vorfälle')+'</h1><p class="subtitle">'+H('Regel-Treffer, Belege und dokumentierte Untersuchungen.')+'</p></div><button id="detectionRefresh" class="button secondary">'+H('Aktualisieren')+'</button></header>'+
   (ManPollResponse.isLive()?'<p class="settings-muted" role="status" id="detectionNotice"></p><div id="detectionBody"><section class="panel system-panel">'+H('Laden …')+'</section></div>':'<section class="panel system-panel">'+H('Server-Erkennungen benötigen echte PQ-Agenten. Die Browseranalyse bleibt separat verfügbar.')+'</section>')+'</div>';
 }
 function tableRows(){
  const rows=scope();
  return rows.map(c=>'<tr><td><button class="table-link" data-detection-case="'+E(c.id)+'">'+E(c.label||c.agent)+'</button><small>'+E(c.id.slice(0,12))+' · '+E(ManPollZones.name(c.zone_id))+'</small></td><td>'+risk(c.risk)+(c.risk<50?' <span class="tag">Labor</span>':'')+'</td><td>'+E(c.total)+'</td><td>'+H(labels[c.status]||c.status)+'</td><td>'+reviewBadge(c.review)+'</td><td>'+date(c.last_at)+'</td></tr>').join('')||'<tr><td colspan="6">'+H('Keine passenden Vorfälle.')+'</td></tr>';
 }
 function deviceInventory(){
  return '<section class="panel system-panel" id="riskInventory"><div class="panel-head"><div><h2>'+H('Geräterisiko')+'</h2><p>'+H('Priorität aus offenen Befunden der letzten 24 Stunden; kein Nachweis eines sicheren Geräts.')+'</p></div><span class="tag">24 h</span></div><div class="table-scroll"><table><thead><tr><th>'+H('Gerät')+'</th><th>'+H('Risiko')+'</th><th>'+H('Quellen')+'</th><th>'+H('Status')+'</th><th>'+H('Letztes Ereignis')+'</th></tr></thead><tbody>'+devices().map(d=>'<tr><td>'+(d.case_id?'<button class="table-link" data-detection-case="'+E(d.case_id)+'">'+E(d.label||d.agent)+'</button>':'<strong>'+E(d.label||d.agent)+'</strong>')+'<small>'+E(ManPollZones.name(d.zone_id))+' · '+E(d.platform)+'</small></td><td>'+priority(d.score)+'</td><td>'+d.sources.map(x=>H(sources[x]||x)).join(' · ')+'</td><td>'+H(d.online?'Online':'Offline')+'</td><td>'+date(d.last_finding)+'</td></tr>').join('')+'</tbody></table></div></section>';
 }
 function investigation(d){
  const a=d.investigation;if(!a)return '';
  const src=a.sources||[];
  return '<section class="investigation-panel" id="investigationGraph"><div class="panel-head"><div><h3>'+H('Zusammenhänge & Empfehlungen')+'</h3><p>'+H('Quellen auswählen, um die zugehörigen Belege zu sehen.')+'</p></div>'+priority(a.score)+'</div><div class="investigation-root">'+H('Vorfall')+' · '+E(d.id.slice(0,12))+'<small>'+H('Zeitlich gruppiert, keine bewiesene Kausalität.')+'</small></div><div class="investigation-spine" aria-hidden="true"></div><div class="investigation-nodes">'+src.map(r=>'<button type="button" class="investigation-node" data-source-filter="'+E(r.source)+'" aria-pressed="'+(sourceFilter===r.source)+'"><strong>'+H(sources[r.source]||r.source)+'</strong><span>'+E(r.count)+' '+H('Regel-Treffer')+'</span><span class="investigation-meter" aria-hidden="true"><i style="width:'+Math.max(0,Math.min(100,Number(r.max_risk)||0))+'%"></i></span><small>'+H('Risiko')+' '+E(r.max_risk)+' / 100</small></button>').join('')+'</div><div class="investigation-explain"><div><small>'+H('Aktueller Einzelwert')+'</small><strong>'+E(a.base??'–')+'</strong></div><div><small>'+H('Quellenbonus')+'</small><strong>+'+E(a.corroboration)+'</strong></div><div><small>'+H('Halbwertszeit')+'</small><strong>6 h</strong></div></div><p class="settings-muted">'+H('Mehrere Quellen können die Priorität erhöhen. Wiederholungen derselben Quelle werden nicht addiert.')+'</p><h4>'+H('Empfohlene Prüfungen')+'</h4><ul class="investigation-advice">'+(a.recommendations||[]).filter(k=>advice[k]).map(k=>'<li>'+H(advice[k])+'</li>').join('')+'</ul><button type="button" class="button secondary" data-source-filter="all" aria-pressed="'+(sourceFilter==='all'&&!linkFilter)+'">'+H('Alle Belege')+'</button></section>';
 }
 const options=(rows,value)=>rows.map(([v,n])=>'<option value="'+E(v)+'" '+(v===value?'selected':'')+'>'+H(n)+'</option>').join('');
 function requestURL(){const [zone,subtree]=ManPollZones.scopeKey();return '/api/admin/detection?'+new URLSearchParams({zone,subtree:subtree?'1':'0',status:filter,review:reviewFilter,query:caseQuery,sort:caseSort,page:String(casePage)}).toString()}
 function shell(){
  const n=snapshot.summary||{},pages=snapshot.pages||1,total=snapshot.total||0;
  return '<section class="panel system-panel case-triage" id="caseTriage"><div class="panel-head"><div><h2>'+H('Vorfall-Triage')+'</h2><p>'+H('Gespeicherte Fälle in der ausgewählten Zone; Labortests sind separat gezählt.')+'</p></div><span class="live-indicator is-live"><i></i>Live · 10 s</span></div>'+
   '<div class="triage-metrics"><button type="button" class="triage-metric" data-case-quick="active"><small>'+H('Offene Vorfälle')+'</small><strong>'+E(n.active||0)+'</strong></button><button type="button" class="triage-metric" data-case-quick="priority"><small>'+H('Hohe Priorität')+' ≥ 75</small><strong>'+E(n.priority||0)+'</strong></button><button type="button" class="triage-metric" data-case-quick="pending"><small>'+H('Prüfung ausstehend')+'</small><strong>'+E(n.pending||0)+'</strong><small>'+H('Bewertung überholt')+': '+E(n.outdated||0)+'</small></button><button type="button" class="triage-metric" data-case-quick="lab"><small>'+H('Labortests')+'</small><strong>'+E(n.lab||0)+'</strong></button></div>'+
   '<form id="caseFilterForm" class="triage-filters"><label>'+H('Fall suchen')+'<input id="triageCaseSearch" type="search" maxlength="120" class="resp-field" value="'+E(caseDraft)+'" placeholder="'+H('Gerät oder Fall-ID')+'"></label><label>'+H('Status')+'<select id="detectionFilter" class="resp-field">'+options([['all','Alle Vorfälle'],['active','Offene Vorfälle'],['priority','Hohe Priorität'],['open','Offen'],['investigating','In Prüfung'],['closed','Geschlossen'],['lab','Labortests']],filter)+'</select></label><label>'+H('Bewertung')+'<select id="caseReviewFilter" class="resp-field">'+options([['all','Alle Bewertungen'],['pending','Prüfung ausstehend'],['unreviewed','Nicht bewertet'],['outdated','Bewertung überholt'],['current','Aktuell bewertet']],reviewFilter)+'</select></label><label>'+H('Sortierung')+'<select id="caseSort" class="resp-field">'+options([['recent','Neueste zuerst'],['priority','Höchstes Risiko zuerst'],['oldest','Älteste zuerst']],caseSort)+'</select></label><button type="submit" class="button primary">'+H('Suchen')+'</button><button type="button" class="button secondary" id="caseReset">'+H('Zurücksetzen')+'</button></form>'+
   '<div class="table-scroll"><table><thead><tr><th>'+H('Gerät')+'</th><th>'+H('Risiko')+'</th><th>'+H('Regel-Treffer')+'</th><th>'+H('Status')+'</th><th>'+H('Bewertung')+'</th><th>'+H('Letztes Ereignis')+'</th></tr></thead><tbody id="detectionRows">'+tableRows()+'</tbody></table></div>'+
   '<div class="triage-pagination"><span role="status">'+E(total)+' '+H('Passende Fälle')+' · '+H('Seite')+' '+E(snapshot.page)+' / '+E(pages)+'</span><div><button type="button" id="casePrev" class="button secondary" '+(casePage<=1?'disabled':'')+'>'+H('Zurück')+'</button><button type="button" id="caseNext" class="button secondary" '+(casePage>=pages?'disabled':'')+'>'+H('Weiter')+'</button></div></div></section><div id="detectionDetail">'+detailHTML()+'</div>'+deviceInventory()+ruleCatalog();
 }
 function ruleRows(){
  const stats=new Map();
  for(const r of ManPollZones.filter(snapshot?.rule_stats||[])){const n=stats.get(r.rule_id)||{findings:0,cases:0,benign:0,actionable:0,inconclusive:0};for(const k of Object.keys(n))n[k]+=Number(r[k])||0;stats.set(r.rule_id,n)}
  const q=ruleQuery.trim().toLowerCase();
  return (snapshot?.rules||[]).filter(f=>(ruleSource==='all'||f.source===ruleSource)&&(!q||[f.rule_id,L.lang()==='de'?(deTitles[f.title]||f.title):f.title,f.condition||'',...f.techniques].join(' ').toLowerCase().includes(q))).map(f=>{
   const n=stats.get(f.rule_id)||{findings:0,cases:0,benign:0,actionable:0,inconclusive:0};
   return '<tr><td><strong>'+title(f)+'</strong><small>'+E(f.rule_id)+' · '+H(kinds[f.kind]||f.kind)+'</small><small class="rule-condition">'+E(f.condition||'–')+'</small></td><td>'+H(sources[f.source]||f.source)+'<div>'+f.techniques.map(technique).join(' ')+'</div></td><td>'+risk(f.risk)+'</td><td><strong>'+E(n.findings)+'</strong><small>'+E(n.cases)+' '+H('Vorfälle')+'</small></td><td><small>'+H('Handlungsbedarf')+': '+E(n.actionable)+'</small><small>'+H('Unbedenklich')+': '+E(n.benign)+'</small><small>'+H('Unklar')+': '+E(n.inconclusive)+'</small></td></tr>'
  }).join('')||'<tr><td colspan="5">'+H('Keine passenden Einträge.')+'</td></tr>';
 }
 function ruleCatalog(){
  return '<details class="panel system-panel" id="ruleCatalog"><summary>'+H('Regelkatalog')+' · '+E(snapshot.rules.length)+'</summary><p class="settings-muted">'+H('Regeln bewerten gemeldete Signale; keine vollständige MITRE-Abdeckung.')+' '+H('Zahlen beziehen sich auf gespeicherte Treffer und aktuelle Fallbewertungen im ausgewählten Zonenbereich, nicht auf Erkennungsgenauigkeit.')+'</p><div class="security-filter"><input type="search" id="ruleSearch" class="resp-field" value="'+E(ruleQuery)+'" placeholder="'+H('Regel suchen')+'" aria-label="'+H('Regel suchen')+'"><select id="ruleSource" aria-label="'+H('Quelle')+'"><option value="all">'+H('Alle Quellen')+'</option>'+Object.entries(sources).map(([v,n])=>'<option value="'+v+'" '+(ruleSource===v?'selected':'')+'>'+H(n)+'</option>').join('')+'</select></div><div class="table-scroll"><table><thead><tr><th>'+H('Regel')+'</th><th>'+H('Quelle')+' / MITRE ATT&amp;CK</th><th>'+H('Risiko')+'</th><th>'+H('Regel-Treffer')+'</th><th>'+H('Fallbewertungen')+'</th></tr></thead><tbody id="ruleRows">'+ruleRows()+'</tbody></table></div></details>';
 }
 const patterns={ai_endpoint:'KI-Richtlinienhinweis & Endpunktbefund',ai_network_transfer:'Gemeldeter erlaubter KI-Transfer & Netzwerkhinweis',ai_network_policy:'KI-Datenschutzhinweis & Netzwerkhinweis',process_network:'Prozessaktivität & Netzwerkaktivität',identity_cloud:'Anmeldefehler & Cloud-Richtlinienverstoß',file_endpoint:'Dateiänderungen & Endpunktbefund'};
 function explanation(d){
  const a=d.explanation;if(!a)return '';
  const bySeq=new Map((d.findings||[]).map(f=>[f.seq,f]));
  const links=a.links||[],dec=a.gateway_decisions||{};
  return '<section class="investigation-panel evidence-explanation" id="evidenceExplanation"><div class="panel-head"><div><h3>'+H('Erklärbare Vorfallanalyse')+'</h3><p>'+H('Nachvollziehbare Auswertung der gespeicherten Befunde; kein generatives KI-Modell.')+'</p></div></div>'+
   '<div class="evidence-stats"><div><span>'+H('Unterschiedliche Ereignisse')+'</span><strong>'+E(a.events)+'</strong></div><div><span>'+H('Erkennungsregeln')+'</span><strong>'+E(a.rules)+'</strong></div><div><span>'+H('Quellen')+'</span><strong>'+E(a.source_count)+'</strong></div></div>'+
   (dec.allow||dec.deny||dec.flag?'<div class="gateway-summary"><span>'+H('Gateway-Entscheidung')+'</span><span class="tag">'+H('Blockiert')+': '+E(dec.deny||0)+'</span><span class="tag">'+H('Markiert')+': '+E(dec.flag||0)+'</span><span class="tag">'+H('Erlaubt')+': '+E(dec.allow||0)+'</span></div><p class="settings-muted">'+H('Blockiert bedeutet nicht, dass ein Transfer stattgefunden hat.')+'</p>':'')+
   '<h4>'+H('Zeitlich nahe Befunde')+'</h4><p class="settings-muted">'+H('Gleiches Gerät und gleiche Zone, höchstens 10 Minuten Abstand. Keine bewiesene Kausalität.')+'</p>'+
   (links.length?'<div class="correlation-list">'+links.map(link=>'<button type="button" class="correlation-row" data-correlation="'+E(link.pattern)+'" aria-pressed="'+(linkFilter===link.pattern)+'"><span class="correlation-heading"><strong>'+H(patterns[link.pattern]||link.pattern)+'</strong><small>'+E(link.gap_seconds)+' s</small></span><span class="correlation-pair">'+link.findings.map(f=>'<span class="correlation-node"><strong>'+H(sources[f.source]||f.source)+'</strong><small>'+title(bySeq.get(f.seq)||{title:f.rule_id})+'</small></span>').join('<span class="correlation-connector" aria-hidden="true"></span>')+'</span><small>'+E(link.pair_count)+' '+H('Ereignispaare')+' · '+H('Belege auswählen')+'</small></button>').join('')+'</div>':'<p class="dash-placeholder">'+H('Keine passenden zeitlichen Beziehungen in den gespeicherten Befunden.')+'</p>')+
   '</section>';
 }
 function reviewPanel(d,canReview){
  if(d.risk<50)return '';
  const r=d.review||{};
  return '<section class="case-review"><div class="panel-head"><div><h3>'+H('Fallbewertung')+'</h3><p>'+H('Bewertungen dokumentieren die Prüfung und ändern keine Erkennungsregeln.')+'</p></div>'+reviewBadge(r)+'</div>'+
   (r.reviewed_at?'<p class="settings-muted">'+H('Letzte Bewertung')+': '+date(r.reviewed_at)+(r.verdict?' · '+H(verdicts[r.verdict]||''):'')+'</p>':'')+
   (r.state==='outdated'?'<p class="settings-muted">'+H('Neue Befunde seit der letzten Bewertung. Bitte erneut prüfen.')+'</p>':'')+
   (canReview&&d.findings?.length?'<div class="review-actions">'+Object.entries(verdicts).map(([v,n])=>'<button type="button" class="button secondary" data-case-verdict="'+v+'" aria-pressed="'+(r.state==='current'&&r.verdict===v)+'" '+(r.state==='current'&&r.verdict===v?'disabled':'')+'>'+H(n)+'</button>').join('')+'</div>':'')+'</section>';
 }
 function chart(findings){
  if(!findings.length)return '<p class="settings-muted">'+H('Keine gespeicherten Treffer.')+'</p>';
  findings=[...findings].sort((a,b)=>a.received-b.received||a.seq-b.seq);
  const w=700,h=180,l=36,r=20,t=15,b=30,from=findings[0].received,to=Math.max(from+1,findings.at(-1).received),x=n=>l+(n-from)/(to-from)*(w-l-r),y=n=>t+(100-n)/100*(h-t-b);
  return '<div class="behavior-graph"><svg viewBox="0 0 '+w+' '+h+'" role="img" aria-label="'+H('Chronologischer Verlauf der Regel-Treffer')+'">'+[0,25,50,75,100].map(v=>'<line x1="'+l+'" y1="'+y(v)+'" x2="'+(w-r)+'" y2="'+y(v)+'" stroke="var(--border)"/><text x="'+(l-5)+'" y="'+(y(v)+4)+'" text-anchor="end">'+v+'</text>').join('')+findings.map(f=>'<circle cx="'+x(f.received).toFixed(1)+'" cy="'+y(f.risk).toFixed(1)+'" r="5" fill="var(--cyan)"><title>'+title(f)+' · '+E(f.risk)+'</title></circle>').join('')+'<text x="'+l+'" y="'+(h-5)+'">'+date(from)+'</text><text x="'+(w-r)+'" y="'+(h-5)+'" text-anchor="end">'+date(to)+'</text></svg></div>';
 }
 const modelFeatures={cpu_pct:'CPU-Auslastung',memory_pct:'RAM-Auslastung',disk_pct:'Festplattenauslastung',process_count:'Prozesse',events:'Ereignisse',operations:'Operationen',bytes:'Bytes'};
 function modelHTML(f){const a=f.model_context;if(!a)return '';return '<div class="investigation-model"><strong>'+H('Gelernte Referenz')+' · '+E(a.score)+' / 100</strong>'+a.reasons.map(r=>'<small>'+H(modelFeatures[r.feature]||r.feature)+': '+E(L.number(r.observed))+' · '+H('Referenz')+' '+E(L.number(r.reference))+' · '+E(L.number(r.deviation))+' z (MAD)'+'</small>').join('')+'</div>'}
 function detailHTML(){
  if(!detail)return selected?'<section class="panel system-panel">'+H('Laden …')+'</section>':'';
  const d=detail,all=d.findings||[],link=d.explanation?.links?.find(x=>x.pattern===linkFilter),related=new Set(link?.findings?.map(f=>f.seq)||[]),fs=link?all.filter(f=>related.has(f.seq)):sourceFilter==='all'?all:all.filter(f=>f.source===sourceFilter),canReview=d.can_review&&ManPollZones.can(d.zone_id,'respond');
  return '<section class="panel system-panel"><div class="panel-head"><div><h2>'+H('Vorfall')+' '+E(d.id.slice(0,12))+'</h2><p>'+E(d.agent)+' · '+E(ManPollZones.name(d.zone_id))+' · '+H(labels[d.status])+'</p></div>'+risk(d.risk)+'</div><p class="settings-muted">'+H('Zeitliche Korrelation pro Gerät und Zone, keine bewiesene Angriffskette. Risiko ist keine Wahrscheinlichkeit.')+'</p>'+
   '<div class="actions">'+(canReview?Object.entries(labels).filter(([v])=>v!==d.status).map(([v,n])=>'<button class="button secondary" data-detection-status="'+v+'">'+H(n)+'</button>').join(''):'')+'<button class="button secondary" id="detectionClose">'+H('Schließen')+'</button></div>'+
   (d.can_respond&&d.risk>=50?ManPollResponse.caseActions([d.agent],true,d.zone_id):'')+
   reviewPanel(d,canReview)+explanation(d)+investigation(d)+'<h3>'+H('Vorfallverlauf')+'</h3>'+chart(fs)+'<p class="settings-muted">'+E(fs.length)+' / '+E(d.total)+' '+H('gespeicherte Treffer')+'</p><div class="incident-timeline">'+fs.map(f=>'<article class="incident-event"><div class="incident-time">'+date(f.received)+'</div><div class="incident-dot" style="--event-color:var(--cyan)"></div><div class="incident-event-body"><div class="incident-event-top"><span class="tag">'+E(kinds[f.kind]||f.kind)+'</span>'+risk(f.risk)+'</div><strong>'+title(f)+'</strong><p>'+E(f.evidence)+'</p>'+modelHTML(f)+(f.gateway_decision?'<small>'+H('Gateway-Entscheidung')+': '+H(({deny:'Blockiert',flag:'Markiert',allow:'Erlaubt',unknown:'Unbekannt'})[f.gateway_decision]||f.gateway_decision)+'</small>':'')+'<small>'+E(f.rule_id)+' · '+E(f.event_id)+'</small><div>'+f.techniques.map(technique).join(' ')+'</div>'+(f.reported_at?'<small>'+H('Gemeldete Zeit')+' '+E(L.dateTime(f.reported_at))+'</small>':'')+'</div></article>').join('')+'</div></section>';
 }
 function draw(){
  if(!id('detectionRoot'))return;
  id('detectionNotice').textContent=error||'PQ · '+H('Nur gemeldete Telemetrie; kein automatischer Eingriff durch diese Engine.');
  if(snapshot){const open=id('ruleCatalog')?.open,focus=document.activeElement?.id,search=['ruleSearch','triageCaseSearch'].includes(focus),at=search?id(focus).selectionStart:null,end=search?id(focus).selectionEnd:null;id('detectionBody').innerHTML=shell();if(open)id('ruleCatalog').open=true;if(focus&&id(focus)){id(focus).focus({preventScroll:true});if(search)id(focus).setSelectionRange(at,end)}}
  else id('detectionBody').innerHTML='<section class="panel system-panel">'+H('Keine aktuellen Serverdaten.')+'</section>';
 }
 async function load(){
  if(!id('detectionRoot')||ManPollResponse.locked()||!ManPollResponse.isLive())return;
  if(busy){queued=true;return}
  const gen=epoch,url=requestURL();busy=true;queued=false;clearTimeout(timer);
  try{
   const next=await ManPollResponse.request(url);
   if(gen!==epoch||!id('detectionRoot'))return;
   if(url!==requestURL()){queued=true;return}
   snapshot=next;casePage=next.page;error='';
   if(selected){const cid=selected;try{const d=await ManPollResponse.request('/api/admin/detection/detail',{id:cid});if(gen!==epoch)return;if(selected===cid){if(!ManPollZones.visible(d.zone_id)){selected='';detail=null;sourceFilter='all';linkFilter=''}else{detail=d;if(linkFilter&&!d.explanation?.links?.some(x=>x.pattern===linkFilter))linkFilter=''}}}catch(e){if(gen!==epoch)return;detail=null;selected='';sourceFilter='all';linkFilter='';error=e.message}}
   draw();
  }catch(e){if(gen===epoch){snapshot=null;detail=null;selected='';error=e.message;draw()}}
  finally{if(gen===epoch){busy=false;if(id('detectionRoot')){if(queued)load();else timer=setTimeout(load,10000)}}}
 }
 async function setStatus(v,review=false){
  if(busy||!detail?.can_review)return;
  const gen=epoch;let statusError='';busy=true;clearTimeout(timer);
  try{const d=await ManPollResponse.request(review?'/api/admin/detection/review':'/api/admin/detection/status',{id:detail.id,...(review?{verdict:v}:{status:v}),revision:detail.revision});if(gen===epoch){detail=d;error=''}}
  catch(e){if(gen===epoch)statusError=e.message}
  finally{if(gen===epoch){busy=false;await load();if(gen===epoch&&statusError&&id('detectionNotice'))id('detectionNotice').textContent=statusError}}
 }
 function invalidate(){id('detectionRoot')?.remove();epoch++;clearTimeout(timer);snapshot=null;detail=null;selected='';filter='all';reviewFilter='all';caseQuery='';caseDraft='';caseSort='recent';casePage=1;sourceFilter='all';linkFilter='';ruleQuery='';ruleSource='all';error='';busy=false;queued=false}
 function bind(){
  const root=id('detectionRoot');if(!root)return;
  root.addEventListener('change',ev=>{const key=ev.target.id;if(key==='detectionFilter'||key==='caseReviewFilter'||key==='caseSort'){filter=id('detectionFilter').value;reviewFilter=id('caseReviewFilter').value;caseSort=id('caseSort').value;casePage=1;load()}if(key==='ruleSource'){ruleSource=ev.target.value;id('ruleRows').innerHTML=ruleRows()}});
  root.addEventListener('input',ev=>{if(ev.target.id==='ruleSearch'){ruleQuery=ev.target.value;id('ruleRows').innerHTML=ruleRows()}if(ev.target.id==='triageCaseSearch')caseDraft=ev.target.value});
  root.addEventListener('submit',ev=>{if(ev.target.id!=='caseFilterForm')return;ev.preventDefault();caseQuery=caseDraft.trim();casePage=1;load()});
  root.addEventListener('click',ev=>{
   const b=ev.target.closest('button');if(!b)return;
   if(b.id==='detectionRefresh')load();
   if(b.id==='caseReset'||b.dataset.caseQuick){filter='all';reviewFilter='all';caseQuery='';caseDraft='';caseSort='recent';casePage=1;const quick=b.dataset.caseQuick;if(quick==='active'||quick==='lab')filter=quick;if(quick==='priority'){filter='priority';caseSort='priority'}if(quick==='pending'){filter='active';reviewFilter='pending'}load()}
   if(b.id==='casePrev'&&casePage>1){casePage--;load()}
   if(b.id==='caseNext'&&casePage<(snapshot?.pages||1)){casePage++;load()}
   if(b.dataset.detectionCase&&!busy){selected=b.dataset.detectionCase;sourceFilter='all';linkFilter='';detail=null;id('detectionDetail').innerHTML=detailHTML();load()}
   if(b.dataset.sourceFilter&&detail){sourceFilter=b.dataset.sourceFilter;linkFilter='';id('detectionDetail').innerHTML=detailHTML()}
   if(b.dataset.correlation&&detail){linkFilter=b.dataset.correlation;sourceFilter='all';id('detectionDetail').innerHTML=detailHTML()}
   if(b.dataset.caseVerdict)setStatus(b.dataset.caseVerdict,true);
   if(b.id==='detectionClose'){selected='';sourceFilter='all';linkFilter='';detail=null;id('detectionDetail').innerHTML=''}
   if(b.dataset.detectionStatus)setStatus(b.dataset.detectionStatus);
  });
  if(ManPollResponse.isLive())load();
 }
 return {render,bind,invalidate};
})();
